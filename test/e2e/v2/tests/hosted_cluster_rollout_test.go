//go:build e2ev2

package tests

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/blang/semver"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	configv1 "github.com/openshift/api/config/v1"

	hyperv1 "github.com/openshift/hypershift/api/hypershift/v1beta1"
	"github.com/openshift/hypershift/pkg/manifests"
	"github.com/openshift/hypershift/support/k8sutil"
	"github.com/openshift/hypershift/support/podspec"
	"github.com/openshift/hypershift/support/releaseinfo"
	hyperutil "github.com/openshift/hypershift/support/util"
	"github.com/openshift/hypershift/test/e2e/v2/internal"
	"github.com/openshift/hypershift/test/e2e/v2/lifecycle"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	capiv1 "sigs.k8s.io/cluster-api/api/core/v1beta1"
	crclient "sigs.k8s.io/controller-runtime/pkg/client"
)

// Release upgrades are forward-only. The workflow owns this disposable cluster
// and its teardown. Only the dedicated plan selects this mutating lifecycle spec.
var _ = Describe("[sig-hypershift][Jira:Hypershift][Feature:ControlPlaneUpgrade] Hosted cluster rollout",
	Label("lifecycle", "hosted-cluster-rollout", internal.InformingLabel), func() {
		It("reaches and holds each configured rollout checkpoint", runHostedClusterRollout)
	})

type rolloutPool struct {
	uid      types.UID
	replicas int32
}

type rolloutPayload struct {
	version semver.Version
	cpo     string
}

type rolloutCluster struct {
	management, hosted crclient.Client
	hc                 *hyperv1.HostedCluster
	pools              map[string]rolloutPool
	payloads           map[string]rolloutPayload
}

func runHostedClusterRollout() {
	tc := internal.GetTestContext()
	hc, err := tc.GetHostedCluster()
	Expect(err).NotTo(HaveOccurred())
	path := internal.GetEnvVarValue("TEST_PLAN")
	Expect(path).NotTo(BeEmpty(), "hosted-cluster-rollout requires TEST_PLAN")
	plan, err := lifecycle.ReadTestPlan(path)
	Expect(err).NotTo(HaveOccurred())
	Expect(plan.RolloutScenario).NotTo(BeNil(), "TEST_PLAN must declare rolloutScenario")
	sharedDir := internal.GetEnvVarValue("SHARED_DIR")
	if len(plan.TestMatrix.Variants()) > 1 {
		variant, err := plan.RolloutClusterVariant()
		Expect(err).NotTo(HaveOccurred())
		manifest, err := lifecycle.ReadManifest(sharedDir)
		Expect(err).NotTo(HaveOccurred(), "locating rolloutVariant %s in the provisioning manifest", variant)
		target, err := manifest.LookupCluster(variant)
		Expect(err).NotTo(HaveOccurred())
		Expect(crclient.ObjectKeyFromObject(hc)).To(Equal(crclient.ObjectKey{Namespace: target.Namespace, Name: target.Name}), "rolloutVariant %s", variant)
	}
	inputs, err := plan.LoadRolloutInputs(sharedDir)
	Expect(err).NotTo(HaveOccurred())
	hosted, err := tc.GetHostedClusterClientWithContext(tc.Context, hc)
	Expect(err).NotTo(HaveOccurred())
	r := rolloutCluster{management: tc.MgmtClient, hosted: hosted, hc: hc, pools: map[string]rolloutPool{}, payloads: map[string]rolloutPayload{}}
	base := lifecycle.RolloutState{DataPlane: hc.Spec.Release.Image, CPO: hc.Annotations[hyperv1.ControlPlaneOperatorImageAnnotation], Pools: map[string]string{}}
	if hc.Spec.ControlPlaneRelease != nil {
		base.ControlPlane = hc.Spec.ControlPlaneRelease.Image
	}
	list := &hyperv1.NodePoolList{}
	Expect(tc.MgmtClient.List(tc.Context, list, crclient.InNamespace(hc.Namespace))).To(Succeed())
	for _, np := range list.Items {
		if np.Spec.ClusterName != hc.Name {
			continue
		}
		Expect(np.Spec.AutoScaling).To(BeNil(), "rollout plan requires fixed-size NodePool %s", np.Name)
		Expect(np.Spec.Replicas).To(HaveValue(BeNumerically(">", 0)), "replicas of %s", np.Name)
		r.pools[np.Name] = rolloutPool{uid: np.UID, replicas: *np.Spec.Replicas}
		base.Pools[np.Name] = np.Spec.Release.Image
	}
	Expect(base.Pools).NotTo(BeEmpty(), "original worker pools on %s", hc.Name)
	checkpoints, err := plan.RolloutScenario.Compile(hc.Name, base, inputs)
	Expect(err).NotTo(HaveOccurred())
	secret, err := hyperutil.GetPullSecretBytes(tc.Context, tc.MgmtClient, hc)
	Expect(err).NotTo(HaveOccurred())
	Expect(r.preparePayloads(tc.Context, checkpoints, inputs, &releaseinfo.RegistryClientProvider{}, secret)).To(Succeed())
	By(fmt.Sprintf("%s (control plane %s, data plane %s, pools %v)", checkpoints[0].Name, checkpoints[0].ControlPlaneImage(), checkpoints[0].DataPlane, checkpoints[0].Pools))
	r.expectState(Default, tc.Context, checkpoints[0], nil)
	for i := 1; i < len(checkpoints); i++ {
		before, after := checkpoints[i-1], checkpoints[i]
		By(fmt.Sprintf("%s (control plane %s, data plane %s, pools %v)", after.Name, after.ControlPlaneImage(), after.DataPlane, after.Pools))
		var generations map[string]rolloutDeployment
		if after.ExpectedGeneration != nil {
			generations, err = r.machineGenerations(tc.Context)
			Expect(err).NotTo(HaveOccurred())
		}
		timeout := 30 * time.Minute
		// A requested worker rollout may change that pool's deployment generation.
		for name, image := range after.Pools {
			if before.Pools[name] != image {
				delete(generations, name)
				timeout = max(timeout, nodePoolUpgradeTimeout(hc.Spec.Platform.Type))
			}
		}
		Expect(r.apply(tc.Context, before, after)).To(Succeed())
		check := func(g Gomega) {
			r.expectState(g, tc.Context, after, generations)
			expectNoResourceDeletesInProgress(g, tc.Context, r.hosted)
		}
		Eventually(check).WithContext(tc.Context).
			WithTimeout(timeout).WithPolling(10 * time.Second).Should(Succeed())
		By(fmt.Sprintf("Reached checkpoint %q", after.Name))
		if after.Hold > 0 {
			By(fmt.Sprintf("Hold checkpoint %q for %s", after.Name, after.Hold))
			if after.ExpectedGeneration != nil {
				generations, err = r.machineGenerations(tc.Context)
				Expect(err).NotTo(HaveOccurred())
			}
			Consistently(check).WithContext(tc.Context).
				WithTimeout(after.Hold).WithPolling(10 * time.Second).Should(Succeed())
			check(Default)
			By(fmt.Sprintf("Completed hold at checkpoint %q", after.Name))
		}
	}
}

// Resolve all payloads before mutation, including CI integration releases. A
// requested CPO from a payload must exist even if another override could run.
func (r *rolloutCluster) preparePayloads(ctx context.Context, path []lifecycle.RolloutCheckpoint, inputs lifecycle.RolloutInputs, provider releaseinfo.Provider, secret []byte) error {
	for i, state := range path {
		images := append(slices.Collect(maps.Values(state.Pools)), state.DataPlane, state.ControlPlaneImage())
		for _, image := range images {
			if _, ok := r.payloads[image]; ok {
				continue
			}
			lookupCtx, cancel := context.WithTimeout(ctx, releaseImageLookupTimeout)
			info, err := provider.Lookup(lookupCtx, image, secret)
			cancel()
			if err != nil {
				return fmt.Errorf("checkpoint %d, payload %s: %w", i, image, err)
			}
			if err := inputs.CheckPayloadVersion(image, info.Version()); err != nil {
				return err
			}
			version, err := semver.Parse(info.Version())
			if err != nil {
				return fmt.Errorf("payload %s reports invalid version %q: %w", image, info.Version(), err)
			}
			fmt.Fprintf(GinkgoWriter, "Rollout payload %s is OpenShift %s\n", image, version)
			r.payloads[image] = rolloutPayload{version: version, cpo: info.ComponentImages()["hypershift"]}
		}
		if state.RequirePayloadCPO && r.payloads[state.ControlPlaneImage()].cpo == "" {
			return fmt.Errorf("no hypershift component in %s", state.ControlPlaneImage())
		}
		if err := r.validateVersions(path, i); err != nil {
			return err
		}
	}
	return nil
}

func (r *rolloutCluster) validateVersions(path []lifecycle.RolloutCheckpoint, i int) error {
	s := path[i]
	version := func(image string) semver.Version { return r.payloads[image].version }
	if version(s.DataPlane).GT(version(s.ControlPlaneImage())) {
		return fmt.Errorf("checkpoint %d: data plane is ahead of control plane", i)
	}
	for name, image := range s.Pools {
		if version(image).GT(version(s.DataPlane)) {
			return fmt.Errorf("checkpoint %d: pool %s is ahead of data plane", i, name)
		}
		if i > 0 && version(image).LT(version(path[i-1].Pools[name])) {
			return fmt.Errorf("checkpoint %d downgrades pool %s", i, name)
		}
	}
	if i > 0 && (version(s.DataPlane).LT(version(path[i-1].DataPlane)) || version(s.ControlPlaneImage()).LT(version(path[i-1].ControlPlaneImage()))) {
		return fmt.Errorf("checkpoint %d downgrades a hosted release", i)
	}
	return nil
}

func (r *rolloutCluster) apply(ctx context.Context, before, after lifecycle.RolloutCheckpoint) error {
	if before.ControlPlane != after.ControlPlane || before.DataPlane != after.DataPlane || before.CPO != after.CPO || after.Force {
		hc := r.hc.DeepCopy()
		err := k8sutil.UpdateObject(ctx, r.management, hc, func() error {
			if hc.UID != r.hc.UID {
				return fmt.Errorf("HostedCluster %s was replaced", hc.Name)
			}
			if before.DataPlane != after.DataPlane {
				hc.Spec.Release.Image = after.DataPlane
			}
			if before.ControlPlane != after.ControlPlane {
				hc.Spec.ControlPlaneRelease = nil
				if after.ControlPlane != "" {
					hc.Spec.ControlPlaneRelease = &hyperv1.Release{Image: after.ControlPlane}
				}
			}
			if before.CPO != after.CPO || after.Force {
				if hc.Annotations == nil {
					hc.Annotations = map[string]string{}
				}
				if before.CPO != after.CPO {
					if after.CPO == "" {
						delete(hc.Annotations, hyperv1.ControlPlaneOperatorImageAnnotation)
					} else {
						hc.Annotations[hyperv1.ControlPlaneOperatorImageAnnotation] = after.CPO
					}
				}
				if after.Force {
					hc.Annotations[hyperv1.ForceUpgradeToAnnotation] = after.DataPlane
				}
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("updating HostedCluster %s: %w", hc.Name, err)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(after.Pools)) {
		if after.Pools[name] == before.Pools[name] {
			continue
		}
		np := &hyperv1.NodePool{}
		np.Name = name
		np.Namespace = r.hc.Namespace
		err := k8sutil.UpdateObject(ctx, r.management, np, func() error {
			if np.UID != r.pools[name].uid {
				return fmt.Errorf("NodePool %s was replaced", name)
			}
			np.Spec.Release.Image = after.Pools[name]
			return nil
		})
		if err != nil {
			return fmt.Errorf("updating NodePool %s: %w", name, err)
		}
	}
	return nil
}

type rolloutDeployment struct {
	UID        types.UID
	Generation int64
}

func (r *rolloutCluster) machineGenerations(ctx context.Context) (map[string]rolloutDeployment, error) {
	list := &capiv1.MachineDeploymentList{}
	err := r.management.List(ctx, list, crclient.InNamespace(manifests.HostedControlPlaneNamespace(r.hc.Namespace, r.hc.Name)))
	if err != nil {
		return nil, err
	}
	out := map[string]rolloutDeployment{}
	for _, md := range list.Items {
		out[md.Name] = rolloutDeployment{md.UID, md.Generation}
	}
	for name := range r.pools {
		if _, ok := out[name]; !ok {
			return nil, fmt.Errorf("MachineDeployment generation gate requires a MachineDeployment for original NodePool %s", name)
		}
	}
	return out, nil
}

func (r *rolloutCluster) expectState(g Gomega, ctx context.Context, s lifecycle.RolloutCheckpoint, stable map[string]rolloutDeployment) {
	GinkgoHelper()
	// The workflow owns these installations. When selected in the plan, verify
	// their image identities at the same checkpoints as the hosted components.
	if s.ManagementClusterRelease != "" {
		cv := &configv1.ClusterVersion{}
		g.Expect(r.management.Get(ctx, crclient.ObjectKey{Name: "version"}, cv)).To(Succeed())
		g.Expect(cv.Status.Desired.Image).To(Equal(s.ManagementClusterRelease), "management cluster release")
		g.Expect(cv.Status.History).NotTo(BeEmpty())
		if len(cv.Status.History) > 0 {
			g.Expect(cv.Status.History[0].State).To(Equal(configv1.CompletedUpdate))
			g.Expect(cv.Status.History[0].Image).To(Equal(s.ManagementClusterRelease))
		}
	}
	if s.HypershiftOperatorImage != "" {
		ho := &appsv1.Deployment{}
		g.Expect(r.management.Get(ctx, crclient.ObjectKey{Namespace: "hypershift", Name: "operator"}, ho)).To(Succeed())
		g.Expect(ho.Spec.Template.Spec.Containers).To(ContainElement(SatisfyAll(HaveField("Name", "operator"), HaveField("Image", s.HypershiftOperatorImage))), "HyperShift Operator image")
		g.Expect(podspec.IsDeploymentReady(ctx, ho)).To(BeTrue(), "HyperShift Operator rollout")
	}
	hc := &hyperv1.HostedCluster{}
	g.Expect(r.management.Get(ctx, crclient.ObjectKeyFromObject(r.hc), hc)).To(Succeed())
	g.Expect(hc.UID).To(Equal(r.hc.UID))
	g.Expect(hc.Spec.Release.Image).To(Equal(s.DataPlane))
	if s.ControlPlane == "" {
		g.Expect(hc.Spec.ControlPlaneRelease).To(BeNil())
	} else {
		g.Expect(hc.Spec.ControlPlaneRelease).To(HaveValue(HaveField("Image", s.ControlPlane)))
	}
	g.Expect(hc.Annotations[hyperv1.ControlPlaneOperatorImageAnnotation]).To(Equal(s.CPO), "CPO selection")
	expectHostedPlaneVersions(g, hc, s.ControlPlaneImage(), s.DataPlane)
	// The latest history entry can still describe a previous Completed release.
	if len(hc.Status.ControlPlaneVersion.History) > 0 {
		g.Expect(hc.Status.ControlPlaneVersion.History[0].Image).To(Equal(s.ControlPlaneImage()), "completed control-plane image")
	}
	if hc.Status.Version != nil && len(hc.Status.Version.History) > 0 {
		g.Expect(hc.Status.Version.History[0].Image).To(Equal(s.DataPlane), "completed data-plane image")
	}

	cpo := &appsv1.Deployment{}
	g.Expect(r.management.Get(ctx, crclient.ObjectKey{Namespace: manifests.HostedControlPlaneNamespace(hc.Namespace, hc.Name), Name: "control-plane-operator"}, cpo)).To(Succeed())
	wantImage := s.CPO
	if s.RequirePayloadCPO {
		wantImage = r.payloads[s.ControlPlaneImage()].cpo
	}
	if wantImage != "" {
		g.Expect(cpo.Spec.Template.Spec.Containers).To(ContainElement(SatisfyAll(HaveField("Name", "control-plane-operator"), HaveField("Image", wantImage))), "running CPO revision")
	}
	g.Expect(cpo.Status.AvailableReplicas).To(BeNumerically(">", 0))
	g.Expect(podspec.IsDeploymentReady(ctx, cpo)).To(BeTrue(), "CPO deployment rollout")

	for name, image := range s.Pools {
		key := crclient.ObjectKey{Namespace: hc.Namespace, Name: name}
		np := &hyperv1.NodePool{}
		g.Expect(r.management.Get(ctx, key, np)).To(Succeed())
		g.Expect(np.UID).To(Equal(r.pools[name].uid), "original NodePool %s", name)
		g.Expect(np.Spec.Release.Image).To(Equal(image), "desired release of %s", name)
		g.Expect(np.Status.Version).To(Equal(r.payloads[image].version.String()), "completed release of %s", name)
		g.Expect(np.Status.Conditions).To(ContainElement(SatisfyAll(
			HaveField("Type", hyperv1.NodePoolUpdatingVersionConditionType),
			HaveField("Status", corev1.ConditionFalse),
			HaveField("ObservedGeneration", np.Generation),
		)), "NodePool %s completed its current generation", name)
		g.Expect(np.Spec.Replicas).To(HaveValue(Equal(r.pools[name].replicas)))
		nodes := &corev1.NodeList{}
		g.Expect(r.hosted.List(ctx, nodes, crclient.MatchingLabels{hyperv1.NodePoolLabel: name})).To(Succeed())
		g.Expect(nodes.Items).To(HaveLen(int(r.pools[name].replicas)), "workers belonging to %s", name)
		for _, node := range nodes.Items {
			g.Expect(node.Status.Conditions).To(ContainElement(SatisfyAll(HaveField("Type", corev1.NodeReady), HaveField("Status", corev1.ConditionTrue))), "Ready worker %s in %s", node.Name, name)
		}
	}
	if s.ExpectedGeneration == nil {
		return
	}
	gens, err := r.machineGenerations(ctx)
	g.Expect(err).NotTo(HaveOccurred())
	for name, value := range stable {
		g.Expect(gens).To(HaveKeyWithValue(name, value), "stable MachineDeployment %s", name)
	}
	for name, md := range gens {
		g.Expect(md.Generation).To(Equal(*s.ExpectedGeneration), "MachineDeployment %s", name)
	}
}
