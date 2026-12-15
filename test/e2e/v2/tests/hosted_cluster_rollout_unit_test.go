//go:build e2ev2

package tests

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/blang/semver"
	. "github.com/onsi/gomega"
	configv1 "github.com/openshift/api/config/v1"
	imagev1 "github.com/openshift/api/image/v1"
	hyperv1 "github.com/openshift/hypershift/api/hypershift/v1beta1"
	"github.com/openshift/hypershift/pkg/manifests"
	hyperapi "github.com/openshift/hypershift/support/api"
	"github.com/openshift/hypershift/support/releaseinfo"
	"github.com/openshift/hypershift/support/statuspatching"
	"github.com/openshift/hypershift/test/e2e/v2/lifecycle"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	capiv1 "sigs.k8s.io/cluster-api/api/core/v1beta1"
	crclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestRolloutCluster_ExpectState(t *testing.T) {
	g := NewWithT(t)
	ctx := t.Context()
	hc := &hyperv1.HostedCluster{ObjectMeta: metav1.ObjectMeta{Name: "example", Namespace: "clusters", UID: "original"}}
	hc.Spec.Platform.Type = hyperv1.AzurePlatform
	hc.Spec.Release.Image = "old"
	hc.Status.ControlPlaneVersion.Desired.Image = "old"
	hc.Status.ControlPlaneVersion.History = []hyperv1.ControlPlaneUpdateHistory{{Image: "old", State: configv1.CompletedUpdate}}
	hc.Status.Version = &hyperv1.ClusterVersionStatus{
		Desired: configv1.Release{Image: "old"}, History: []configv1.UpdateHistory{{Image: "old", State: configv1.CompletedUpdate}}}
	ns := manifests.HostedControlPlaneNamespace(hc.Namespace, hc.Name)
	np := &hyperv1.NodePool{ObjectMeta: metav1.ObjectMeta{Name: "workers", Namespace: hc.Namespace, UID: "pool", Generation: 1}}
	np.Spec.Replicas = ptr.To[int32](1)
	np.Spec.Release.Image = "old"
	np.Status.Version = "5.0.1"
	np.Status.Conditions = []hyperv1.NodePoolCondition{{Type: hyperv1.NodePoolUpdatingVersionConditionType, Status: corev1.ConditionFalse, ObservedGeneration: 1}}
	node := &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "worker", UID: "original-worker", Labels: map[string]string{hyperv1.NodePoolLabel: np.Name}}}
	node.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}
	cpo := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "control-plane-operator", Namespace: ns, Generation: 1}}
	cpo.Spec.Replicas = ptr.To[int32](1)
	cpo.Spec.Template.Spec.Containers = []corev1.Container{{Name: cpo.Name, Image: "shipped"}}
	cpo.Status = appsv1.DeploymentStatus{ObservedGeneration: 1, Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1}
	md := &capiv1.MachineDeployment{ObjectMeta: metav1.ObjectMeta{Name: np.Name, Namespace: ns, UID: "md", Generation: 1}}
	cv := &configv1.ClusterVersion{ObjectMeta: metav1.ObjectMeta{Name: "version"}}
	managementCV := cv.DeepCopy()
	managementCV.Status.Desired.Image = "management-release"
	managementCV.Status.History = []configv1.UpdateHistory{{Image: "management-release", State: configv1.CompletedUpdate}}
	ho := cpo.DeepCopy()
	ho.Name, ho.Namespace = "operator", "hypershift"
	ho.Spec.Template.Spec.Containers = []corev1.Container{{Name: "operator", Image: "candidate-ho"}}
	r := rolloutCluster{
		management: fake.NewClientBuilder().WithScheme(hyperapi.Scheme).WithObjects(hc, np, cpo, md, ho, managementCV).WithStatusSubresource(hc).Build(),
		hosted:     fake.NewClientBuilder().WithScheme(hyperapi.Scheme).WithObjects(node, cv).Build(),
		hc:         hc, pools: map[string]rolloutPool{np.Name: {np.UID, 1}},
		payloads: map[string]rolloutPayload{"old": {semver.MustParse("5.0.1"), "shipped"}, "new": {semver.MustParse("5.0.2"), "new-cpo"}},
	}
	before := lifecycle.RolloutCheckpoint{RolloutState: lifecycle.RolloutState{
		ManagementClusterRelease: "management-release", HypershiftOperatorImage: "candidate-ho",
		DataPlane: "old", RequirePayloadCPO: true, Pools: map[string]string{np.Name: "old"}}}
	r.expectState(g, ctx, before, nil)
	// Non-CAPI and in-place pools have the same portable worker gates.
	g.Expect(r.management.Delete(ctx, md)).To(Succeed())
	r.expectState(g, ctx, before, nil)
	requireMD := before
	requireMD.ExpectedGeneration = ptr.To[int64](1)
	var failures []string
	capture := NewGomega(func(msg string, _ ...int) { failures = append(failures, msg) })
	r.expectState(capture, ctx, requireMD, nil)
	g.Expect(strings.Join(failures, "\n")).To(ContainSubstring("requires a MachineDeployment"))
	md.ResourceVersion = ""
	g.Expect(r.management.Create(ctx, md)).To(Succeed())
	stable, err := r.machineGenerations(ctx)
	g.Expect(err).NotTo(HaveOccurred())

	// With the data plane still old, advance only the control plane. Until
	// history and the CPO deployment catch up this checkpoint must not pass.
	after := before
	after.ExpectedGeneration = ptr.To[int64](1)
	after.ControlPlane = "new"
	g.Expect(r.apply(ctx, before, after)).To(Succeed())
	observed := &hyperv1.HostedCluster{}
	g.Expect(r.management.Get(ctx, crclient.ObjectKeyFromObject(hc), observed)).To(Succeed())
	g.Expect(observed.Spec.ControlPlaneRelease).To(HaveValue(HaveField("Image", "new")))
	g.Expect(observed.Spec.Release.Image).To(Equal("old"))
	g.Expect(statuspatching.PatchStatus(ctx, r.management, observed, func() error {
		observed.Status.ControlPlaneVersion.Desired.Image = "new"
		return nil
	})).To(Succeed())
	checkFailure := func(state lifecycle.RolloutCheckpoint, message string) {
		t.Helper()
		var failures []string
		r.expectState(NewGomega(func(msg string, _ ...int) { failures = append(failures, msg) }), ctx, state, stable)
		g.Expect(strings.Join(failures, "\n")).To(ContainSubstring(message))
	}
	unexpected := before
	unexpected.HypershiftOperatorImage = "different-ho"
	checkFailure(unexpected, "HyperShift Operator image")
	unexpected = before
	unexpected.ManagementClusterRelease = "different-management-release"
	checkFailure(unexpected, "management cluster release")
	checkFailure(after, "completed control-plane image")
	checkFailure(after, "running CPO revision")
	g.Expect(statuspatching.PatchStatus(ctx, r.management, observed, func() error {
		observed.Status.ControlPlaneVersion.History[0].Image = "new"
		return nil
	})).To(Succeed())
	cpo.Spec.Template.Spec.Containers[0].Image = "new-cpo"
	g.Expect(r.management.Update(ctx, cpo)).To(Succeed())
	r.expectState(g, ctx, after, stable)

	// The legacy-shaped step changes the hosted release and sets the force
	// annotation in the same patch. Roll the original workers independently.
	data := after
	data.DataPlane = "new"
	data.Force = true
	g.Expect(r.apply(ctx, after, data)).To(Succeed())
	g.Expect(r.management.Get(ctx, crclient.ObjectKeyFromObject(hc), observed)).To(Succeed())
	g.Expect(observed.Annotations).To(HaveKeyWithValue(hyperv1.ForceUpgradeToAnnotation, "new"))
	g.Expect(observed.Spec.Release.Image).To(Equal("new"))
	g.Expect(r.management.Get(ctx, crclient.ObjectKeyFromObject(np), np)).To(Succeed())
	g.Expect(np.Spec.Release.Image).To(Equal("old"))
	workers := data
	workers.Pools = map[string]string{np.Name: "new"}
	workers.Force = false
	g.Expect(r.apply(ctx, data, workers)).To(Succeed())
	g.Expect(r.management.Get(ctx, crclient.ObjectKeyFromObject(np), np)).To(Succeed())
	g.Expect(np.Spec.Release.Image).To(Equal("new"))
	checkFailure(workers, "completed release of workers")
	node.Status.Conditions[0].Status = corev1.ConditionFalse
	g.Expect(r.hosted.Status().Update(ctx, node)).To(Succeed())
	checkFailure(workers, "Ready worker")
	md.Generation++
	g.Expect(r.management.Update(ctx, md)).To(Succeed())
	checkFailure(workers, "stable MachineDeployment")
	r.pools[np.Name] = rolloutPool{uid: "different", replicas: 1}
	g.Expect(r.apply(ctx, data, workers)).To(MatchError(ContainSubstring("was replaced")))
}

func TestRolloutCluster_ValidateVersions(t *testing.T) {
	g := NewWithT(t)
	r := rolloutCluster{payloads: map[string]rolloutPayload{
		"old": {version: semver.MustParse("5.0.9")}, "new": {version: semver.MustParse("5.0.10")}}}
	state := func(cp, dp, w string) lifecycle.RolloutCheckpoint {
		return lifecycle.RolloutCheckpoint{RolloutState: lifecycle.RolloutState{
			ControlPlane: cp, DataPlane: dp, Pools: map[string]string{"workers": w}}}
	}
	start := state("new", "new", "new")
	for _, tt := range []struct {
		next lifecycle.RolloutCheckpoint
		want string
	}{
		{state("old", "new", "old"), "ahead of control plane"},
		{state("new", "old", "new"), "ahead of data plane"},
		{state("new", "new", "old"), "downgrades pool"},
		{state("new", "new", "new"), ""},
	} {
		err := r.validateVersions([]lifecycle.RolloutCheckpoint{start, tt.next}, 1)
		if tt.want == "" {
			g.Expect(err).NotTo(HaveOccurred())
		} else {
			g.Expect(err).To(MatchError(ContainSubstring(tt.want)))
		}
	}
}

type rolloutTestRegistry map[string]*releaseinfo.ReleaseImage

func (registry rolloutTestRegistry) Lookup(_ context.Context, image string, _ []byte) (*releaseinfo.ReleaseImage, error) {
	if release, ok := registry[image]; ok {
		return release, nil
	}
	return nil, fmt.Errorf("unknown pullspec %s", image)
}

func TestRolloutCluster_PreparePayloads(t *testing.T) {
	g := NewWithT(t)
	payload := &releaseinfo.ReleaseImage{ImageStream: &imagev1.ImageStream{ObjectMeta: metav1.ObjectMeta{Name: "5.0.1"}}}
	registry := rolloutTestRegistry{"old": payload}
	r := rolloutCluster{payloads: map[string]rolloutPayload{}}
	path := []lifecycle.RolloutCheckpoint{{RolloutState: lifecycle.RolloutState{DataPlane: "old"}}}
	g.Expect(r.preparePayloads(t.Context(), path, lifecycle.RolloutInputs{}, registry, nil)).To(Succeed())
	path[0].RequirePayloadCPO = true
	g.Expect(r.preparePayloads(t.Context(), path, lifecycle.RolloutInputs{}, registry, nil)).To(MatchError(ContainSubstring("no hypershift component")))
	path[0].RequirePayloadCPO = false
	path = append(path, lifecycle.RolloutCheckpoint{RolloutState: lifecycle.RolloutState{DataPlane: "missing"}})
	g.Expect(r.preparePayloads(t.Context(), path, lifecycle.RolloutInputs{}, registry, nil)).To(MatchError(ContainSubstring("unknown pullspec missing")))
}
