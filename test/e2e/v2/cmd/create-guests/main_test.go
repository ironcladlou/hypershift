//go:build e2ev2

package main

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"

	. "github.com/onsi/gomega"

	"github.com/openshift/hypershift/test/e2e/v2/lifecycle"
)

func TestBuildCreateArgs(t *testing.T) {
	t.Parallel()

	override := 2
	cfg := envConfig{
		baseDomain:   "example.com",
		nodeCount:    6,
		namespace:    "clusters",
		releaseImage: "release-image",
		pullSecret:   "/tmp/pull-secret",
		platform:     lifecycle.NewAzurePlatformConfig(""),
	}

	tests := []struct {
		name     string
		override *int
		want     int
	}{
		{
			name:     "When ClusterSpec has an initial replica override, it should use that value",
			override: &override,
			want:     2,
		},
		{
			name: "When ClusterSpec has no initial replica override, it should use the global node count",
			want: 6,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ns := namedSpec{
				ClusterSpec: lifecycle.ClusterSpec{
					Variant:                 "public",
					CreateArgs:              []string{"--location=centralus", "--encryption-key-id=test-key"},
					DestroyArgs:             []string{"--cluster-grace-period=40m"},
					InitialNodePoolReplicas: tt.override,
				},
				name: "public-test",
			}
			args := buildCreateArgs(cfg, ns)
			if slices.Contains(args, ns.DestroyArgs[0]) {
				t.Errorf("create args %v contain destroy-only argument %q", args, ns.DestroyArgs[0])
			}
			if !slices.Equal(args[len(args)-len(ns.CreateArgs):], ns.CreateArgs) {
				t.Errorf("create args %v do not end with spec arguments %v", args, ns.CreateArgs)
			}
			want := "--node-pool-replicas=" + strconv.Itoa(tt.want)
			for _, arg := range args {
				if arg == want {
					return
				}
			}
			t.Errorf("create args %v do not contain %q", args, want)
		})
	}
}

func TestConfigureRolloutCluster(t *testing.T) {
	const scenario = `
inputs:
  releaseImages: {installedRelease: registry.example/ocp:start, workerRelease: registry.example/ocp:workers}
  operatorImages: {candidateCPO: registry.example/cpo:build}
rolloutScenario:
  initial:
    dataPlaneRelease: {input: installedRelease}
    controlPlaneOperatorImage: {input: candidateCPO}
    nodePoolReleases: {workers: {input: workerRelease}}
  transitions: []
`
	for _, tt := range []struct {
		name     string
		platform lifecycle.PlatformConfig
		args     []string
		pool     string
	}{
		{"When Azure has one unzoned pool, it should use the cluster name", &lifecycle.AzurePlatformConfig{}, nil, "hcp"},
		{"When Azure is zoned, it should use the generated pool", &lifecycle.AzurePlatformConfig{}, []string{"--availability-zones=1"}, "hcp-1"},
		{"When GCP sets a zone, it should use the single cluster-named pool", &lifecycle.GCPPlatformConfig{}, []string{"--zone=test-a"}, "hcp"},
		{"When AWS sets a zone, it should use the generated pool", &lifecycle.AWSPlatformConfig{}, []string{"--zones=a"}, "hcp-a"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			plan, err := lifecycle.ParseTestPlan([]byte(scenario), true)
			g.Expect(err).NotTo(HaveOccurred())
			inputs, err := plan.LoadRolloutInputs("")
			g.Expect(err).NotTo(HaveOccurred())
			spec := lifecycle.ClusterSpec{ReleaseImage: "wrong-variant-default", CreateArgs: slices.Clone(tt.args)}
			g.Expect(configureRolloutCluster(tt.platform, &spec, "hcp", plan.RolloutScenario, inputs)).To(Succeed())
			g.Expect(spec.ReleaseImage).To(Equal("registry.example/ocp:start"))
			g.Expect(spec.CreateArgs[len(tt.args):]).To(Equal([]string{"--control-plane-operator-image=registry.example/cpo:build", "--node-pool-release-images=" + tt.pool + "=registry.example/ocp:workers"}))
		})
	}

	for _, tt := range []struct{ name, scenario, want string }{
		{"When provisioning omits the initial state, it should identify the required field", "transitions: []", "initial.dataPlaneRelease"},
		{"When only the legacy job target exists, it should reject a missing transition input", "initial: {dataPlaneRelease: {input: installedRelease}}\n  transitions: [{set: {dataPlaneRelease: {input: proposedRelease}}}]", "proposedRelease"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			t.Setenv("E2E_LATEST_RELEASE_IMAGE", "registry.example/ocp:legacy")
			plan, err := lifecycle.ParseTestPlan([]byte("inputs: {releaseImages: {installedRelease: registry.example/ocp:start}}\nrolloutScenario:\n  "+tt.scenario), true)
			g.Expect(err).NotTo(HaveOccurred())
			inputs, err := plan.LoadRolloutInputs("")
			g.Expect(err).NotTo(HaveOccurred())
			spec := lifecycle.ClusterSpec{ReleaseImage: "legacy"}
			g.Expect(configureRolloutCluster(&lifecycle.GCPPlatformConfig{}, &spec, "hcp", plan.RolloutScenario, inputs)).To(MatchError(ContainSubstring(tt.want)))
			g.Expect(spec.ReleaseImage).To(Equal("legacy"))
		})
	}
}

func TestPlannedClusterSpecs(t *testing.T) {
	// Exercise the actual platform catalogs and the same serialized install
	// plan through create-guests, up to the first infrastructure operation.
	for _, tt := range []struct {
		name, variant, other string
		platform             lifecycle.PlatformConfig
	}{
		{"When Azure selects its upgrade cluster, it should leave the public variant alone", "upgrade", "public", lifecycle.NewAzurePlatformConfig("")},
		{"When GCP selects its default cluster, it should leave the ingress variant alone", "default", "ingress", &lifecycle.GCPPlatformConfig{}},
		{"When AWS selects its upgrade cluster, it should leave the public variant alone", "upgrade", "public", lifecycle.NewAWSPlatformConfig(lifecycle.AWSPlatformOptions{Zones: "us-east-1a"}, "")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			cfg := envConfig{platform: tt.platform, releaseImage: "job-target", n1Image: "older-ci", prowJobID: "test-job", sharedDir: t.TempDir()}
			t.Setenv("HYPERSHIFT_STORAGE_KMS_KEY_ALIAS", "")
			g.Expect(os.WriteFile(filepath.Join(cfg.sharedDir, lifecycle.ReleaseCatalogFile), []byte(`{"minorVersion":"5.0","releaseImagesByVersion":{"5.0.0":"old-ga","5.0.4":"new-ga"}}`), 0600)).To(Succeed())
			plan, err := lifecycle.ParseTestPlan([]byte(`
rolloutScenario:
  initial:
    dataPlaneRelease: earliestPublicGA
    controlPlaneRelease: {pinned: latestPublicGA}
    nodePoolReleases: {workers: earliestPublicGA}
  transitions:
  - set: {dataPlaneRelease: latestPublicGA}
`), true)
			g.Expect(err).NotTo(HaveOccurred())
			plan.RolloutVariant = tt.variant
			plan.TestMatrix.Parallel = []lifecycle.TestGroup{{Name: "rollout", Variant: tt.variant, LabelFilter: "hosted-cluster-rollout"}, {Name: "smoke", Variant: tt.other, LabelFilter: "!lifecycle"}}
			specs, err := plannedClusterSpecs(t.Context(), cfg, plan)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(specs).To(HaveLen(2))
			for _, spec := range specs {
				name := lifecycle.DeriveClusterName(cfg.prowJobID, spec.Variant)
				args := buildCreateArgs(cfg, namedSpec{spec, name})
				if spec.Variant == tt.variant {
					g.Expect(args).To(ContainElements("--release-image=old-ga", "--control-plane-release-image=new-ga"))
				} else {
					g.Expect(args).To(ContainElement("--release-image=job-target"))
					g.Expect(args).NotTo(ContainElement("--control-plane-release-image=new-ga"))
				}
			}
			cfg.releaseImage, cfg.n1Image = "", ""
			plan.TestMatrix.Parallel = plan.TestMatrix.Parallel[:1]
			specs, err = plannedClusterSpecs(t.Context(), cfg, plan)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(specs[0].ReleaseImage).To(Equal("old-ga"))

		})
	}
}
