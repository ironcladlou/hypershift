//go:build e2ev2

package lifecycle

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	. "github.com/onsi/gomega"
)

func TestRolloutScenario_Compile(t *testing.T) {
	t.Run("When the plan stages planes and named pools, it should inherit untouched versions", func(t *testing.T) {
		g := NewWithT(t)
		dir := t.TempDir()
		// An actual minor can start above .0 and have gaps between patches.
		g.Expect(os.WriteFile(filepath.Join(dir, ReleaseCatalogFile), []byte(`{
		"minorVersion":"4.18", "releaseImagesByVersion":{
			"4.18.14":"new","4.18.1":"old","4.18.9":"middle"}}`), 0600)).To(Succeed())
		base := RolloutState{DataPlane: "job-install", CPO: "override", Pools: map[string]string{"hcp-east": "job-install", "hcp-west": "job-install"}}
		plan, err := ParseTestPlan([]byte(`
inputs:
  releaseImages: {managementRelease: registry.example/ocp:mgmt, hostedReleaseAfterUpgrade: ci}
  operatorImages: {candidateHO: registry.example/ho:build, candidateCPO: registry/cpo:build}
rolloutScenario:
  initial:
    managementClusterRelease: {input: managementRelease}
    hypershiftOperatorImage: {input: candidateHO}
    controlPlaneOperatorImage: fromControlPlaneRelease
    dataPlaneRelease: earliestPublicGA
    nodePoolReleases: {east: earliestPublicGA, west: earliestPublicGA}
  transitions:
  - set: {controlPlaneRelease: {pinned: previousPublicGA}}
    holdFor: 10m
  - set: {dataPlaneRelease: '4.18.9', nodePoolReleases: {east: previousPublicGA}}
  - set: {controlPlaneRelease: followsDataPlane, dataPlaneRelease: latestPublicGA}
  - set: {dataPlaneRelease: {input: hostedReleaseAfterUpgrade}, controlPlaneOperatorImage: {input: candidateCPO}}
    forceUpgradeToTarget: true
`), true)
		g.Expect(err).NotTo(HaveOccurred())
		inputs, err := plan.LoadRolloutInputs(dir)
		g.Expect(err).NotTo(HaveOccurred())
		path, err := plan.RolloutScenario.Compile("hcp", base, inputs)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(path).To(HaveLen(5))
		g.Expect(path[0].RequirePayloadCPO).To(BeTrue())
		g.Expect(path[0].ControlPlaneImage()).To(Equal("old"))
		g.Expect(path[1].ControlPlaneImage()).To(Equal("middle"))
		g.Expect(path[1].DataPlane).To(Equal("old"))
		g.Expect(path[1].Hold).To(Equal(10 * time.Minute))
		g.Expect(path[1].Pools["hcp-east"]).To(Equal("old"))
		g.Expect(path[2].Pools).To(Equal(map[string]string{"hcp-east": "middle", "hcp-west": "old"}))
		g.Expect(path[3].ControlPlane).To(BeEmpty())
		g.Expect(path[3].ControlPlaneImage()).To(Equal("new"))
		g.Expect(path[4].ControlPlaneImage()).To(Equal("ci"))
		g.Expect(path[4].CPO).To(Equal("registry/cpo:build"))
		g.Expect(path[4].ManagementClusterRelease).To(Equal("registry.example/ocp:mgmt"))
		g.Expect(path[4].HypershiftOperatorImage).To(Equal("registry.example/ho:build"))
		g.Expect(path[4].Force).To(BeTrue())
		g.Expect(base.Pools["hcp-east"]).To(Equal("job-install"))
		g.Expect(inputs.CheckPayloadVersion("old", "4.18.1")).To(Succeed())
		g.Expect(inputs.CheckPayloadVersion("old", "4.18.0")).To(MatchError(ContainSubstring("maps it to 4.18.1")))
		g.Expect(inputs.CheckPayloadVersion("ci", "5.0.0-0.ci")).To(Succeed())
	})

	t.Run("When installing with a worker override, it should default every other pool to the declared data plane", func(t *testing.T) {
		g := NewWithT(t)
		plan, err := ParseTestPlan([]byte(`
inputs:
  releaseImages: {workloadRelease: registry.example/ocp:workload, olderWorkerRelease: registry.example/ocp:older}
rolloutScenario:
  initial:
    dataPlaneRelease: {input: workloadRelease}
    nodePoolReleases: {canary: {input: olderWorkerRelease}}
  transitions: []
`), true)
		g.Expect(err).NotTo(HaveOccurred())
		inputs, err := plan.LoadRolloutInputs("")
		g.Expect(err).NotTo(HaveOccurred())
		base := RolloutState{DataPlane: "variant-default", ControlPlane: "variant-pin", CPO: "variant-cpo", Pools: map[string]string{"hcp-canary": "older", "hcp-fleet": "other"}}
		path, err := plan.RolloutScenario.Compile("hcp", base, inputs)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(path[0].DataPlane).To(Equal("registry.example/ocp:workload"))
		g.Expect(path[0].ControlPlane).To(BeEmpty())
		g.Expect(path[0].CPO).To(BeEmpty())
		g.Expect(path[0].Pools).To(Equal(map[string]string{"hcp-canary": "registry.example/ocp:older", "hcp-fleet": "registry.example/ocp:workload"}))

		plan.RolloutScenario.Initial = nil
		path, err = plan.RolloutScenario.Compile("hcp", base, inputs)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(path[0].RolloutState).To(Equal(base))
	})

	base := RolloutState{DataPlane: "old", Pools: map[string]string{"hcp-east": "old"}}
	for _, tt := range []struct{ name, scenario, want string }{
		{"When transitions are omitted, it should report a missing path", `{}`, "transitions is required"},
		{"When a transition has no edits, it should reject the transition", `{"transitions":[{}]}`, "no set fields"},
		{"When a declared install omits the data plane, it should fail", `{"initial":{},"transitions":[]}`, "initial.dataPlaneRelease"},
		{"When a release input is used for an operator, it should name the missing operator input", `{"transitions":[{"set":{"controlPlaneOperatorImage":{"input":"hostedReleaseAfterUpgrade"}}}]}`, "inputs.operatorImages"},
		{"When the image contains an unresolved variable, it should reject it before mutation", `{"transitions":[{"set":{"dataPlaneRelease":{"input":"unresolved"}}}]}`, "resolved image pullspec"},
		{"When a control plane selector is unsupported, it should reject the selector", `{"transitions":[{"set":{"controlPlaneRelease":"other"}}]}`, "controlPlaneRelease"},
		{"When a GA catalog is unavailable, it should reject a GA selector", `{"transitions":[{"set":{"dataPlaneRelease":"previousPublicGA"}}]}`, ReleaseCatalogFile},
		{"When a named release is missing, it should identify its input table", `{"transitions":[{"set":{"dataPlaneRelease":{"input":"missing"}}}]}`, "inputs.releaseImages"},
		{"When a pool is unknown, it should reject the path", `{"transitions":[{"set":{"nodePoolReleases":{"missing":{"input":"hostedReleaseAfterUpgrade"}}}}]}`, "unknown or duplicate"},
		{"When a later transition repeats a target, it should reject the whole path", `{"transitions":[{"set":{"dataPlaneRelease":{"input":"hostedReleaseAfterUpgrade"}}},{"set":{"dataPlaneRelease":{"input":"hostedReleaseAfterUpgrade"}}}]}`, "transition 2 does not change"},
		{"When a worker-only edit requests a forced upgrade, it should reject the edit", `{"transitions":[{"set":{"nodePoolReleases":{"workers":{"input":"hostedReleaseAfterUpgrade"}}},"forceUpgradeToTarget":true}]}`, "requires dataPlaneRelease"},
		{"When a hold is negative, it should reject the duration", `{"transitions":[{"set":{"dataPlaneRelease":{"input":"hostedReleaseAfterUpgrade"}},"holdFor":"-1m"}]}`, "invalid holdFor"},
		{"When an expected generation is zero, it should reject the gate", `{"transitions":[{"set":{"dataPlaneRelease":{"input":"hostedReleaseAfterUpgrade"}},"expectMachineDeploymentGeneration":0}]}`, "must be positive"},
		{"When transitions are empty, it should check only the installed state", `{"transitions":[]}`, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := NewWithT(t)
			plan, err := ParseTestPlan([]byte(`{"rolloutScenario":`+tt.scenario+`}`), false)
			g.Expect(err).NotTo(HaveOccurred())
			path, err := plan.RolloutScenario.Compile("hcp", base, RolloutInputs{PlanImageInputs: PlanImageInputs{ReleaseImages: map[string]string{"hostedReleaseAfterUpgrade": "ci", "unresolved": "${CI_RELEASE}"}}})
			if tt.want != "" {
				g.Expect(err).To(MatchError(ContainSubstring(tt.want)))
				g.Expect(path).To(BeNil())
			} else {
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(path).To(HaveLen(1))
			}
		})
	}
}

func TestTestPlan_LoadRolloutInputs(t *testing.T) {
	g := NewWithT(t)
	dir := t.TempDir()
	plan := TestPlan{Inputs: PlanImageInputs{ReleaseImages: map[string]string{"hostedReleaseAfterUpgrade": "ci"}}}
	inputs, err := plan.LoadRolloutInputs(dir)
	g.Expect(err).NotTo(HaveOccurred())
	image, err := inputs.release(RolloutSelector{"input", "hostedReleaseAfterUpgrade"})
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(image).To(Equal("ci"))
	for _, catalog := range []string{
		`not json`,
		`{"minorVersion":"5.0","releaseImagesByVersion":{"5.1.0":"wrong minor"}}`,
		`{"minorVersion":"5.0","releaseImagesByVersion":{"5.0.0-rc.1":"not GA"}}`,
	} {
		g.Expect(os.WriteFile(filepath.Join(dir, ReleaseCatalogFile), []byte(catalog), 0600)).To(Succeed())
		_, err := plan.LoadRolloutInputs(dir)
		g.Expect(err).To(HaveOccurred())
	}
}

func TestRolloutSelector_UnmarshalJSON(t *testing.T) {
	g := NewWithT(t)
	for _, encoded := range []string{`"latestPublicGA"`, `{"input":"hostedReleaseAfterUpgrade"}`} {
		var selector RolloutSelector
		g.Expect(json.Unmarshal([]byte(encoded), &selector)).To(Succeed())
		data, err := json.Marshal(selector)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(string(data)).To(Equal(encoded))
	}
	for _, invalid := range []string{`{}`, `{"input":"a","pinned":"b"}`, `{"image":""}`, `" "`, `null`} {
		var selector RolloutSelector
		g.Expect(json.Unmarshal([]byte(invalid), &selector)).To(HaveOccurred())
	}
}
