//go:build e2ev2

package lifecycle

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/blang/semver"
	"github.com/distribution/reference"
)

// RolloutScenario describes an ordered path on a pre-created hosted cluster.
// Without an initial declaration, its current HC and original NodePools supply the baseline.
type RolloutScenario struct {
	Initial     *RolloutInitial     `json:"initial,omitempty"`
	Transitions []RolloutTransition `json:"transitions"`
}

type RolloutInitial struct {
	RolloutChanges
	ManagementClusterRelease *RolloutSelector `json:"managementClusterRelease,omitempty"`
	HypershiftOperatorImage  *RolloutSelector `json:"hypershiftOperatorImage,omitempty"`
}

type RolloutChanges struct {
	ControlPlaneRelease       *RolloutSelector           `json:"controlPlaneRelease,omitempty"`
	DataPlaneRelease          *RolloutSelector           `json:"dataPlaneRelease,omitempty"`
	ControlPlaneOperatorImage *RolloutSelector           `json:"controlPlaneOperatorImage,omitempty"`
	NodePoolReleases          map[string]RolloutSelector `json:"nodePoolReleases,omitempty"`
}

type RolloutTransition struct {
	Name                              string         `json:"name,omitempty"`
	Set                               RolloutChanges `json:"set"`
	HoldFor                           string         `json:"holdFor,omitempty"`
	ExpectMachineDeploymentGeneration *int64         `json:"expectMachineDeploymentGeneration,omitempty"`
	ForceUpgradeToTarget              bool           `json:"forceUpgradeToTarget,omitempty"`
}

// RolloutSelector is either a scalar selector or a single tagged value, e.g.
// {"pinned":"latestPublicGA"} or {"input":"hostedReleaseAfterUpgrade"}.
type RolloutSelector struct{ kind, value string }

func (s *RolloutSelector) UnmarshalJSON(data []byte) error {
	var scalar string
	if err := json.Unmarshal(data, &scalar); err == nil && strings.TrimSpace(scalar) != "" {
		*s = RolloutSelector{value: scalar}
		return nil
	}
	var tagged map[string]string
	if err := json.Unmarshal(data, &tagged); err != nil || len(tagged) != 1 {
		return fmt.Errorf("expected a release selector or a single tagged string, got %s", data)
	}
	for k, v := range tagged {
		if strings.TrimSpace(v) == "" || k == "" {
			return fmt.Errorf("empty rollout selector in %s", data)
		}
		*s = RolloutSelector{kind: k, value: v}
	}
	return nil
}

func (s RolloutSelector) MarshalJSON() ([]byte, error) {
	if s.kind == "" {
		return json.Marshal(s.value)
	}
	return json.Marshal(map[string]string{s.kind: s.value})
}

const ReleaseCatalogFile = "openshift-ga-releases.json"

// PlanImageInputs maps names chosen by the plan author to resolved pullspecs.
type PlanImageInputs struct {
	ReleaseImages  map[string]string `json:"releaseImages,omitempty"`
	OperatorImages map[string]string `json:"operatorImages,omitempty"`
}

type RolloutInputs struct {
	PlanImageInputs
	gaImages map[string]string
	versions []semver.Version // GA versions in ascending order
}

// A catalog is optional for job-bound plans. A plan using public releases must
// resolve all of its selectors before provisioning or performing the first write.
func (p *TestPlan) LoadRolloutInputs(sharedDir string) (RolloutInputs, error) {
	inputs := RolloutInputs{PlanImageInputs: p.Inputs}
	if sharedDir == "" {
		return inputs, nil
	}
	data, err := os.ReadFile(filepath.Join(sharedDir, ReleaseCatalogFile))
	if os.IsNotExist(err) {
		return inputs, nil
	}
	if err != nil {
		return inputs, err
	}
	var catalog struct {
		MinorVersion           string            `json:"minorVersion"`
		ReleaseImagesByVersion map[string]string `json:"releaseImagesByVersion"`
	}
	if err := json.Unmarshal(data, &catalog); err != nil {
		return inputs, fmt.Errorf("reading %s: %w", ReleaseCatalogFile, err)
	}
	for version, image := range catalog.ReleaseImagesByVersion {
		v, err := semver.Parse(version)
		if err != nil || len(v.Pre) > 0 || len(v.Build) > 0 || fmt.Sprintf("%d.%d", v.Major, v.Minor) != catalog.MinorVersion || strings.TrimSpace(image) == "" {
			return inputs, fmt.Errorf("invalid GA release %q for minor %q in %s", version, catalog.MinorVersion, ReleaseCatalogFile)
		}
		inputs.versions = append(inputs.versions, v)
	}
	slices.SortFunc(inputs.versions, func(a, b semver.Version) int { return a.Compare(b) })
	inputs.gaImages = catalog.ReleaseImagesByVersion
	return inputs, nil
}

// CheckPayloadVersion verifies that the registry agrees with the catalog used
// to select the image. A job integration payload may have no catalog entry.
func (in RolloutInputs) CheckPayloadVersion(image, actual string) error {
	for version, pullspec := range in.gaImages {
		if image == pullspec && actual != version {
			return fmt.Errorf("payload %s reports %s, but %s maps it to %s", image, actual, ReleaseCatalogFile, version)
		}
	}
	return nil
}

func (in RolloutInputs) release(s RolloutSelector) (string, error) {
	switch s.kind {
	case "input":
		return namedImage("releaseImages", in.ReleaseImages, s.value)
	case "":
		v := s.value
		switch v {
		case "earliestPublicGA", "previousPublicGA", "latestPublicGA":
			versions := in.versions
			if len(versions) == 0 || (v == "previousPublicGA" && len(versions) < 2) {
				return "", fmt.Errorf("cannot resolve %s from %s", v, ReleaseCatalogFile)
			}
			switch v {
			case "earliestPublicGA":
				v = versions[0].String()
			case "previousPublicGA":
				v = versions[len(versions)-2].String()
			default:
				v = versions[len(versions)-1].String()
			}
		}
		if image := in.gaImages[v]; image != "" {
			return image, nil
		}
	}
	return "", fmt.Errorf("cannot resolve release selector %q %q (check inputs.releaseImages or %s)", s.kind, s.value, ReleaseCatalogFile)
}

func namedImage(field string, images map[string]string, name string) (string, error) {
	image, ok := images[name]
	if !ok {
		return "", fmt.Errorf("missing inputs.%s[%q]", field, name)
	}
	if _, err := reference.ParseNormalizedNamed(image); err != nil {
		return "", fmt.Errorf("inputs.%s[%q] must be a resolved image pullspec: %w", field, name, err)
	}
	return image, nil
}

func (in RolloutInputs) operator(s RolloutSelector) (string, error) {
	switch s.kind {
	case "input":
		return namedImage("operatorImages", in.OperatorImages, s.value)
	case "image":
		if _, err := reference.ParseNormalizedNamed(s.value); err != nil {
			return "", fmt.Errorf("invalid operator image %q: %w", s.value, err)
		}
		return s.value, nil
	default:
		return "", fmt.Errorf("expected an operator image or a named operator input")
	}
}

// RolloutState holds desired pullspecs. An empty control-plane release follows
// DataPlane. CPO holds the HostedCluster image annotation, if present.
type RolloutState struct {
	DataPlane, ControlPlane, CPO                      string
	ManagementClusterRelease, HypershiftOperatorImage string // optional, job-provisioned prerequisites
	RequirePayloadCPO                                 bool   // fromControlPlaneRelease explicitly requests the shipped component
	Pools                                             map[string]string
}

func (s RolloutState) ControlPlaneImage() string {
	if s.ControlPlane != "" {
		return s.ControlPlane
	}
	return s.DataPlane
}

type RolloutCheckpoint struct {
	RolloutState
	Name               string
	Hold               time.Duration
	Force              bool
	ExpectedGeneration *int64
}

// Pool keys are concrete Kubernetes names. A plan can use "workers" for the
// single original pool, or a generated pool suffix without the cluster-name prefix.
func (in RolloutInputs) apply(s RolloutState, delta RolloutChanges, cluster string) (RolloutState, error) {
	s.Pools = maps.Clone(s.Pools)
	if v := delta.DataPlaneRelease; v != nil {
		image, err := in.release(*v)
		if err != nil {
			return s, err
		}
		s.DataPlane = image
	}
	if v := delta.ControlPlaneRelease; v != nil {
		switch {
		case v.kind == "" && v.value == "followsDataPlane":
			s.ControlPlane = ""
		case v.kind == "pinned" || v.kind == "input":
			target := *v
			if target.kind == "pinned" {
				target.kind = ""
			}
			image, err := in.release(target)
			if err != nil {
				return s, err
			}
			s.ControlPlane = image
		default:
			return s, fmt.Errorf("controlPlaneRelease requires followsDataPlane or a pinned GA or named release input")
		}
	}
	if v := delta.ControlPlaneOperatorImage; v != nil {
		switch {
		case v.kind == "" && v.value == "fromControlPlaneRelease":
			s.CPO = ""
			s.RequirePayloadCPO = true
		default:
			image, err := in.operator(*v)
			if err != nil {
				return s, fmt.Errorf("controlPlaneOperatorImage: %w", err)
			}
			s.CPO = image
			s.RequirePayloadCPO = false
		}
	}
	seen := map[string]bool{}
	for key, ref := range delta.NodePoolReleases {
		name := key
		if _, ok := s.Pools[name]; !ok {
			name = cluster + "-" + key
			if key == "workers" && len(s.Pools) == 1 {
				for k := range s.Pools {
					name = k
				}
			}
		}
		if _, ok := s.Pools[name]; !ok || seen[name] {
			return s, fmt.Errorf("unknown or duplicate original NodePool %q", key)
		}
		image, err := in.release(ref)
		if err != nil {
			return s, err
		}
		s.Pools[name] = image
		seen[name] = true
	}
	return s, nil
}

func (p *RolloutScenario) Compile(cluster string, base RolloutState, inputs RolloutInputs) ([]RolloutCheckpoint, error) {
	if p == nil || p.Transitions == nil {
		return nil, fmt.Errorf("rolloutScenario.transitions is required (use [] for install-only)")
	}
	if p.Initial != nil {
		initial := p.Initial
		if initial.DataPlaneRelease == nil {
			return nil, fmt.Errorf("initial.dataPlaneRelease is required")
		}
		// A declared installation starts coupled, with every worker on the data-plane
		// payload unless explicitly overridden. Only pool identities come from base.
		pools := make(map[string]string, len(base.Pools))
		for name := range base.Pools {
			pools[name] = ""
		}
		var err error
		base, err = inputs.apply(RolloutState{Pools: pools}, initial.RolloutChanges, cluster)
		if err != nil {
			return nil, fmt.Errorf("initial: %w", err)
		}
		for name, image := range base.Pools {
			if image == "" {
				base.Pools[name] = base.DataPlane
			}
		}
		if ref := initial.ManagementClusterRelease; ref != nil {
			base.ManagementClusterRelease, err = inputs.release(*ref)
			if err != nil {
				return nil, fmt.Errorf("initial.managementClusterRelease: %w", err)
			}
		}
		if ref := initial.HypershiftOperatorImage; ref != nil {
			base.HypershiftOperatorImage, err = inputs.operator(*ref)
			if err != nil {
				return nil, fmt.Errorf("initial.hypershiftOperatorImage: %w", err)
			}
		}
	}
	path := []RolloutCheckpoint{{RolloutState: base, Name: "Verify the installed cluster"}}
	for i, t := range p.Transitions {
		d := t.Set
		if d.DataPlaneRelease == nil && d.ControlPlaneRelease == nil && d.ControlPlaneOperatorImage == nil && len(d.NodePoolReleases) == 0 {
			return nil, fmt.Errorf("transition %d has no set fields", i+1)
		}
		if t.ForceUpgradeToTarget && d.DataPlaneRelease == nil {
			return nil, fmt.Errorf("transition %d: forceUpgradeToTarget requires dataPlaneRelease", i+1)
		}
		state, err := inputs.apply(path[i].RolloutState, d, cluster)
		if err != nil {
			return nil, fmt.Errorf("transition %d: %w", i+1, err)
		}
		previous := path[i].RolloutState
		if state.DataPlane == previous.DataPlane && state.ControlPlane == previous.ControlPlane &&
			state.CPO == previous.CPO && maps.Equal(state.Pools, previous.Pools) {
			return nil, fmt.Errorf("transition %d does not change any release or CPO selection", i+1)
		}
		if t.ExpectMachineDeploymentGeneration != nil && *t.ExpectMachineDeploymentGeneration < 1 {
			return nil, fmt.Errorf("transition %d: expectMachineDeploymentGeneration must be positive", i+1)
		}
		var hold time.Duration
		if t.HoldFor != "" {
			hold, err = time.ParseDuration(t.HoldFor)
			if err != nil || hold <= 0 {
				return nil, fmt.Errorf("transition %d: invalid holdFor %q", i+1, t.HoldFor)
			}
		}
		name := t.Name
		if name == "" {
			name = fmt.Sprintf("Apply transition %d", i+1)
		}
		path = append(path, RolloutCheckpoint{RolloutState: state, Name: name, Hold: hold, Force: t.ForceUpgradeToTarget, ExpectedGeneration: t.ExpectMachineDeploymentGeneration})
	}
	return path, nil
}
