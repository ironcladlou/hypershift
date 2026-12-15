# Staged HyperShift rollout scenarios

[Explore the graph and checkpoint gates in the browser](rollout-explorer/rollout-explorer.html). The examples show how changing the order of two transitions changes the skew a job exercises.

## Coverage

For each HyperShift Operator (HO) build under test, managed services and on-prem consumers need a path to advance their control plane operators (CPOs) to a compatible release. The proposed compatibility floor covers the CPO shipped in the earliest public GA, previous public GA, and latest public GA of each supported minor. The initial scope is 4.18, 4.19, 4.20, 4.21, 4.22, and 5.0. For 4.18, the earliest public amd64 GA was 4.18.1.

Each run keeps the HO and management-cluster release fixed. It exercises one hosted cluster through an ordered series of configurations. Each configuration is a vertex in a directed graph. An edge specifies which layer advances. The path matters because advancing the control plane before the workers exposes a different skew than advancing the workers first.

## Inputs and ownership

| Input | Owner | Contents |
| --- | --- | --- |
| Named images | Job definition | `inputs.releaseImages` and `inputs.operatorImages` map names chosen by the plan author to concrete pullspecs. Each `{input: name}` is resolved in the table for that layer. |
| Release catalog | CI setup in `openshift/release` | For one selected minor and architecture, a map from GA versions visible in the fast channel to payload pullspecs. Setup resolves it once and publishes it in `SHARED_DIR` alongside existing inputs. |
| Initial state | Job and external plan in `openshift/release` | Management-cluster release, HO image, CPO image selection, hosted control-plane release, hosted data-plane release, and a release per named worker NodePool. Provisioning uses the hosted selections. Optional management and HO selections verify the job-provisioned subjects. |
| Transitions | External plan in `openshift/release` | An ordered list of changes. Each names the fields to set and can request a hold after convergence. A NodePool update addresses one pool by name. |

The hosted data-plane release selects components such as ingress routers and OVN networking agents. The NodePool release selects the worker machine image, kubelet, and Ignition configuration. A plan can therefore roll networking agents on older workers and advance the workers in a later step.

## Example plan

A job chooses one minor through `OPENSHIFT_GA_RELEASE_MINOR` and embeds the following field in its v2 `TEST_PLAN`. Repeating the same plan in jobs with different minor inputs covers the matrix. The sample pullspecs stand for the images a job resolved for its OpenShift management cluster and its HO installation in `hypershift/operator`. These inputs are optional on platforms where the job does not request those gates.

```yaml
inputs:
  releaseImages: {managementRelease: registry.example/ocp:management}
  operatorImages: {candidateHO: registry.example/hypershift:pr}
rolloutScenario:
  initial:
    managementClusterRelease: {input: managementRelease}
    hypershiftOperatorImage: {input: candidateHO}
    controlPlaneOperatorImage: fromControlPlaneRelease
    controlPlaneRelease: followsDataPlane
    dataPlaneRelease: earliestPublicGA
    nodePoolReleases: {workers: earliestPublicGA}
  transitions:
    - set: {controlPlaneRelease: {pinned: previousPublicGA}}
    - set: {dataPlaneRelease: previousPublicGA}
    - set: {controlPlaneRelease: {pinned: latestPublicGA}}
      holdFor: 10m
    - set: {nodePoolReleases: {workers: previousPublicGA}}
    - set: {dataPlaneRelease: latestPublicGA}
      holdFor: 10m
    - set: {nodePoolReleases: {workers: latestPublicGA}}
```

`previousPublicGA` selects the second-highest published GA patch in that minor. A plan can also name an exact catalog version, reference a job-resolved release image at any hosted layer, or bind a CPO build independently through `inputs.operatorImages`. The plan loader reports a missing name or unresolved pullspec before provisioning or the first test mutation. `followsDataPlane` leaves `HostedCluster.spec.controlPlaneRelease` unset. Pinning it makes subsequent `spec.release` changes advance the data plane independently. The original 5.0 scenario uses the same model to advance both planes to 5.0.1 before pinning the control plane. [Original rollout plan](plan.md)

## Execution and gates

The job selects a platform and a cluster variant. The same rollout spec reads HostedCluster and NodePool state on each platform. The generic v2 runner dispatches the selected spec. The HyperShift spec requires the scenario and loads the catalog for public-release selectors, validates every referenced release and pool before its first mutation, and verifies the provisioned initial state. For each transition it applies the specified change, waits for the **entire expected state** to converge, then holds it for the requested interval. Omitted fields inherit their prior values.

For example, if the three 5.0 releases are 5.0.0, 5.0.3, and 5.0.4, the first hold starts when the 5.0.4 CPO is deployed, the control-plane history reports 5.0.4 complete, the data-plane history still reports 5.0.3 complete, and the original worker pool is Ready at 5.0.0. Both upgrade specs share the v2 plane-completion and resource-deletion assertions. The rollout spec checks the original NodePools and their Ready workers on each platform. A transition can also request a MachineDeployment generation check when the worker pools use MachineDeployments. A timeout or violated hold fails the checkpoint. The standard Ginkgo output timestamps rollout and hold boundaries for downstream correlation with API probes, latency, and disruption.
