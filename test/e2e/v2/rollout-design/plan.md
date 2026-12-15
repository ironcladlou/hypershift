# Hosted cluster rollout test

The informing v2 spec `hosted-cluster-rollout` runs on a disposable hosted cluster with fixed-size NodePools. The first CI job uses the AWS `upgrade` variant for the same single-hop scenario as the current control-plane-upgrade test. The staged 5.0 path below is a second use case for the same spec. [Manual job and serialized plan](https://github.com/ironcladlou/release/blob/hcp-upgrade-test-matrix-prototype/ci-operator/config/openshift/hypershift/openshift-hypershift-main.yaml) · [Rollout spec](../tests/hosted_cluster_rollout_test.go)

## First job on AWS

| Checkpoint | Hosted control plane | Hosted data plane | Original NodePools |
| --- | --- | --- | --- |
| Installed | Job’s 5.0 CI candidate payload | Same | Same |
| After the forced HostedCluster update | Job’s 5.2 PR integration payload | Same | Original 5.0 payload |

The job binds `release:latest-50` to `hostedReleaseBeforeUpgrade` and `release:latest` to `hostedReleaseAfterUpgrade`. Its first step writes both resolved pullspecs under `inputs.releaseImages` in the plan file. The installation selects `{input: hostedReleaseBeforeUpgrade}` for the data plane and workers. The transition selects `{input: hostedReleaseAfterUpgrade}` for the data plane while the control plane follows it. Provisioning and execution read that same file.

A job can also bind a CPO build in `inputs.operatorImages` and select it with `controlPlaneOperatorImage: {input: candidateCPO}`. Select `fromControlPlaneRelease` to require the CPO shipped in the control-plane payload. The management cluster and HO are installed by the workflow. Optional `initial.managementClusterRelease` and `initial.hypershiftOperatorImage` selections check those installations at each checkpoint.

At each transition the spec waits for the two target images in completed release history, CPO deployment readiness, each original NodePool’s version and ready worker count, and the existing CVO resource-deletion check. A plan can request `expectMachineDeploymentGeneration` on a transition for clusters with MachineDeployment-backed workers. That gate checks that the MachineDeployments of held pools retain their UID and generation. The first AWS job requests generation 1. The portable worker checks use the original NodePool UID, its desired and completed release, and the number of Ready Nodes. A staged plan requires both hosted version histories at every checkpoint, including installation. A release that cannot report independent control-plane completion cannot satisfy that gate. The spec logs transition, convergence, and hold boundaries in standard Ginkgo output. Service-provider latency and disruption thresholds belong to downstream analysis.

## Selecting another platform

Use the same `rolloutScenario` and `hosted-cluster-rollout` label in the job’s `TEST_PLAN`. The workflow provisions the infrastructure. The test matrix selects the platform’s cluster variant. When the matrix references several variants, set the top-level `rolloutVariant` to the one that runs the spec. Provisioning applies the install settings to that variant, and the spec checks the provisioned cluster identity before a multi-variant run can mutate it. A single-variant plan needs only its existing test matrix.

| Example workflow | Plan platform | Example variant | Initial NodePools |
| --- | --- | --- | --- |
| `hypershift-aws-e2e-v2` | `aws` | `upgrade` | One per configured zone |
| `hypershift-azure-e2e-v2-self-managed` | `azure` | `upgrade` | A cluster-named pool by default, or one per configured availability zone |
| `hypershift-gcp-gke-e2e-v2` | `gcp` | `default` | A cluster-named pool |

A provisioned rollout takes its install images from the plan on every platform. Specify `initial.dataPlaneRelease`. Each original pool starts on that release unless `initial.nodePoolReleases` selects a different one. For a direct run on a pre-created cluster, omit `initial` to adopt its observed release, CPO selection, and original pool versions.

## Staged 5.0 example

A job can set `OPENSHIFT_GA_RELEASE_MINOR: "5.0"` and use the following scenario in its test plan. Set `OPENSHIFT_GA_RELEASE_ARCHITECTURE` when the catalog should use an architecture other than the default `amd64`. Setup publishes the GA payloads visible in the selected architecture’s fast channel to `SHARED_DIR/openshift-ga-releases.json`. For a release selector to succeed, its payload must be present in that catalog. For this particular example the minor must contain 5.0.1 and distinct earlier and later releases.

```yaml
rolloutScenario:
  initial:
    controlPlaneOperatorImage: fromControlPlaneRelease
    controlPlaneRelease: followsDataPlane
    dataPlaneRelease: earliestPublicGA
    nodePoolReleases: {workers: earliestPublicGA}
  transitions:
  - set: {dataPlaneRelease: "5.0.1"}
  - set: {nodePoolReleases: {workers: "5.0.1"}}
  - set: {controlPlaneRelease: {pinned: latestPublicGA}}
    holdFor: 10m
  - set: {dataPlaneRelease: latestPublicGA}
    holdFor: 10m
  - set: {nodePoolReleases: {workers: latestPublicGA}}
```

Use `workers` for a single original pool. With multiple pools, use their names or generated name suffixes such as a zone. For install-time skew alone, set the initial control-plane, data-plane and worker versions and use `transitions: []`. Separate entries in `transitions` put a gate between writes. Changes in one entry share a gate. Management-cluster and HO rollouts occur outside this spec.

## Live run

Once CI has the release configuration and the HyperShift PR has the new binaries, request `/test e2e-v2-aws-hosted-cluster-rollout` on the HyperShift PR. The workflow handles provisioning and teardown. Inspect the rollout group’s JUnit for informing failures.

For an already provisioned disposable hosted cluster, set `TEST_PLAN` to a YAML or JSON file containing the serialized plan. Supply the management kubeconfig, hosted cluster name and namespace, and any referenced image pullspecs in the plan’s `inputs` tables. Set `SHARED_DIR` for catalog selectors. Run the spec once against the disposable cluster.

```sh
make e2ev2
bin/test-e2e-v2 -test.run '^TestE2EV2$' --ginkgo.label-filter=hosted-cluster-rollout \
  --ginkgo.v --e2e.junit-report=/tmp/hosted-cluster-rollout.xml
```

The proposed availability rehearsal would compare client API probes, ingress canaries and apiserver metrics with the checkpoint timeline. Live signal collection and coverage for all supported minor versions still need verification.
