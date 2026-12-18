# CNCF conformance pin (D-CNCF-PIN)

`scripts/test/conformance/pinned-versions.env` is the single, auditable source of every version a CNCF Certified Kubernetes (Software Conformance) submission of Narwhal depends on. Rule R496 (`scripts/test/lib/check-conformance-pins.py --mutation-verify`) keeps it consistent with the install default. The convention for all pins follows [AGENTS.md](../../AGENTS.md) (one authoritative value, checked, never hand-copied).

## What is pinned and why

| Pin | Value (2026-12-17) | Why |
|---|---|---|
| `K8S_VERSION` | `v1.38.0` | The exact server version the submission cluster must report; equals `versions/kubernetes.yaml` and the Vagrantfile `K8S_PATCH_VERSION` |
| `SONOBUOY_VERSION` + `SONOBUOY_SHA256_<os>_<arch>` | `v0.57.6`, four tarball SHA256 | The runner verifies the downloaded tarball against the pin, not against a checksum file fetched at run time |
| `CONFORMANCE_IMAGE` | `registry.k8s.io/conformance:v1.38.0@sha256:c0986eb4...` | Tag must equal `K8S_VERSION`; the multi-arch index digest makes the e2e image immutable |
| `CONFORMANCE_TEST_COUNT` | `467` | `grep -c '^- testname:'` over `test/conformance/testdata/conformance.yaml` at the tag; the submission must execute exactly this many unskipped tests |
| `SUBMISSION_DIR` | `v1.38/narwhal` | Directory in the `cncf/k8s-conformance` PR; the minor must match `K8S_VERSION` |
| `RUN_MODE` | `certified-conformance` | `sonobuoy run --mode=certified-conformance` per the CNCF instructions |
| `PHASE1_NAMESPACES` | `kube-system`, `kube-public`, `kube-node-lease`, `default`, `platform-system`, `nfs-quota-agent` | Namespaces with pods on a Phase-1-only cluster, derived from `scripts/cluster/04-addons.sh` (metrics-server, csi-driver-nfs), `install-kubelet-csr-approver.sh` and `05-nfs-quota-agent.sh`; the runner's cleanliness allow-list (plus `sonobuoy`). Add a namespace only after finding the Phase 1 script that creates pods in it; R496 checks that, and unit-tests the filter |

CNCF accepts only the current minor and the two prior. R496 computes that window from the newest minor in `docs/common/compatibility-matrix.json` `supportedRows` (assumes the matrix's newest row is the newest upstream GA).

## What `certified-conformance` runs (Sonobuoy v0.57.6, `cmd/sonobuoy/app/modes.go`)

Focus `\[Conformance\]`, no skip list, "the entire conformance suite, even disruptive tests", plus the default plugins `e2e` and `systemd-logs`. `systemd-logs` is a privileged DaemonSet and the `[Disruptive]` tests taint nodes, so the submission run belongs on a clean Phase-1-only cluster (kubeadm, Cilium and the base addons), not on the full platform: Kyverno blocks the hostPort/hostNetwork/privileged pods the suite creates (a small number of tests; the exact list is to be measured with a dry-run on the full platform before submission, no count is claimed here). `NARWHAL_TOPOLOGY=ha` is the expected base-cluster path; `single` is unverified for conformance and a single node skews multi-node tests, so no topology is a verified certified configuration yet. A bare `vagrant up` is not equivalent to `scripts/up.sh` ([AGENTS.md](../../AGENTS.md)) but stops after Phase 1: the `phase2-platform` provisioner is `run: "never"` and its auto-trigger was removed (D7). The cleanliness preflight treats pods in `PHASE1_NAMESPACES` (plus `sonobuoy`) as clean; anything else, such as Kyverno or Argo CD pods, makes the cluster non-clean. The runner's `rehearse` and `dry-run` commands (e2e plugin only) stay available for any cluster and are never evidence.

## Bumping when the default Kubernetes moves

1. Change `versions/kubernetes.yaml`, the Vagrantfile and the rest of the Kubernetes default as usual (`narwhal-version-upgrade`).
2. In `pinned-versions.env`: set `K8S_VERSION`; set `CONFORMANCE_IMAGE` with `crane digest registry.k8s.io/conformance:<K8S_VERSION>`; recompute `CONFORMANCE_TEST_COUNT` with the command in the file; set `SUBMISSION_DIR` to the new minor.
3. For a new Sonobuoy release: set `SONOBUOY_VERSION`, take the four SHA256 from `sonobuoy_<ver>_checksums.txt` and verify each by downloading the tarball into a fresh `mktemp -d` and running `shasum -a 256` (never execute it).
4. Replace any older Sonobuoy version in `run-conformance.sh`, the README, this page and the README template; run R496.

## Submission procedure (owner, not automated)

`run-conformance.sh run` on the clean cluster, `retrieve`, then `submission --tarball <file>` assembles `<results>/submission/<SUBMISSION_DIR>/` (e2e.log, junit_01.xml, README.md, PRODUCT.yaml) outside the repo and verifies: no skipped or failed `[Conformance]` test, exactly `CONFORMANCE_TEST_COUNT` executed, the e2e.log success summary, the PRODUCT.yaml shape (email, https URLs, `type`, a real version string instead of `x`/`TODO`) and provenance against the tarball: `resources/cluster/serverversion.json` `gitVersion` must equal `K8S_VERSION` and `plugins/e2e/definition.json` `Definition.spec.image` must equal `CONFORMANCE_IMAGE` (locations from the Sonobuoy v0.57.6 source: `pkg/client/results/reader.go`, `pkg/plugin/driver/base.go`, the FAQ), failing closed when either is missing. Copying the directory into a `cncf/k8s-conformance` fork and opening the PR is manual (one PR per Kubernetes version).

## Not done

- No conformance test was run, no cluster touched, no tag or release created, no PR opened against `cncf/k8s-conformance`.
- The e2e.log summary check is written from the Ginkgo summary format, and the two provenance locations come from the Sonobuoy source and docs; both are unverified against a real Sonobuoy tarball until the first run (a mismatch fails closed, fix the check by reading the real tarball).
- The number of conformance tests Kyverno blocks on the full platform has not been measured; run `dry-run` there before submission.
- Owner decisions pending: `contact_email_address`, product `version` (and the matching Git tag), PRODUCT.yaml `type` (template default `installer`; alternatives `distribution`, `hosted platform`), optional `product_logo_url` (svg, ai or eps).
