# CNCF Conformance runner (Sonobuoy)

Runner for the CNCF Certified Kubernetes conformance suite (issue #453): rehearsals plus a pinned
submission run. Every version (Kubernetes, Sonobuoy and its per-arch SHA256, conformance image digest,
test count, submission dir, run mode) is in `pinned-versions.env`, kept consistent with the install
default by R496; see `docs/common/cncf-conformance-pin.md`. Sonobuoy is cached under
`${XDG_CACHE_HOME:-~/.cache}/narwhal/sonobuoy/<SONOBUOY_VERSION>` after a check against the pinned SHA256.

```bash
export CONFORMANCE_CONTEXT=<kube-context>   # must equal `kubectl config current-context`
scripts/test/conformance/run-conformance.sh install
scripts/test/conformance/run-conformance.sh preflight
scripts/test/conformance/run-conformance.sh dry-run        # E2E_DRYRUN=true, lists tests only
scripts/test/conformance/run-conformance.sh rehearse       # full e2e-plugin-only run, any server version (hours)
scripts/test/conformance/run-conformance.sh run            # SUBMISSION run, see below (hours)
scripts/test/conformance/run-conformance.sh submission --tarball <file>   # assemble + verify, submits nothing
scripts/test/conformance/run-conformance.sh retrieve       # CONFORMANCE_RUN_DIR=<dir> to reuse a run dir
scripts/test/conformance/run-conformance.sh delete
```

Results go to `${CONFORMANCE_RESULTS_DIR:-~/narwhal-conformance}/<UTC timestamp>` (never inside the repo):
`e2e.log`, `junit_01.xml`, `environment.txt`, and for dry runs `tests-list.txt`.

`preflight` refuses to run unless the context is named explicitly, requires all nodes Ready, warns on
fewer than 2 schedulable nodes, prints the implied `registry.k8s.io/conformance:<gitVersion>` image,
warns loudly on a non-clean cluster (pods outside `PHASE1_NAMESPACES` in `pinned-versions.env`, derived from the
Phase 1 provisioners: `kube-system`, `kube-public`, `kube-node-lease`, `default`, `platform-system`,
`nfs-quota-agent`; plus the `sonobuoy` namespace the runner creates), and lists Kyverno Enforce policies.
Kyverno counts as present when any `*.kyverno.io` CRD exists; an API or RBAC error listing CRDs aborts
instead of being read as "absent". `run` on a non-clean cluster
needs `--allow-disruptive`: certified-conformance includes `[Serial]`/`[Disruptive]` tests
(e.g. `NoExecuteTaintManager`) that taint nodes and can evict workloads.

## Submission run (`run`) and `submission`

`run` refuses unless the live server version equals `K8S_VERSION` exactly and no Kyverno CRDs exist, then
runs `sonobuoy run --mode=certified-conformance --kube-conformance-image <pinned digest>` with the default
plugins (`e2e` + `systemd-logs`). Use a clean Phase-1-only cluster (kubeadm + Cilium + base addons), not the
full platform: Kyverno blocks the hostPort/hostNetwork/privileged pods the suite creates (a small number of
tests; the exact list is to be measured with a dry-run on the full platform before submission). `ha` is the
expected base-cluster path; `NARWHAL_TOPOLOGY=single` is untested for conformance and a single node skews
multi-node tests, so neither is a verified certified configuration. A bare `vagrant up` is not equivalent to
`scripts/up.sh` (AGENTS.md), but it stops after Phase 1: the `phase2-platform` provisioner is `run: "never"`
and the auto-trigger was removed (D7). `submission --tarball <file>` writes `<results>/submission/<SUBMISSION_DIR>/` from
the retrieved tarball plus `submission/README.md.tmpl` and `PRODUCT.yaml.tmpl`, then runs
`verify-submission.py` (no skipped or failed `[Conformance]` test, exactly `CONFORMANCE_TEST_COUNT`
executed, success summary at the end of `e2e.log`) and the PRODUCT.yaml shape (non-empty `vendor`, `name`,
`description`; `version` a version string, not `x`/`TODO`; `contact_email_address` an email; `website_url`,
`repo_url`, `documentation_url` and, if set, `product_logo_url` are `https://` URLs; `type` is `distribution`,
`hosted platform` or `installer`). It also cross-checks provenance against the tarball: `gitVersion` in
`resources/cluster/serverversion.json` must equal `K8S_VERSION` and `Definition.spec.image` in
`plugins/e2e/definition.json` must equal `CONFORMANCE_IMAGE` (locations read from the Sonobuoy v0.57.6 source),
failing closed when a file or field is missing. Not yet confirmed against a real tarball; if a real run records
them differently the check fails and the locations need re-checking, not relaxing. It fails until the owner fills
`version` and `contact_email_address`; it never pushes or opens a PR.

## What this is and is not

- `dry-run` and `rehearse` are rehearsals: they find failures and environment gaps early and are **not** certification evidence.
- The run uses no custom focus/skip (certification needs `E2E_FOCUS=\[Conformance\]` and an empty `E2E_SKIP`).
- A real submission needs a clean Phase-1-only install (multi-node preferred: a single-node cluster fails or skews
  multi-node tests), results from that install and the owner decisions listed in `docs/common/cncf-conformance-pin.md`.
