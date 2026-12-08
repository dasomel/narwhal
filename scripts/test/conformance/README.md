# CNCF Conformance rehearsal (Sonobuoy)

Rehearsal runner for the CNCF Certified Kubernetes conformance suite (issue #453).
Sonobuoy is pinned to **v0.57.5** and cached under
`${XDG_CACHE_HOME:-~/.cache}/narwhal/sonobuoy/v0.57.5` after a SHA256 check.

```bash
export CONFORMANCE_CONTEXT=<kube-context>   # must equal `kubectl config current-context`
scripts/test/conformance/run-conformance.sh install
scripts/test/conformance/run-conformance.sh preflight
scripts/test/conformance/run-conformance.sh dry-run        # E2E_DRYRUN=true, lists tests only
scripts/test/conformance/run-conformance.sh run            # full certified-conformance (hours)
scripts/test/conformance/run-conformance.sh retrieve       # CONFORMANCE_RUN_DIR=<dir> to reuse a run dir
scripts/test/conformance/run-conformance.sh delete
```

Results go to `${CONFORMANCE_RESULTS_DIR:-~/narwhal-conformance}/<UTC timestamp>` (never inside the repo):
`e2e.log`, `junit_01.xml`, `environment.txt`, and for dry runs `tests-list.txt`.

`preflight` refuses to run unless the context is named explicitly, requires all nodes Ready, warns on
fewer than 2 schedulable nodes, prints the implied `registry.k8s.io/conformance:<gitVersion>` image,
warns loudly on a non-clean cluster, and lists Kyverno Enforce policies. `run` on a non-clean cluster
needs `--allow-disruptive`: certified-conformance includes `[Serial]`/`[Disruptive]` tests
(e.g. `NoExecuteTaintManager`) that taint nodes and can evict workloads.

## What this is and is not

- It is a rehearsal: it finds failures and environment gaps early. It is **not** certification evidence.
- The run uses no custom focus/skip (certification needs `E2E_FOCUS=\[Conformance\]` and an empty `E2E_SKIP`).
- A real submission needs a clean multi-node install, results from that install, and the CNCF
  participation form; a single-node or workload-bearing cluster will fail or skew multi-node tests.
