#!/usr/bin/env python3
"""R453: every workflow job (bar the pinned exemptions) starts with step-security/harden-runner (#164, D-RUNNER-EGRESS-PHASED).

Phase 1 is audit mode everywhere; the portal jobs that already block stay blocking, each with its
exact allowed-endpoints set pinned (widening it must be a reviewed change to this file).
Under --mutation-verify each rule is proven to reject a targeted mutation.
"""

from __future__ import annotations

from pathlib import Path
import re
import sys
import tempfile
import yaml

WORKFLOWS = Path(".github/workflows")
ACTION = "step-security/harden-runner"

# (workflow file, job) -> reason the job has no harden-runner step.
EXEMPT = {
  ("publish-openforge-status.yml", "publish"):
    "reusable-workflow caller job (uses:) has no steps or runner of its own; the callee owns its runner",
}

# (workflow file, job) -> (reason, guarding check id). These jobs hold signing/attestation power and a
# registered check restricts them to a minimal action allowlist, so a root third-party step must not be
# added (D-RUNNER-EGRESS-SIGN-EXEMPT). The guarding check must be registered in REGRESSION_SCRIPT.
RESTRICTED = {
  ("portal-docker-publish.yml", "sign"): (
    "holds id-token/attestation power; R379 restricts it to an allowlist of actions with the SBOM-result gate as step 1",
    "R379"),
}
REGRESSION_SCRIPT = Path("scripts/test/regression-check-kakao.sh")

NPM_ENDPOINTS = frozenset({
  "github.com:443", "api.github.com:443", "codeload.github.com:443",
  "objects.githubusercontent.com:443", "registry.npmjs.org:443", "raw.githubusercontent.com:443",
})

# Jobs that already run egress-policy: block -> their exact allowed-endpoints set. They must never
# regress to audit and the set must not widen or shrink without editing this table.
BLOCK_JOBS = {
  ("portal-build-check.yml", "build"): NPM_ENDPOINTS,
  ("portal-research-evidence.yml", "research-check"): frozenset({
    "github.com:443", "api.github.com:443", "raw.githubusercontent.com:443",
    "objects.githubusercontent.com:443", "release-assets.githubusercontent.com:443",
    "pypi.org:443", "files.pythonhosted.org:443",
  }),
  ("portal-test.yml", "test"): NPM_ENDPOINTS,
  ("portal-test.yml", "browser-e2e"): NPM_ENDPOINTS,
  ("portal-license-and-sbom.yml", "notices"): NPM_ENDPOINTS,
  ("portal-license-and-sbom.yml", "cooling"): NPM_ENDPOINTS,
}


def load(sources: dict[str, str]) -> dict[str, dict]:
  return {name: yaml.safe_load(text) for name, text in sources.items()}


def registered_checks(text: str) -> set[str]:
  return set(re.findall(r"^\s*check (R\d+) ", text, re.M))


def check(sources: dict[str, str], exempt: dict = EXEMPT, block_jobs: dict = BLOCK_JOBS,
          restricted: dict = RESTRICTED, registry: set[str] | None = None) -> None:
  if registry is None:
    registry = registered_checks(REGRESSION_SCRIPT.read_text())
  seen = set()
  refs = set()
  for name, wf in load(sources).items():
    for job, spec in (wf.get("jobs") or {}).items():
      key = (name, job)
      steps = spec.get("steps") or []
      if key in exempt:
        assert exempt[key].strip(), f"{name}:{job} exemption has no reason"
        assert not steps, f"{name}:{job} is exempt but has steps; remove the stale exemption"
        assert spec.get("uses"), f"{name}:{job} is exempt but has no job-level uses (reusable-workflow call)"
        seen.add(key)
        continue
      if key in restricted:
        reason, guard = restricted[key]
        assert str(reason).strip(), f"{name}:{job} restricted exemption has no reason"
        assert str(guard).strip(), f"{name}:{job} restricted exemption has no guarding check id"
        assert guard in registry, f"{name}:{job} guarding check {guard} is not registered"
        assert not any(ACTION in str(s.get("uses", "")) for s in steps), (
          f"{name}:{job} is restricted-exempt but has a harden-runner step")
        seen.add(key)
        continue
      assert steps, f"{name}:{job} has no steps and is not on the exemption list"
      first = steps[0]
      uses = str(first.get("uses", ""))
      assert uses.startswith(ACTION + "@"), f"{name}:{job} first step is not harden-runner"
      ref = uses.split("@", 1)[1]
      assert re.fullmatch(r"[0-9a-f]{40}", ref), f"{name}:{job} harden-runner pin is not a full SHA"
      refs.add(ref)
      for bad in ("if", "continue-on-error"):
        assert bad not in first, f"{name}:{job} harden-runner step must not set {bad}"
      assert first.get("timeout-minutes", 1) != 0, f"{name}:{job} harden-runner step must not set timeout-minutes 0"
      policy = (first.get("with") or {}).get("egress-policy")
      assert policy in ("audit", "block"), f"{name}:{job} egress-policy must be audit or block"
      if key in block_jobs:
        assert policy == "block", f"{name}:{job} must stay egress-policy block"
        endpoints = str((first.get("with") or {}).get("allowed-endpoints") or "").split()
        assert endpoints, f"{name}:{job} block job has an empty allowed-endpoints list"
        assert not any("*" in e for e in endpoints), f"{name}:{job} allowed-endpoints contains a wildcard"
        assert set(endpoints) == set(block_jobs[key]), (
          f"{name}:{job} allowed-endpoints differ from the pinned set: "
          f"added {sorted(set(endpoints) - set(block_jobs[key]))}, removed {sorted(set(block_jobs[key]) - set(endpoints))}")
        seen.add(key)
  assert len(refs) <= 1, f"harden-runner pins differ across jobs: {sorted(refs)}"
  missing = (set(exempt) | set(block_jobs) | set(restricted)) - seen
  assert not missing, f"exemption/block list names unknown jobs: {sorted(missing)}"


def read_sources(directory: Path) -> dict[str, str]:
  return {p.name: p.read_text() for p in sorted([*directory.glob("*.yml"), *directory.glob("*.yaml")])}


def mutate_first(src: str, old: str, new: str) -> str:
  assert old in src, f"mutation anchor missing: {old!r}"
  return src.replace(old, new, 1)


def remove_first_harden(src: str) -> str:
  # Turn the first harden-runner step into a checkout so the job no longer starts with it.
  return re.sub(r"uses: step-security/harden-runner@[0-9a-f]{40} # v[\d.]+",
                "uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1", src, count=1)


def mutations(src: dict[str, str]):
  lint = "lint.yml"
  yield ("job without harden-runner first step", "first step is not harden-runner",
         {**src, lint: remove_first_harden(src[lint])}, {})
  yield ("mutable tag pin", "pin is not a full SHA",
         {**src, lint: re.sub(r"harden-runner@[0-9a-f]{40}", "harden-runner@v2", src[lint], count=1)}, {})
  yield ("unknown egress policy", "egress-policy must be audit or block",
         {**src, lint: mutate_first(src[lint], "egress-policy: audit", "egress-policy: off")}, {})
  yield ("portal block job downgraded", "must stay egress-policy block",
         {**src, "portal-build-check.yml": mutate_first(src["portal-build-check.yml"],
                                                       "egress-policy: block", "egress-policy: audit")}, {})
  yield ("exemption without reason", "exemption has no reason",
         src, {"exempt": {**EXEMPT, ("publish-openforge-status.yml", "publish"): " "}})
  yield ("stale exemption on a job that has steps", "stale exemption",
         src, {"exempt": {**EXEMPT, (lint, "shellcheck"): "bogus"}})
  yield ("exemption list drops the caller job", "not on the exemption list",
         src, {"exempt": {}})
  pol = "          egress-policy: audit\n"
  yield ("harden step disabled by if: false", "must not set if",
         {**src, lint: mutate_first(src[lint], pol, pol + "        if: false\n")}, {})
  yield ("harden step failure ignored", "must not set continue-on-error",
         {**src, lint: mutate_first(src[lint], pol, pol + "        continue-on-error: true\n")}, {})
  yield ("harden step timeout-minutes 0", "must not set timeout-minutes 0",
         {**src, lint: mutate_first(src[lint], pol, pol + "        timeout-minutes: 0\n")}, {})
  blk = "portal-build-check.yml"
  yield ("block job allowed-endpoints emptied", "empty allowed-endpoints",
         {**src, blk: re.sub(r"allowed-endpoints: >\n(?: +\S+\n)+", 'allowed-endpoints: ""\n', src[blk], count=1)}, {})
  yield ("block job gains a new host", "differ from the pinned set",
         {**src, blk: mutate_first(src[blk], "            raw.githubusercontent.com:443\n",
                                   "            raw.githubusercontent.com:443\n            evil.example.com:443\n")}, {})
  yield ("block job bare wildcard endpoint", "contains a wildcard",
         {**src, blk: mutate_first(src[blk], "            codeload.github.com:443\n", "            *\n")}, {})
  yield ("exempt job without job-level uses", "has no job-level uses",
         {**src, "stub.yml": "jobs:\n  j:\n    runs-on: ubuntu-latest\n"}, {"exempt": {**EXEMPT, ("stub.yml", "j"): "bogus"}})
  sign = ("portal-docker-publish.yml", "sign")
  yield ("restricted exemption without guarding check id", "has no guarding check id",
         src, {"restricted": {sign: (RESTRICTED[sign][0], " ")}})
  yield ("restricted exemption guarded by an unregistered check", "is not registered",
         src, {"restricted": {sign: (RESTRICTED[sign][0], "R999999")}})
  pub = "portal-docker-publish.yml"
  hr = "      - name: Harden Runner (audit)\n        uses: step-security/harden-runner@" + "0" * 40 + " # v2.23.0\n        with:\n          egress-policy: audit\n"
  yield ("harden-runner present in a restricted-exempt job", "has a harden-runner step",
         {**src, pub: mutate_first(src[pub], "      - name: Require SBOM job to have succeeded\n", hr + "      - name: Require SBOM job to have succeeded\n")}, {})
  yield ("restricted exemption without reason", "restricted exemption has no reason",
         src, {"restricted": {sign: (" ", "R379")}})
  with tempfile.TemporaryDirectory() as tmp:
    (Path(tmp) / "extra.yaml").write_text(remove_first_harden(src[lint]))
    yield (".yaml workflow without harden-runner", "extra.yaml:", {**src, **read_sources(Path(tmp))}, {})
  other = "0" * 40
  yield ("divergent harden-runner SHA", "pins differ across jobs",
         {**src, lint: re.sub(r"harden-runner@[0-9a-f]{40}", f"harden-runner@{other}", src[lint], count=1)}, {})


def main() -> int:
  src = read_sources(WORKFLOWS)
  try:
    check(src)
  except AssertionError as exc:
    print(f"FAIL: R453 {exc}")
    return 1
  jobs = sum(len(w.get("jobs") or {}) for w in load(src).values())
  count = 0
  if "--mutation-verify" in sys.argv[1:]:
    for label, expect, msrc, kw in mutations(src):
      try:
        check(msrc, **kw)
      except AssertionError as exc:
        assert expect in str(exc), f"FAIL: R453 mutation '{label}' failed for wrong reason: {exc}"
        count += 1
        continue
      print(f"FAIL: R453 mutation '{label}' was not rejected")
      return 1
  suffix = f" + {count} mutations rejected" if count else ""
  print(f"PASS: R453 {jobs - len(EXEMPT) - len(RESTRICTED)} jobs in {len(src)} workflows start with harden-runner, "
        f"{len(EXEMPT)} reusable-caller and {len(RESTRICTED)} restricted-action exempt, portal block jobs stay block{suffix}")
  return 0


if __name__ == "__main__":
  sys.exit(main())
