#!/usr/bin/env python3
"""R453: every workflow job starts with step-security/harden-runner (#164, D-RUNNER-EGRESS-PHASED).

Phase 1 is audit mode everywhere; the portal jobs that already block stay blocking.
Under --mutation-verify each rule is proven to reject a targeted mutation.
"""

from __future__ import annotations

from pathlib import Path
import re
import sys
import yaml

WORKFLOWS = Path(".github/workflows")
ACTION = "step-security/harden-runner"

# (workflow file, job) -> reason the job has no harden-runner step.
EXEMPT = {
  ("publish-openforge-status.yml", "publish"):
    "reusable-workflow caller job (uses:) has no steps or runner of its own; the callee owns its runner",
}

# Jobs that already run egress-policy: block; they must never regress to audit.
BLOCK_JOBS = {
  ("portal-build-check.yml", "build"),
  ("portal-research-evidence.yml", "research-check"),
  ("portal-test.yml", "test"),
  ("portal-test.yml", "browser-e2e"),
  ("portal-license-and-sbom.yml", "notices"),
  ("portal-license-and-sbom.yml", "cooling"),
}


def load(sources: dict[str, str]) -> dict[str, dict]:
  return {name: yaml.safe_load(text) for name, text in sources.items()}


def check(sources: dict[str, str], exempt: dict = EXEMPT, block_jobs: set = BLOCK_JOBS) -> None:
  seen = set()
  for name, wf in load(sources).items():
    for job, spec in (wf.get("jobs") or {}).items():
      key = (name, job)
      steps = spec.get("steps") or []
      if key in exempt:
        assert exempt[key].strip(), f"{name}:{job} exemption has no reason"
        assert not steps, f"{name}:{job} is exempt but has steps; remove the stale exemption"
        seen.add(key)
        continue
      assert steps, f"{name}:{job} has no steps and is not on the exemption list"
      first = steps[0]
      uses = str(first.get("uses", ""))
      assert uses.startswith(ACTION + "@"), f"{name}:{job} first step is not harden-runner"
      ref = uses.split("@", 1)[1]
      assert re.fullmatch(r"[0-9a-f]{40}", ref), f"{name}:{job} harden-runner pin is not a full SHA"
      policy = (first.get("with") or {}).get("egress-policy")
      assert policy in ("audit", "block"), f"{name}:{job} egress-policy must be audit or block"
      if key in block_jobs:
        assert policy == "block", f"{name}:{job} must stay egress-policy block"
        seen.add(key)
  missing = (set(exempt) | set(block_jobs)) - seen
  assert not missing, f"exemption/block list names unknown jobs: {sorted(missing)}"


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


def main() -> int:
  src = {p.name: p.read_text() for p in sorted(WORKFLOWS.glob("*.yml"))}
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
  print(f"PASS: R453 {jobs - len(EXEMPT)} jobs in {len(src)} workflows start with harden-runner, "
        f"{len(EXEMPT)} exempt, portal block jobs stay block{suffix}")
  return 0


if __name__ == "__main__":
  sys.exit(main())
