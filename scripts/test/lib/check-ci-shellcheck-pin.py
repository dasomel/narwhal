#!/usr/bin/env python3
"""R460: CI installs shellcheck as a pinned release binary with a verified sha256 (#164).

`apt-get install shellcheck` is unpinned and trusts the APT signature alone. Every
workflow job that runs shellcheck must first run an "Install shellcheck" step that
downloads the pinned release to a file, verifies SHELLCHECK_SHA256 against that same file
with `sha256sum -c` (failures not ignored), extracts it, and checks that `shellcheck
--version` reports the pin (the runner image's /usr/bin/shellcheck must not win on PATH).
Under --mutation-verify each invariant is proven to fire on a mutated copy of lint.yml.

D-R460-NO-PKG-MGR: no workflow may install software with apt/apt-get/aptitude/dpkg -i/snap,
not only shellcheck. snap is included because it resolves a moving channel, the same
unpinned shape as apt. A legitimate need is declared in APT_ALLOWLIST as
"<workflow-file>:<job-id>": "<reason>" (reason mandatory) together with a
docs/common/supply-chain-policy.md update. Cost: a reviewed edit per exception; escape
hatch: that allowlist. It is empty today.
"""

from __future__ import annotations

from pathlib import Path
import re
import sys
import yaml

WORKFLOWS = Path(".github/workflows")
LINT_WORKFLOW = WORKFLOWS / "lint.yml"
INSTALL_STEP = "Install shellcheck"
PKG_INSTALL = re.compile(
  r"\b(apt|apt-get|aptitude)\b[^\n]*\binstall\b|\bdpkg\b[^\n]*\s(-i|--install)\b|\bsnap\s+install\b")
RUNS_SHELLCHECK = re.compile(r"(^|[\s;&|(])shellcheck\s", re.M)
IMAGE_SHELLCHECK = re.compile(r"/usr/bin/shellcheck")
IGNORES_FAILURE = re.compile(r"\|\|\s*(true|:|exit\s+0)\b|\bset\s+\+e\b")
# "<workflow-file>:<job-id>": "<reason>"
APT_ALLOWLIST: dict[str, str] = {}


def normalize(run: str) -> str:
  """Join `\\` line continuations and drop comment lines (directives, not invocations)."""
  joined = re.sub(r"\\\n\s*", " ", run)
  return re.sub(r"^\s*#.*$", "", joined, flags=re.M)


def check_job(where: str, steps: list) -> None:
  runs = [normalize(str(s.get("run", ""))) for s in steps if isinstance(s, dict)]
  assert not any(IMAGE_SHELLCHECK.search(r) for r in runs), \
    f"{where}: /usr/bin/shellcheck is the unpinned runner-image binary; use the installed pin"
  idx_install = next(
    (i for i, s in enumerate(steps) if isinstance(s, dict) and s.get("name") == INSTALL_STEP), None)
  idx_use = next((i for i, r in enumerate(runs) if RUNS_SHELLCHECK.search(r + "\n")
                  and i != idx_install), None)
  if idx_use is None:
    return
  assert idx_install is not None and idx_install < idx_use, \
    f"{where}: runs shellcheck without a preceding '{INSTALL_STEP}' step"

  step = steps[idx_install]
  env = step.get("env") or {}
  version = str(env.get("SHELLCHECK_VERSION", ""))
  assert re.fullmatch(r"v\d+\.\d+\.\d+", version), \
    f"{where}: SHELLCHECK_VERSION must be an exact vX.Y.Z pin, got {version!r}"
  assert re.fullmatch(r"[0-9a-f]{64}", str(env.get("SHELLCHECK_SHA256", ""))), \
    f"{where}: SHELLCHECK_SHA256 must be a 64-hex sha256"

  run = runs[idx_install]
  assert re.search(r"^\s*set -euo pipefail\s*$", run, re.M), f"{where}: install step lacks set -euo pipefail"
  assert not IGNORES_FAILURE.search(run), f"{where}: install step must not ignore failures (|| true, set +e)"
  assert not re.search(r"\bcurl\b[^\n]*\|", run), f"{where}: curl must not be piped (nothing to verify)"
  assert "github.com/koalaman/shellcheck/releases/download/${SHELLCHECK_VERSION}/" in run, \
    f"{where}: download must use the pinned koalaman/shellcheck release URL"
  out = re.search(r"curl\b[^\n]*\s-o\s+(\S+)", run)
  assert out, f"{where}: download must go to a file (-o)"
  dl = out.group(1)
  sum_line = next((ln for ln in run.split("\n") if ln.lstrip().startswith('echo "${SHELLCHECK_SHA256}  ')), "")
  assert "sha256sum -c" in sum_line, f"{where}: SHELLCHECK_SHA256 must be verified with sha256sum -c"
  assert f'echo "${{SHELLCHECK_SHA256}}  {dl}"' in sum_line, \
    f"{where}: sha256sum -c must verify the downloaded file {dl}"
  pos_curl, pos_sum = run.find("curl"), run.find(sum_line)
  tar_line = next((ln for ln in run.split("\n") if re.search(r"^\s*tar\b", ln)), "")
  pos_tar = run.find(tar_line) if tar_line else -1
  assert pos_curl != -1 and pos_curl < pos_sum and (pos_tar == -1 or pos_sum < pos_tar), \
    f"{where}: order must be download, sha256sum -c, then extract"
  assert not tar_line or dl in tar_line, f"{where}: extraction must read the verified file {dl}"
  ver_line = next((ln for ln in run.split("\n")
                   if "shellcheck --version" in ln and "${SHELLCHECK_VERSION#v}" in ln and "grep" in ln), "")
  assert ver_line and run.find(ver_line) > run.find("install -m"), \
    f"{where}: after installing, `shellcheck --version | grep` must require ${{SHELLCHECK_VERSION#v}}"


def check(lint_src: str, workflows: dict[str, str], allow: dict[str, str] = APT_ALLOWLIST) -> None:
  for key, reason in allow.items():
    assert reason.strip(), f"R460 allowlist entry {key} needs a reason"
  for name, src in workflows.items():
    doc = yaml.safe_load(src)
    for job_id, job in ((doc or {}).get("jobs") or {}).items():
      steps = (job or {}).get("steps") or []
      if f"{name}:{job_id}" not in allow:
        for i, step in enumerate(steps):
          run = normalize(str(step.get("run", ""))) if isinstance(step, dict) else ""
          assert not PKG_INSTALL.search(run), \
            f"{name}:{job_id}: package-manager install in CI is unpinned (step {i}); use a pinned release + sha256"
      check_job(f"{name}:{job_id}", steps)
  lint = yaml.safe_load(lint_src)
  assert any(
    any(isinstance(s, dict) and s.get("name") == INSTALL_STEP for s in (j or {}).get("steps") or [])
    for j in (lint.get("jobs") or {}).values()), f"lint.yml must keep the '{INSTALL_STEP}' step"


ANCHOR = "      - name: Install shellcheck\n        env:"
SUM = '          echo "${SHELLCHECK_SHA256}  /tmp/shellcheck.tar.xz" | sha256sum -c -\n'
VER = '          shellcheck --version | grep -Fx "version: ${SHELLCHECK_VERSION#v}"\n'


def extra_step(body: str):
  """Insert a step before the install step; `body` lines are indented into a run block."""
  run = "".join(f"          {ln}\n" for ln in body.split("\n"))
  return lambda s: s.replace(ANCHOR, f"      - name: Extra\n        run: |\n{run}\n{ANCHOR}", 1)


MUTATIONS = {
  "apt-get install shellcheck reintroduced": extra_step("sudo apt-get install -y shellcheck"),
  "apt install split across a line continuation": extra_step("sudo apt-get \\\n  install -y shellcheck"),
  "aptitude install": extra_step("sudo aptitude install -y shellcheck"),
  "dpkg -i": extra_step("sudo dpkg -i shellcheck.deb"),
  "snap install": extra_step("sudo snap install shellcheck"),
  "version pin made mutable": lambda s: s.replace("SHELLCHECK_VERSION: v0.11.0", "SHELLCHECK_VERSION: latest", 1),
  "sha256 value dropped": lambda s: re.sub(r"SHELLCHECK_SHA256: [0-9a-f]{64}", "SHELLCHECK_SHA256: ''", s, count=1),
  "sha256sum -c verification removed": lambda s: s.replace(SUM, "", 1),
  "sha256sum -c verifies a different file": lambda s: s.replace(
    "echo \"${SHELLCHECK_SHA256}  /tmp/shellcheck.tar.xz\"", "echo \"${SHELLCHECK_SHA256}  /tmp/other.tar.xz\"", 1),
  "sha256sum -c failure ignored (|| true)": lambda s: s.replace("sha256sum -c -\n", "sha256sum -c - || true\n", 1),
  "verification after extraction": lambda s: s.replace(SUM, "", 1).replace(
    "          sudo install -m 0755", SUM + "          sudo install -m 0755", 1),
  "curl piped into tar": lambda s: s.replace(
    "-o /tmp/shellcheck.tar.xz \\\n", "\\\n", 1).replace(
    '.linux.x86_64.tar.xz"\n', '.linux.x86_64.tar.xz" | tar -xJf - -C /tmp\n', 1),
  "download URL not version-pinned": lambda s: s.replace(
    "releases/download/${SHELLCHECK_VERSION}/", "releases/latest/download/", 1),
  "set -euo pipefail removed from install": lambda s: s.replace(
    "          set -euo pipefail\n          curl -fsSL -o /tmp/shellcheck", "          curl -fsSL -o /tmp/shellcheck", 1),
  "installed version check removed": lambda s: s.replace(VER, "", 1),
  "installed version check not tied to the pin": lambda s: s.replace("${SHELLCHECK_VERSION#v}", "0.9.0", 1),
  "runner image /usr/bin/shellcheck used": lambda s: s.replace(
    "xargs -0 shellcheck", "xargs -0 /usr/bin/shellcheck", 1),
  "install step removed": lambda s: re.sub(
    r"      - name: Install shellcheck\n.*?(?=      - name: Run shellcheck)", "", s, count=1, flags=re.S),
  "install step renamed (shellcheck job unguarded)": lambda s: s.replace(
    "- name: Install shellcheck\n", "- name: Fetch linter\n", 1),
}

# Must stay accepted: comments are not installs; an allowlisted job with a reason is.
NEGATIVES = {
  "apt install mentioned in a comment": (extra_step("# no apt install here"), APT_ALLOWLIST),
  "allowlisted job with a reason": (
    extra_step("sudo apt-get install -y jq"), {"lint.yml:shellcheck": "example reason"}),
}


def main() -> int:
  root = Path(__file__).resolve().parents[3]
  workflows = {p.name: p.read_text(encoding="utf-8")
               for p in sorted([*(root / WORKFLOWS).glob("*.yml"), *(root / WORKFLOWS).glob("*.yaml")])}
  lint_src = workflows[LINT_WORKFLOW.name]
  try:
    check(lint_src, workflows)
  except AssertionError as exc:
    print(f"FAIL: {exc}", file=sys.stderr)
    return 1

  if "--mutation-verify" in sys.argv:
    for label, fn in MUTATIONS.items():
      mutated = fn(lint_src)
      assert mutated != lint_src, f"mutation {label!r} was a no-op"
      try:
        check(mutated, {**workflows, LINT_WORKFLOW.name: mutated})
      except AssertionError:
        continue
      print(f"FAIL: mutation not rejected: {label}", file=sys.stderr)
      return 1
    for label, (fn, allow) in NEGATIVES.items():
      mutated = fn(lint_src)
      assert mutated != lint_src, f"negative {label!r} was a no-op"
      try:
        check(mutated, {**workflows, LINT_WORKFLOW.name: mutated}, allow)
      except AssertionError as exc:
        print(f"FAIL: false positive on {label}: {exc}", file=sys.stderr)
        return 1
    try:
      check(lint_src, workflows, {"lint.yml:shellcheck": " "})
      print("FAIL: allowlist entry without a reason accepted", file=sys.stderr)
      return 1
    except AssertionError:
      pass
    print(f"PASS: R460 shellcheck pinned release + sha256 verified before extract + {len(MUTATIONS)} mutations rejected"
          f" + {len(NEGATIVES)} negatives accepted + empty-reason allowlist rejected")
    return 0

  print("PASS: R460 shellcheck pinned release + sha256 verified before extract")
  return 0


if __name__ == "__main__":
  sys.exit(main())
