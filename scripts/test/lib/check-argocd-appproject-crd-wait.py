#!/usr/bin/env python3
"""R500 (D-ARGO-CRD-ESTABLISHED): 13-argocd.sh waits for the Argo CD CRDs and retries the AppProject apply.

A clean install once failed right after the install manifest was applied with
`no matches for kind "AppProject" in version "argoproj.io/v1alpha1"`; Phase 2 continued, so only
AppProject `default` existed, so the root Application idp-apps was rejected and no other Application
was created. The cause (CRD establishment /
discovery lag) is inferred from the message and timing, not proven. Asserted here:
  - the applications, applicationsets and appprojects CRDs are waited on (Established), after the
    install apply and before the AppProject apply, and the repo path of the apply is unchanged;
  - the block is reachable: nothing at the top level of 13-argocd.sh before it exits, and it is not nested;
  - the real R500 block of 13-argocd.sh, run with a stub kubectl and sleep on PATH: waits each CRD with a
    real timeout, applies in `-n devtools`, returns 0 when the apply fails twice and then succeeds, and
    returns nonzero after a bounded number (>= MIN_ATTEMPTS, <= MAX_ATTEMPTS) of attempts, each separated
    by a real sleep, with the ERROR line and kubectl's stderr visible when it always fails; a failing
    `kubectl wait` only warns, so the apply retry still decides (rc 0 if the apply works, ERROR if not);
  - 13-argocd.sh is in CRITICAL_SCRIPTS, the run loop runs it before 14-gitops-bootstrap.sh, and the real
    run loop of 06-phase2-start.sh, run with stub scripts, stops after a failing 13 and never runs 14.
No cluster is touched. --mutation-verify proves each assertion fails on a mutated copy.

Usage: check-argocd-appproject-crd-wait.py [--mutation-verify]
"""
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from hang_timeout import HANG_TIMEOUT

ROOT = Path(__file__).resolve().parents[3]
ARGO = ROOT / "scripts/cluster/13-argocd.sh"
PHASE2 = ROOT / "scripts/cluster/06-phase2-start.sh"
CRDS = {"applications", "applicationsets", "appprojects"}
PROJECTS_PATH = "gitops/resources/argocd-projects.yaml"
APPLY_LINE = f"apply -n devtools -f /home/vagrant/configs/{PROJECTS_PATH}"
ERROR_LINE = "ERROR: could not create the AppProjects; the root Application would be rejected"
MIN_ATTEMPTS = 6
MAX_ATTEMPTS = 20
MIN_SLEEP = 2
MIN_WAIT_TIMEOUT = 30

STUB_KUBECTL = """#!/bin/bash
echo "$*" >> "$STUB_DIR/kubectl.log"
case "$1" in
  wait)
    if [[ "$FAIL_WAITS" == 1 ]]; then
      echo 'Error from server (NotFound): crd not found (STUB-WAIT-STDERR)' >&2
      exit 1
    fi
    exit 0 ;;
  apply)
    n=$(( $(cat "$STUB_DIR/applies" 2>/dev/null || echo 0) + 1 ))
    echo "$n" > "$STUB_DIR/applies"
    if [[ "$FAIL_APPLIES" -lt 0 || "$n" -le "$FAIL_APPLIES" ]]; then
      echo 'resource mapping not found: no matches for kind "AppProject" (STUB-STDERR)' >&2
      exit 1
    fi
    exit 0 ;;
esac
exit 0
"""
STUB_SLEEP = """#!/bin/bash
echo "$*" >> "$STUB_DIR/sleep.log"
exit 0
"""


def block(s: str) -> str | None:
    m = re.search(r"^# R500-BEGIN\n(.*?)^# R500-END$", s, re.S | re.M)
    return m.group(1) if m else None


def unreachable(argo: str) -> list[str]:
    """The block must sit at the top level of 13-argocd.sh with no exit/return before it at that level."""
    depth = 0
    for line in argo.split("# R500-BEGIN", 1)[0].splitlines():
        if re.match(r"^(if|for|while|until|case)\b|^\w+\(\) \{$", line):
            depth += 1
        elif re.match(r"^(fi|done|esac|\})$", line):
            depth -= 1
        elif depth == 0 and re.match(r"^\s*(exit|return)\b", line):
            return [f"top-level `{line.strip()}` before the R500 block makes it unreachable"]
    return [f"the R500 block is nested (depth {depth}), so it may not run"] if depth else []


def static_problems(argo: str, phase2: str) -> list[str]:
    out = []
    b = block(argo)
    if b is None:
        return ["13-argocd.sh lacks the R500-BEGIN/R500-END block"]
    loop = re.search(
        r'^for crd in ([a-z ]+); do\n\s*kubectl wait --for=condition=Established "crd/\$\{crd\}\.argoproj\.io" --timeout=\d+s( \|\|\n\s*echo "WARN:[^\n]*" >&2)?\ndone$',
        b, re.M)
    if not loop:
        out.append("no `for crd in ...; do kubectl wait --for=condition=Established crd/<crd>.argoproj.io --timeout=..s; done` loop")
    elif set(loop.group(1).split()) != CRDS:
        out.append(f"the CRD wait loop covers {sorted(loop.group(1).split())}, want {sorted(CRDS)}")
    apply_lines = [m.start() for m in re.finditer(r"kubectl apply [^\n]*" + re.escape(PROJECTS_PATH), argo)]
    if len(apply_lines) != 1:
        out.append(f"want exactly one kubectl apply of {PROJECTS_PATH}, found {len(apply_lines)}")
    elif loop and not (loop.start() + argo.index(b) < apply_lines[0]):
        out.append("the CRD waits come after the AppProject apply")
    out += unreachable(argo)
    install = argo.find('render_argocd_install "$argocd_manifest" | kubectl apply')
    if install < 0 or (apply_lines and install > apply_lines[0]):
        out.append("the install manifest apply is missing or after the AppProject apply")
    m = re.search(r"CRITICAL_SCRIPTS=\((.*?)\n\)", phase2, re.S)
    if not m:
        out.append("CRITICAL_SCRIPTS array missing")
    elif "13-argocd.sh" not in re.findall(r'^\s*"([^"]+\.sh)"', m.group(1), re.M):
        out.append("13-argocd.sh is not in CRITICAL_SCRIPTS")
    rl = re.search(r'^for script in ((?:"[^"]+\.sh"\s*)+); do', phase2, re.M)
    if not rl:
        out.append("Phase 2 run loop missing")
    else:
        order = re.findall(r'"([^"]+\.sh)"', rl.group(1))
        if "13-argocd.sh" not in order or "14-gitops-bootstrap.sh" not in order:
            out.append("the run loop lacks 13-argocd.sh or 14-gitops-bootstrap.sh")
        elif order.index("13-argocd.sh") > order.index("14-gitops-bootstrap.sh"):
            out.append("the run loop runs 13-argocd.sh after 14-gitops-bootstrap.sh")
    return out


def run_block(argo: str, fail_applies: int, fail_waits: bool = False) -> tuple[int, str, int, list[str], list[str]]:
    """Run the real R500 block with stub kubectl/sleep; return rc, stderr, apply count, kubectl log, sleep log."""
    with tempfile.TemporaryDirectory() as d:
        bindir = Path(d, "bin")
        bindir.mkdir()
        for name, body in (("kubectl", STUB_KUBECTL), ("sleep", STUB_SLEEP)):
            (bindir / name).write_text(body)
            (bindir / name).chmod(0o755)
        script = Path(d, "block.sh")
        script.write_text("#!/bin/bash\nset -euo pipefail\n" + (block(argo) or "exit 99\n"))
        env = dict(os.environ, PATH=f"{bindir}:{os.environ['PATH']}", STUB_DIR=d, FAIL_APPLIES=str(fail_applies),
                   FAIL_WAITS="1" if fail_waits else "0")
        p = subprocess.run(["bash", str(script)], env=env, capture_output=True, text=True, timeout=HANG_TIMEOUT)

        def lines(name):
            f = Path(d, name)
            return f.read_text().splitlines() if f.exists() else []

        applies = int(Path(d, "applies").read_text()) if Path(d, "applies").exists() else 0
        return p.returncode, p.stderr, applies, lines("kubectl.log"), lines("sleep.log")


def behaviour_problems(argo: str) -> list[str]:
    out = []
    rc, err, applies, calls, _ = run_block(argo, 2)
    if rc != 0 or applies != 3:
        out.append(f"apply failing twice then succeeding: want rc 0 after 3 applies, got rc {rc} after {applies}")
    waits = [c for c in calls if c.startswith("wait ")]
    if sorted(re.findall(r"crd/(\w+)\.argoproj\.io", " ".join(waits))) != sorted(CRDS):
        out.append(f"kubectl wait ran for {waits}, want one per CRD {sorted(CRDS)}")
    for w in waits:
        t = re.search(r"--timeout=(\d+)s", w)
        if "--for=condition=Established" not in w or not t or int(t.group(1)) < MIN_WAIT_TIMEOUT:
            out.append(f"`kubectl {w}` is not an Established wait with a timeout >= {MIN_WAIT_TIMEOUT}s")
    if any(c.startswith("apply") and c != APPLY_LINE for c in calls):
        out.append(f"the AppProject apply is not `kubectl {APPLY_LINE}`: {[c for c in calls if c.startswith('apply')][0]}")
    rc, err, applies, _, sleeps = run_block(argo, -1)
    if rc == 0:
        out.append("apply always failing returned rc 0 (final failure swallowed)")
    if not MIN_ATTEMPTS <= applies <= MAX_ATTEMPTS:
        out.append(f"apply always failing made {applies} attempts, want a bounded retry of {MIN_ATTEMPTS}..{MAX_ATTEMPTS}")
    if len(sleeps) < MIN_ATTEMPTS - 1 or any(not sl.isdigit() or int(sl) < MIN_SLEEP for sl in sleeps):
        out.append(f"retry sleeps {sleeps}, want >= {MIN_ATTEMPTS - 1} sleeps of >= {MIN_SLEEP}s")
    if ERROR_LINE not in err:
        out.append("the ERROR line is missing from stderr after the last attempt")
    if "STUB-STDERR" not in err:
        out.append("kubectl's stderr is not visible")
    rc, err, applies, _, _ = run_block(argo, 0, fail_waits=True)
    if rc != 0 or applies != 1:
        out.append(f"kubectl wait always failing but apply working: want rc 0 after 1 apply, got rc {rc} after {applies}")
    if "STUB-WAIT-STDERR" not in err or "WARN" not in err:
        out.append("a failing kubectl wait must print kubectl's stderr and a WARN")
    rc, err, applies, _, _ = run_block(argo, -1, fail_waits=True)
    if rc == 0 or ERROR_LINE not in err or applies < MIN_ATTEMPTS:
        out.append(f"kubectl wait and apply always failing: want nonzero with the ERROR line after >= {MIN_ATTEMPTS} applies, got rc {rc}, {applies} applies")
    return out


def run_loop_problems(phase2: str) -> list[str]:
    """Run the real CRITICAL_SCRIPTS array and run loop of 06 with stub scripts; a failing 13 must stop it."""
    m = re.search(r"^CRITICAL_SCRIPTS=\(.*?^for script in .*?^done$", phase2, re.S | re.M)
    if not m:
        return ["cannot extract the CRITICAL_SCRIPTS array and run loop from 06-phase2-start.sh"]
    scripts = re.findall(r'"([^"]+\.sh)"', re.search(r"^for script in ([^;]*); do", m.group(0), re.M).group(1))
    out = []
    for failing, want_rc_zero in ((None, True), ("13-argocd.sh", False)):
        with tempfile.TemporaryDirectory() as d:
            for name in scripts:
                f = Path(d, name)
                f.write_text(f'#!/bin/bash\necho {name} >> "{d}/ran.log"\n' + ("exit 1\n" if name == failing else "exit 0\n"))
            Path(d, "loop.sh").write_text(f'set -euo pipefail\nSCRIPT_DIR="{d}"\n' + m.group(0) + "\n")
            p = subprocess.run(["bash", str(Path(d, "loop.sh"))], capture_output=True, text=True, timeout=HANG_TIMEOUT)
            ran = Path(d, "ran.log").read_text().split()
            if want_rc_zero and (p.returncode != 0 or ran != scripts):
                out.append(f"run loop with every script passing: want rc 0 running all, got rc {p.returncode} after {ran}")
            if not want_rc_zero and (p.returncode == 0 or ran[-1:] != [failing] or "14-gitops-bootstrap.sh" in ran):
                out.append(f"run loop with a failing {failing}: want nonzero and no later script, got rc {p.returncode} after {ran}")
    return out


def problems(argo: str, phase2: str) -> list[str]:
    return static_problems(argo, phase2) + behaviour_problems(argo) + run_loop_problems(phase2)


def mutants(argo: str, phase2: str) -> dict[str, tuple[str, str]]:
    b = block(argo) or ""
    wait_loop = re.search(r"^for crd in .*?^done\n", b, re.S | re.M)
    wait_text = wait_loop.group(0) if wait_loop else "\x00"
    return {
        "drop the appprojects wait": (argo.replace("applications applicationsets appprojects", "applications applicationsets", 1), phase2),
        "drop the applicationsets wait": (argo.replace("applications applicationsets appprojects", "applications appprojects", 1), phase2),
        "drop the retry": (argo.replace("{1..12}", "{1..1}", 1), phase2),
        "unbounded retry": (argo.replace("{1..12}", "{1..200}", 1), phase2),
        "swallow the final failure": (argo.replace('the root Application would be rejected" >&2\n  exit 1', 'the root Application would be rejected" >&2\n  :', 1), phase2),
        "hide kubectl stderr": (argo.replace("argocd-projects.yaml; then", "argocd-projects.yaml 2>/dev/null; then", 1), phase2),
        "move the waits after the apply": (argo.replace(wait_text, "", 1).replace("# R500-END", wait_text + "# R500-END", 1), phase2),
        "drop the CRITICAL_SCRIPTS entry": (argo, phase2.replace('  "13-argocd.sh"\n', "", 1)),
        "wait failure aborts under set -e": (argo.replace(" ||\n    echo \"WARN: crd/${crd}.argoproj.io not Established; the AppProject apply retry decides\" >&2", "", 1), phase2),
        "wait failure silent": (argo.replace("not Established; the AppProject apply retry decides\" >&2", "x\" >/dev/null", 1), phase2),
        "sleep 0": (argo.replace("  sleep 5\ndone\nif [[ \"${appprojects_applied}", "  sleep 0\ndone\nif [[ \"${appprojects_applied}", 1), phase2),
        "only 3 attempts": (argo.replace("{1..12}", "{1..3}", 1), phase2),
        "wait timeout 0s": (argo.replace("--timeout=120s", "--timeout=0s", 1), phase2),
        "exit 0 before the block": (argo.replace("# R500-BEGIN", "exit 0\n# R500-BEGIN", 1), phase2),
        "block wrapped in if false": (argo.replace("# R500-BEGIN", "if false; then\n# R500-BEGIN", 1).replace("# R500-END", "# R500-END\nfi", 1), phase2),
        "apply in the wrong namespace": (argo.replace("kubectl apply -n devtools -f /home/vagrant/configs/gitops/resources/argocd-projects.yaml", "kubectl apply -n argocd -f /home/vagrant/configs/gitops/resources/argocd-projects.yaml", 1), phase2),
        "critical failure continues instead of exit": (argo, phase2.replace('phase2-platform"\n      exit 1', 'phase2-platform"\n      continue', 1)),
        "run 13 after 14": (argo, phase2.replace('"13-argocd.sh" "13-2-narwhal-portal-bindings.sh" "14-gitops-bootstrap.sh"', '"13-2-narwhal-portal-bindings.sh" "14-gitops-bootstrap.sh" "13-argocd.sh"', 1)),
    }


def main(argv: list[str]) -> int:
    argo, phase2 = ARGO.read_text(), PHASE2.read_text()
    found = problems(argo, phase2)
    for p in found:
        print(f"FAIL {p}")
    if found:
        return 1
    print("OK 13-argocd.sh waits for the three Argo CD CRDs, retries the AppProject apply (bounded, fail closed), and is critical before 14")
    if "--mutation-verify" in argv:
        for name, (a, p2) in mutants(argo, phase2).items():
            if (a, p2) == (argo, phase2):
                print(f"FAIL mutation '{name}' did not apply (anchor drifted)")
                return 1
            if not problems(a, p2):
                print(f"FAIL mutation '{name}' was not caught")
                return 1
            print(f"OK mutation caught: {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
