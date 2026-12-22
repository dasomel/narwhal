#!/usr/bin/env python3
"""R500 (D-ARGO-CRD-ESTABLISHED): 13-argocd.sh waits for the Argo CD CRDs and retries the AppProject apply.

A clean install once failed right after the install manifest was applied with
`no matches for kind "AppProject" in version "argoproj.io/v1alpha1"`; Phase 2 continued, so only
AppProject `default` existed and every Application was rejected. The cause (CRD establishment /
discovery lag) is inferred from the message and timing, not proven. Asserted here:
  - the applications, applicationsets and appprojects CRDs are waited on (Established), after the
    install apply and before the AppProject apply, and the repo path of the apply is unchanged;
  - the real R500 block of 13-argocd.sh, run with a stub kubectl and sleep on PATH, returns 0 when
    the apply fails twice and then succeeds, and returns nonzero after a bounded number of attempts
    with the ERROR line and kubectl's stderr visible when it always fails;
  - 13-argocd.sh is in CRITICAL_SCRIPTS and the run loop runs it before 14-gitops-bootstrap.sh.
No cluster is touched. --mutation-verify proves each assertion fails on a mutated copy.

Usage: check-argocd-appproject-crd-wait.py [--mutation-verify]
"""
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
ARGO = ROOT / "scripts/cluster/13-argocd.sh"
PHASE2 = ROOT / "scripts/cluster/06-phase2-start.sh"
CRDS = {"applications", "applicationsets", "appprojects"}
PROJECTS_PATH = "gitops/resources/argocd-projects.yaml"
ERROR_LINE = "ERROR: could not create the AppProjects; every Application would be rejected"
MAX_ATTEMPTS = 20

STUB_KUBECTL = """#!/bin/bash
echo "$*" >> "$STUB_DIR/kubectl.log"
case "$1" in
  wait) exit 0 ;;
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


def static_problems(argo: str, phase2: str) -> list[str]:
    out = []
    b = block(argo)
    if b is None:
        return ["13-argocd.sh lacks the R500-BEGIN/R500-END block"]
    loop = re.search(
        r'^for crd in ([a-z ]+); do\n\s*kubectl wait --for=condition=Established "crd/\$\{crd\}\.argoproj\.io" --timeout=\d+s\ndone$',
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


def run_block(argo: str, fail_applies: int) -> tuple[int, str, int, int]:
    """Run the real R500 block with stub kubectl/sleep; return rc, stderr, apply count, sleep count."""
    with tempfile.TemporaryDirectory() as d:
        bindir = Path(d, "bin")
        bindir.mkdir()
        for name, body in (("kubectl", STUB_KUBECTL), ("sleep", STUB_SLEEP)):
            (bindir / name).write_text(body)
            (bindir / name).chmod(0o755)
        script = Path(d, "block.sh")
        script.write_text("#!/bin/bash\nset -euo pipefail\n" + (block(argo) or "exit 99\n"))
        env = dict(os.environ, PATH=f"{bindir}:{os.environ['PATH']}", STUB_DIR=d, FAIL_APPLIES=str(fail_applies))
        p = subprocess.run(["bash", str(script)], env=env, capture_output=True, text=True, timeout=60)

        def lines(name):
            f = Path(d, name)
            return len(f.read_text().splitlines()) if f.exists() else 0

        applies = int(Path(d, "applies").read_text()) if Path(d, "applies").exists() else 0
        return p.returncode, p.stderr, applies, lines("sleep.log")


def behaviour_problems(argo: str) -> list[str]:
    out = []
    rc, err, applies, _ = run_block(argo, 2)
    if rc != 0 or applies != 3:
        out.append(f"apply failing twice then succeeding: want rc 0 after 3 applies, got rc {rc} after {applies}")
    rc, err, applies, sleeps = run_block(argo, -1)
    if rc == 0:
        out.append("apply always failing returned rc 0 (final failure swallowed)")
    if not 2 < applies <= MAX_ATTEMPTS:
        out.append(f"apply always failing made {applies} attempts, want a retry bounded at <= {MAX_ATTEMPTS}")
    if sleeps > MAX_ATTEMPTS:
        out.append(f"{sleeps} sleeps, want <= {MAX_ATTEMPTS}")
    if ERROR_LINE not in err:
        out.append("the ERROR line is missing from stderr after the last attempt")
    if "STUB-STDERR" not in err:
        out.append("kubectl's stderr is not visible")
    return out


def problems(argo: str, phase2: str) -> list[str]:
    return static_problems(argo, phase2) + behaviour_problems(argo)


def mutants(argo: str, phase2: str) -> dict[str, tuple[str, str]]:
    b = block(argo) or ""
    wait_loop = re.search(r"^for crd in .*?^done\n", b, re.S | re.M)
    wait_text = wait_loop.group(0) if wait_loop else "\x00"
    return {
        "drop the appprojects wait": (argo.replace("applications applicationsets appprojects", "applications applicationsets", 1), phase2),
        "drop the applicationsets wait": (argo.replace("applications applicationsets appprojects", "applications appprojects", 1), phase2),
        "drop the retry": (argo.replace("{1..12}", "{1..1}", 1), phase2),
        "unbounded retry": (argo.replace("{1..12}", "{1..200}", 1), phase2),
        "swallow the final failure": (argo.replace('every Application would be rejected" >&2\n  exit 1', 'every Application would be rejected" >&2\n  :', 1), phase2),
        "hide kubectl stderr": (argo.replace("argocd-projects.yaml; then", "argocd-projects.yaml 2>/dev/null; then", 1), phase2),
        "move the waits after the apply": (argo.replace(wait_text, "", 1).replace("# R500-END", wait_text + "# R500-END", 1), phase2),
        "drop the CRITICAL_SCRIPTS entry": (argo, phase2.replace('  "13-argocd.sh"\n', "", 1)),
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
