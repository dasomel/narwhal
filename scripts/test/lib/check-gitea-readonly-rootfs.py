#!/usr/bin/env python3
"""R434: Gitea containers run with readOnlyRootFilesystem (D-GITEA-ROFS, KSV014)."""

from __future__ import annotations

import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "scripts/cluster/12-gitea.sh"
REGISTRY = ROOT / "scripts/test/regression-check-kakao.sh"
CHART_DIR = ROOT / ".review/charts/gitea"
FLAG = "--set containerSecurityContext.readOnlyRootFilesystem=true"
RECREATE = "--set strategy.type=Recreate"
CONTAINERS = {"init-directories", "init-app-ini", "configure-gitea", "gitea"}


def helm_block(text: str) -> str:
    m = re.search(r'helm upgrade --install gitea .*?--timeout=600s', text, flags=re.S)
    assert m, "helm upgrade --install gitea block not found"
    return m.group(0)


def check_text(script: str) -> None:
    block = helm_block(script)
    assert block.count(FLAG) == 1, "bootstrap must set containerSecurityContext.readOnlyRootFilesystem=true exactly once"
    assert block.count(RECREATE) == 1, "helm block must set strategy.type=Recreate exactly once (no two-pod LevelDB lock fight)"
    assert "readOnlyRootFilesystem=false" not in script, "readOnlyRootFilesystem must never be set false"
    assert "D-GITEA-ROFS" in script, "D-GITEA-ROFS decision comment missing"
    assert "extraVolumes[0].name=narwhal-ca" in block, "narwhal-ca CA mount must stay (read-only mount survives rofs)"


def render(script: str) -> list[dict]:
    block = helm_block(script).replace("\\\n", " ")
    block = re.sub(r"\$\{[^}]*\}", "x", block)
    block = re.sub(r"\$\(chart gitea\)", "x", block)
    toks = shlex.split(block)
    sets = []
    i = 0
    while i < len(toks):
        if toks[i] in ("--set", "--set-string"):
            sets += [toks[i], toks[i + 1]]
            i += 2
        else:
            i += 1
    out = subprocess.run(
        ["helm", "template", "gitea", str(CHART_DIR), "--namespace", "devtools", *sets],
        check=True, capture_output=True, text=True,
    ).stdout
    return [d for d in yaml.safe_load_all(out) if d]


def check_render(docs: list[dict]) -> None:
    dep = next(d for d in docs if d.get("kind") == "Deployment" and d["metadata"]["name"] == "gitea")
    spec = dep["spec"]["template"]["spec"]
    seen = set()
    for c in spec["initContainers"] + spec["containers"]:
        seen.add(c["name"])
        assert c["securityContext"].get("readOnlyRootFilesystem") is True, f"{c['name']}: rofs not true"
        mounts = {m["mountPath"] for m in c.get("volumeMounts", [])}
        assert {"/tmp", "/data"} <= mounts, f"{c['name']}: /tmp and /data writable mounts required, got {sorted(mounts)}"
    assert dep["spec"]["strategy"]["type"] == "Recreate", "rendered Deployment strategy must be Recreate"
    assert seen == CONTAINERS, f"unexpected container set {sorted(seen)}"
    vols = {v["name"]: v for v in spec["volumes"]}
    assert "emptyDir" in vols["temp"], "/tmp must be an emptyDir"
    env = {e["name"]: e.get("value") for e in spec["containers"][0]["env"]}
    assert env.get("GITEA_TEMP") == "/tmp/gitea" and env.get("GITEA_WORK_DIR") == "/data", "writable env paths drifted"
    assert (env.get("HOME") or "").startswith("/data"), "HOME must stay on the /data PVC"


def main() -> int:
    script = SCRIPT.read_text()
    check_text(script)
    assert "check R434 " in REGISTRY.read_text(), "R434 must be registered"
    rendered = False
    if shutil.which("helm") and CHART_DIR.is_dir():
        check_render(render(script))
        rendered = True
    mutations = {
        "removed flag": script.replace(FLAG, "--set containerSecurityContext.runAsGroup=1000", 1),
        "flag false": script.replace(FLAG, "--set containerSecurityContext.readOnlyRootFilesystem=false", 1),
        "removed decision id": script.replace("D-GITEA-ROFS", "D-GITEA-X"),
        "removed Recreate": script.replace(RECREATE + " \\\n  ", "", 1),
        "Recreate set to RollingUpdate": script.replace(RECREATE, "--set strategy.type=RollingUpdate", 1),
        "flag duplicated": script.replace(FLAG, FLAG + " \\\n  " + FLAG, 1),
    }
    for name, mutated in mutations.items():
        try:
            check_text(mutated)
        except AssertionError:
            continue
        raise AssertionError(f"mutation survived: {name}")
    if rendered:
        docs = render(script)
        for d in docs:
            if d.get("kind") == "Deployment":
                for c in d["spec"]["template"]["spec"]["containers"]:
                    c["securityContext"].pop("readOnlyRootFilesystem", None)
        try:
            check_render(docs)
        except AssertionError:
            pass
        else:
            raise AssertionError("mutation survived: render check ignores rofs")
    print(f"ok: R434 gitea rofs (render={'yes' if rendered else 'skipped, no chart'}); {len(mutations)} text mutations caught")
    return 0


if __name__ == "__main__":
    if "--mutation-verify" in sys.argv:
        sys.exit(main())
    check_text(SCRIPT.read_text())
    print("ok")
