#!/usr/bin/env python3
"""R435: istio-cni-node sets AppArmor Unconfined via securityContext.appArmorProfile, not the annotation (D-ISTIO-CNI-APPARMOR-FIELD, KSV002)."""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
GITOPS = ROOT / "gitops/charts/narwhal-apps/templates/istio-cni.yaml"
BOOT = ROOT / "scripts/cluster/09-istio-ambient.sh"
REGISTRY = ROOT / "scripts/test/regression-check-kakao.sh"
CHART_DIR = ROOT / ".review/charts/cni"
ANNOTATION = "container.apparmor.security.beta.kubernetes.io/install-cni"


def gitops_values(text: str) -> dict:
    text = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("{{"))
    return yaml.safe_load(text)["spec"]["source"]["helm"]["valuesObject"]


def boot_values(text: str) -> dict:
    m = re.search(r"cat > /tmp/istio-cni-values\.yaml << 'EOF'\n(.*?)\nEOF\n", text, flags=re.S)
    assert m, "09-istio-ambient.sh istio-cni values heredoc not found"
    return yaml.safe_load(m.group(1))


def check_text(gitops: str, boot: str, registry: str) -> None:
    for label, vals in (("istio-cni.yaml", gitops_values(gitops)), ("09-istio-ambient.sh", boot_values(boot))):
        assert (vals.get("cni") or {}).get("useAppArmorAnnotation") is False, f"{label}: cni.useAppArmorAnnotation must be false"
    assert "D-ISTIO-CNI-APPARMOR-FIELD" in gitops, "GitOps decision comment missing"
    assert "D-ISTIO-CNI-APPARMOR-FIELD" in boot, "bootstrap decision comment missing"
    assert "check R435 " in registry, "R435 must be registered"


def render(values: dict) -> dict:
    cmd = ["helm", "template", "istio-cni", str(CHART_DIR), "-n", "istio-system", "--show-only", "templates/daemonset.yaml", "-f", "-"]
    out = subprocess.run(cmd, input=yaml.safe_dump(values), check=True, capture_output=True, text=True).stdout
    return yaml.safe_load(out)


def check_render(values: dict) -> None:
    pod = render(values)["spec"]["template"]
    assert ANNOTATION not in (pod["metadata"].get("annotations") or {}), "AppArmor annotation must not render"
    container = next(c for c in pod["spec"]["containers"] if c["name"] == "install-cni")
    assert container["securityContext"].get("appArmorProfile") == {"type": "Unconfined"}, "appArmorProfile Unconfined must render"
    assert container["securityContext"].get("privileged") is False, "install-cni must stay non-privileged"


def main() -> int:
    gitops, boot, registry = GITOPS.read_text(), BOOT.read_text(), REGISTRY.read_text()
    check_text(gitops, boot, registry)
    rendered = shutil.which("helm") is not None and CHART_DIR.is_dir()
    if rendered:
        check_render(gitops_values(gitops))
        check_render(boot_values(boot))
        bad = gitops_values(gitops)
        bad["cni"]["useAppArmorAnnotation"] = True
        try:
            check_render(bad)
        except AssertionError:
            pass
        else:
            raise AssertionError("mutation survived: annotation form passes the render check")
    mutations = {
        "gitops key removed": (gitops.replace("          useAppArmorAnnotation: false\n", "", 1), boot),
        "gitops true": (gitops.replace("useAppArmorAnnotation: false", "useAppArmorAnnotation: true", 1), boot),
        "bootstrap key removed": (gitops, boot.replace("  useAppArmorAnnotation: false\n", "", 1)),
        "bootstrap true": (gitops, boot.replace("useAppArmorAnnotation: false", "useAppArmorAnnotation: true", 1)),
        "bootstrap decision id dropped": (gitops, boot.replace("D-ISTIO-CNI-APPARMOR-FIELD", "D-X")),
    }
    for name, (g, b) in mutations.items():
        try:
            check_text(g, b, registry)
        except (AssertionError, KeyError):
            continue
        raise AssertionError(f"mutation survived: {name}")
    print(f"ok: R435 istio-cni appArmorProfile field (render={'yes' if rendered else 'skipped, no chart'}); {len(mutations)} text mutations caught")
    return 0


if __name__ == "__main__":
    if "--mutation-verify" in sys.argv:
        sys.exit(main())
    check_text(GITOPS.read_text(), BOOT.read_text(), REGISTRY.read_text())
    print("ok")
