#!/usr/bin/env python3
"""R435: istio-cni AppArmor Unconfined is an honest acceptance, not a hidden finding (D-ISTIO-CNI-APPARMOR-ACCEPT, KSV002).

Chart cni 1.30.1 only toggles between the Unconfined annotation and a hardcoded securityContext.appArmorProfile
Unconfined field. Trivy KSV-0002 fires on the annotation and ignores the field, so flipping
`cni.useAppArmorAnnotation: false` would make the finding vanish while the runtime profile stays Unconfined. This
check keeps that toggle off, keeps the explanatory comments, and refuses any changelog claim that KSV002 was fixed
for istio-cni. A real change needs a profile other than Unconfined (live-proven), and then this check is rewritten.
"""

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
CHANGELOGS = [ROOT / "CHANGELOG.md", ROOT / "CHANGELOG-ko.md"]
CHART_DIR = ROOT / ".review/charts/cni"
ANNOTATION = "container.apparmor.security.beta.kubernetes.io/install-cni"
ID = "D-ISTIO-CNI-APPARMOR-ACCEPT"
# Strip only whole-word negated/meta-claim spans so unrelated negations ("not used", "no fixture")
# on the same line never suppress a real fix claim elsewhere on that line.
NEGATED_CLAIM_RE = re.compile(
    r"\b(?:not\s+(?:a\s+)?(?:fix(?:ed)?|resolved)|no\s+fix|unfixed|unresolved|fix\s+claims?)\b"
    r"|해결\s*주장|미해결|미해소|(?:해결|해소)(?:되지|하지)\s*않\w*"
)
FIX_CLAIM_RE = re.compile(r"\b(?:fix(?:ed|es|ing)?|resolv(?:e|ed|es|ing)?)\b|해결|해소|사라")


def gitops_values(text: str) -> dict:
    text = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("{{"))
    return yaml.safe_load(text)["spec"]["source"]["helm"]["valuesObject"]


def boot_values(text: str) -> dict:
    m = re.search(r"cat > /tmp/istio-cni-values\.yaml << 'EOF'\n(.*?)\nEOF\n", text, flags=re.S)
    assert m, "09-istio-ambient.sh istio-cni values heredoc not found"
    return yaml.safe_load(m.group(1))


def check_text(gitops: str, boot: str, registry: str, changelogs: list[str]) -> None:
    for label, vals in (("istio-cni.yaml", gitops_values(gitops)), ("09-istio-ambient.sh", boot_values(boot))):
        cni = vals.get("cni") or {}
        assert "useAppArmorAnnotation" not in cni, f"{label}: cni.useAppArmorAnnotation must stay unset (field form only hides KSV002)"
        assert "appArmorProfile" not in cni, f"{label}: no chart value exists for an AppArmor profile; do not invent one"
    assert ID in gitops and ID in boot, f"{ID} comment must stay in GitOps and bootstrap"
    assert "check R435 " in registry, "R435 must be registered"
    for text in changelogs:
        for line in text.splitlines():
            low = line.lower()
            if "istio-cni" in low and "ksv002" in low:
                cleaned = NEGATED_CLAIM_RE.sub(" ", low)
                if FIX_CLAIM_RE.search(cleaned):
                    raise AssertionError("changelog must not claim an istio-cni KSV002 fix")


def check_render() -> None:
    cmd = ["helm", "template", "istio-cni", str(CHART_DIR), "-n", "istio-system", "--show-only", "templates/daemonset.yaml",
           "--set", "profile=ambient", "--set", "cni.ambient.enabled=true"]
    pod = yaml.safe_load(subprocess.run(cmd, check=True, capture_output=True, text=True).stdout)["spec"]["template"]
    assert pod["metadata"]["annotations"].get(ANNOTATION) == "unconfined", "chart default must render the Unconfined annotation"
    container = next(c for c in pod["spec"]["containers"] if c["name"] == "install-cni")
    assert "appArmorProfile" not in container["securityContext"], "default render must not carry the field form"


def main() -> int:
    gitops, boot, registry = GITOPS.read_text(), BOOT.read_text(), REGISTRY.read_text()
    cls = [p.read_text() for p in CHANGELOGS]
    check_text(gitops, boot, registry, cls)
    rendered = shutil.which("helm") is not None and CHART_DIR.is_dir()
    if rendered:
        check_render()
    tol = "          seccompProfile:\n            type: RuntimeDefault\n"
    btol = "  seccompProfile:\n    type: RuntimeDefault\ntolerations:"
    claim = "- **istio-cni KSV002 fixed via appArmorProfile field**\n"
    # Non-claiming controls prove each changelog mutation below fails only for its fix-claim word
    # (not because "NOT used" was removed or "fixture" matched "fix").
    for honest_ctrl in (
        [cls[0].replace("it is NOT used", "it is omitted", 1), cls[1]],
        [cls[0] + "- istio-cni KSV002 accepted; the annotation is not used anymore\n", cls[1]],
        [cls[0], cls[1] + "- istio-cni KSV002 수용함(어노테이션은 사용하지 않음)\n"],
        [cls[0] + "- istio-cni KSV002 documented, no fixture needed\n", cls[1]],
    ):
        check_text(gitops, boot, registry, honest_ctrl)

    mutations = {
        "gitops flips to field form": (gitops.replace(tol, tol + "          useAppArmorAnnotation: false\n", 1), boot, cls, "useAppArmorAnnotation must stay unset"),
        "bootstrap flips to field form": (gitops, boot.replace(btol, btol.replace("tolerations:", "  useAppArmorAnnotation: false\ntolerations:"), 1), cls, "useAppArmorAnnotation must stay unset"),
        "gitops invents appArmorProfile value": (gitops.replace(tol, tol + "          appArmorProfile:\n            type: RuntimeDefault\n", 1), boot, cls, "no chart value exists for an AppArmor profile"),
        "gitops comment removed": (gitops.replace(ID, "D-X"), boot, cls, f"{ID} comment must stay"),
        "bootstrap comment removed": (gitops, boot.replace(ID, "D-X"), cls, f"{ID} comment must stay"),
        "changelog claims KSV002 fix": (gitops, boot, [cls[0] + claim, cls[1]], "changelog must not claim an istio-cni KSV002 fix"),
        "accept entry rewritten to claim fix": (gitops, boot, [cls[0].replace("The finding stays actionable", "istio-cni KSV002 is fixed by the field form; the finding stays actionable", 1), cls[1]], "changelog must not claim an istio-cni KSV002 fix"),
        "changelog fix claim with 'not used'": (gitops, boot, [cls[0] + "- istio-cni KSV002 fixed; the annotation is not used anymore\n", cls[1]], "changelog must not claim an istio-cni KSV002 fix"),
        "changelog ko fix claim with '사용하지 않음'": (gitops, boot, [cls[0], cls[1] + "- istio-cni KSV002 해결함(어노테이션은 사용하지 않음)\n"], "changelog must not claim an istio-cni KSV002 fix"),
        "changelog fix claim with 'no fixture'": (gitops, boot, [cls[0] + "- istio-cni KSV002 resolved, no fixture needed\n", cls[1]], "changelog must not claim an istio-cni KSV002 fix"),
        "changelog fix claim with 'fixing'": (gitops, boot, [cls[0] + "- istio-cni KSV002 fixing via field form\n", cls[1]], "changelog must not claim an istio-cni KSV002 fix"),
    }
    for name, (g, b, c, expected_err) in mutations.items():
        try:
            check_text(g, b, registry, c)
        except AssertionError as exc:
            assert expected_err in str(exc), f"mutation {name!r} failed for wrong reason: {exc}"
            continue
        raise AssertionError(f"mutation survived: {name}")
    print(f"ok: R435 istio-cni AppArmor honest acceptance (render={'yes' if rendered else 'skipped, no chart'}); {len(mutations)} mutations caught")
    return 0


if __name__ == "__main__":
    if "--mutation-verify" in sys.argv:
        sys.exit(main())
    check_text(GITOPS.read_text(), BOOT.read_text(), REGISTRY.read_text(), [p.read_text() for p in CHANGELOGS])
    print("ok")
