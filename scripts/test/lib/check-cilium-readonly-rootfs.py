#!/usr/bin/env python3
"""R436: readOnlyRootFilesystem on hubble-relay, hubble-ui frontend/backend and cilium-operator (D-CILIUM-RO-ROOTFS)."""

from __future__ import annotations

import copy
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
FILES = {
    "cni": ROOT / "scripts/cluster/03-cni-install.sh",
    "ops": ROOT / "scripts/ops/reconcile-cilium-hardening.sh",
    "reg": ROOT / "scripts/test/regression-check-kakao.sh",
}
RO_FLAGS = (
    "hubble.relay.securityContext.readOnlyRootFilesystem=true",
    "hubble.ui.frontend.securityContext.readOnlyRootFilesystem=true",
    "hubble.ui.backend.securityContext.readOnlyRootFilesystem=true",
    "operator.securityContext.readOnlyRootFilesystem=true",
)
# Both images set GOPS_CONFIG_DIR=/home/gops and the gops cell is fatal when it cannot write there.
GOPS_FLAGS = (
    '--set "hubble.relay.extraVolumes[0].name=gops"',
    '--set "hubble.relay.extraVolumes[0].emptyDir.sizeLimit=16Mi"',
    '--set "hubble.relay.extraVolumeMounts[0].name=gops"',
    '--set "hubble.relay.extraVolumeMounts[0].mountPath=/home/gops"',
    '--set "operator.extraVolumes[1].name=gops"',
    '--set "operator.extraVolumes[1].emptyDir.sizeLimit=16Mi"',
    '--set "operator.extraVolumeMounts[1].name=gops"',
    '--set "operator.extraVolumeMounts[1].mountPath=/home/gops"',
)
GOPS_VOLUME = {"name": "gops", "emptyDir": {"sizeLimit": "16Mi"}}
GOPS_MOUNT = {"name": "gops", "mountPath": "/home/gops"}
# (deployment template, container) -> must render readOnlyRootFilesystem=true
TARGETS = (
    ("templates/hubble-relay/deployment.yaml", "hubble-relay"),
    ("templates/hubble-ui/deployment.yaml", "frontend"),
    ("templates/hubble-ui/deployment.yaml", "backend"),
    ("templates/cilium-operator/deployment.yaml", "cilium-operator"),
)


def _find_cilium_chart() -> Path | None:
    candidates = [
        ROOT / ".review/charts/cilium-1.19.4.tgz",
        *sorted((ROOT.parent / "narwhal").glob("narwhal-airgap-bundle-*/charts/cilium-1.19.4.tgz")),
    ]
    return next((p for p in candidates if p.is_file()), None)


def _install_block(cni_text: str) -> str | None:
    m = re.search(r'cilium install --version "\$\{CILIUM_VERSION\}"\s*\\\n(.*?)\n\s*\}', cni_text, flags=re.S)
    return m.group(1) if m else None


def _set_args(block: str, drop_ro: bool = False) -> list[str]:
    args: list[str] = []
    for q, p in re.findall(r'--set\s+"([^"]+)"|--set\s+(\S+)', block):
        expr = (q or p).replace("${K8S_API_SERVER}", "192.168.56.100").replace("${POD_NETWORK_CIDR}", "10.244.0.0/16")
        if drop_ro and "readOnlyRootFilesystem" in expr:
            continue
        args.extend(["--set", expr])
    return args


def _render(helm: str, chart_dir: Path, template: str, extra: list[str]) -> list[dict]:
    res = subprocess.run(
        [helm, "template", "cilium", str(chart_dir / "cilium"), "-n", "kube-system", "-s", template, *extra],
        capture_output=True, text=True,
    )
    if res.returncode != 0:
        raise RuntimeError(f"helm template {template} failed: {res.stderr.strip()}")
    return [d for d in yaml.safe_load_all(res.stdout) if isinstance(d, dict)]


def _verify_render(cni_text: str, ops_text: str) -> list[str]:
    chart, helm = _find_cilium_chart(), shutil.which("helm")
    if chart is None or helm is None:
        return []
    block = _install_block(cni_text)
    if block is None:
        return ["missing cilium install block for helm template"]
    errs: list[str] = []
    with tempfile.TemporaryDirectory() as td:
        chart_dir = Path(td)
        subprocess.run(["tar", "xzf", str(chart), "-C", str(chart_dir)], check=True)
        overlay_raw = ops_text.split("cat > \"${WORK}/hardening-overlay.yaml\" <<'EOF'\n", 1)[1].split("\nEOF\n", 1)[0]
        overlay = Path(td) / "overlay.yaml"
        overlay.write_text(overlay_raw, encoding="utf-8")
        for label, extra in (("bootstrap", _set_args(block)), ("reconcile", ["--set", "hubble.relay.enabled=true", "--set", "hubble.ui.enabled=true", "-f", str(overlay)])):
            for template, container in TARGETS:
                try:
                    docs = _render(helm, chart_dir, template, extra)
                except RuntimeError as e:
                    errs.append(f"{label}: {e}")
                    continue
                dep = next((d for d in docs if d.get("kind") == "Deployment"), None)
                cont = next((c for c in dep["spec"]["template"]["spec"]["containers"] if c["name"] == container), None) if dep else None
                sc = (cont or {}).get("securityContext") or {}
                if sc.get("readOnlyRootFilesystem") is not True:
                    errs.append(f"{label}: {container} readOnlyRootFilesystem={sc.get('readOnlyRootFilesystem')!r}")
                if sc.get("allowPrivilegeEscalation") is not False:
                    errs.append(f"{label}: {container} lost allowPrivilegeEscalation=false: {sc!r}")
                if container != "hubble-relay" and (sc.get("capabilities") or {}).get("drop") != ["ALL"]:
                    errs.append(f"{label}: {container} lost capabilities drop ALL: {sc!r}")
                if container == "hubble-relay" and (sc.get("runAsNonRoot") is not True or sc.get("runAsUser") != 65532):
                    errs.append(f"{label}: hubble-relay lost runAsNonRoot/65532: {sc!r}")
                if container in ("hubble-relay", "cilium-operator"):
                    vols = [v for v in dep["spec"]["template"]["spec"].get("volumes") or [] if v.get("name") == "gops"]
                    mnts = [m for m in cont.get("volumeMounts") or [] if m.get("name") == "gops"]
                    if vols != [GOPS_VOLUME] or mnts != [GOPS_MOUNT]:
                        errs.append(f"{label}: {container} gops emptyDir mismatch: {vols!r} {mnts!r}")
                if container == "frontend":
                    mounts = [m["mountPath"] for m in cont.get("volumeMounts") or []]
                    if "/tmp" not in mounts:
                        errs.append(f"{label}: frontend lost the /tmp emptyDir nginx needs under a read-only rootfs")
        # The agent DaemonSet must not change (a change restarts the CNI): render it with and without the RO flags.
        with_ro = _render(helm, chart_dir, "templates/cilium-agent/daemonset.yaml", _set_args(block))
        without = _render(helm, chart_dir, "templates/cilium-agent/daemonset.yaml", _set_args(block, drop_ro=True))
        if with_ro != without or not with_ro:
            errs.append("cilium agent DaemonSet differs with the readOnlyRootFilesystem flags (would restart the CNI)")
    return errs


def check(texts: dict[str, str], *, render: bool = False) -> list[str]:
    errors: list[str] = []
    cni, ops, reg = texts["cni"], texts["ops"], texts["reg"]
    if "D-CILIUM-RO-ROOTFS" not in cni:
        errors.append("03-cni-install.sh missing D-CILIUM-RO-ROOTFS comment")
    if "D-CILIUM-RO-ROOTFS" not in ops:
        errors.append("reconcile-cilium-hardening.sh missing D-CILIUM-RO-ROOTFS comment")
    block = _install_block(cni)
    if block is None:
        return [*errors, "03-cni-install.sh missing cilium install block"]
    for flag in RO_FLAGS:
        if f"--set {flag} " not in block:
            errors.append(f"03-cni-install.sh cilium install block missing --set {flag}")
    for flag in GOPS_FLAGS:
        if flag not in block:
            errors.append(f"03-cni-install.sh cilium install block missing {flag}")
    parts = ops.split("cat > \"${WORK}/hardening-overlay.yaml\" <<'EOF'\n", 1)
    if len(parts) != 2 or "\nEOF\n" not in parts[1]:
        return [*errors, "reconcile-cilium-hardening.sh missing hardening-overlay.yaml heredoc"]
    overlay = yaml.safe_load(parts[1].split("\nEOF\n", 1)[0]) or {}
    hubble = overlay.get("hubble") or {}
    paths = {
        "hubble.relay": (hubble.get("relay") or {}).get("securityContext"),
        "hubble.ui.frontend": ((hubble.get("ui") or {}).get("frontend") or {}).get("securityContext"),
        "hubble.ui.backend": ((hubble.get("ui") or {}).get("backend") or {}).get("securityContext"),
        "operator": (overlay.get("operator") or {}).get("securityContext"),
    }
    relay = hubble.get("relay") or {}
    if relay.get("extraVolumes") != [GOPS_VOLUME] or relay.get("extraVolumeMounts") != [GOPS_MOUNT]:
        errors.append("overlay hubble.relay lacks the gops emptyDir volume/mount")
    op_overlay = overlay.get("operator") or {}
    if GOPS_VOLUME not in (op_overlay.get("extraVolumes") or []) or GOPS_MOUNT not in (op_overlay.get("extraVolumeMounts") or []):
        errors.append("overlay operator lacks the gops emptyDir volume/mount")
    for name, sc in paths.items():
        if (sc or {}).get("readOnlyRootFilesystem") is not True:
            errors.append(f"overlay {name}.securityContext.readOnlyRootFilesystem is not true")
    for name in ("hubble.ui.frontend", "hubble.ui.backend"):
        if (paths[name] or {}).get("capabilities", {}).get("drop") != ["ALL"]:
            errors.append(f"overlay {name}.securityContext lost capabilities drop ALL")
    if "check R436 " not in reg or "check-cilium-readonly-rootfs.py --mutation-verify" not in reg:
        errors.append("regression-check-kakao.sh must register R436 with --mutation-verify")
    if render:
        errors.extend(_verify_render(cni, ops))
    return errors


MUTATIONS: tuple[tuple[str, str, str, str], ...] = (
    ("cni drops relay flag", "cni", "      --set hubble.relay.securityContext.readOnlyRootFilesystem=true \\\n", ""),
    ("cni drops frontend flag", "cni", "      --set hubble.ui.frontend.securityContext.readOnlyRootFilesystem=true \\\n", ""),
    ("cni drops backend flag", "cni", "      --set hubble.ui.backend.securityContext.readOnlyRootFilesystem=true \\\n", ""),
    ("cni drops operator flag", "cni", "      --set operator.securityContext.readOnlyRootFilesystem=true \\\n", ""),
    ("cni flips operator flag to false", "cni", "operator.securityContext.readOnlyRootFilesystem=true", "operator.securityContext.readOnlyRootFilesystem=false"),
    ("cni drops decision comment", "cni", "D-CILIUM-RO-ROOTFS", "REMOVED-DECISION"),
    ("ops drops relay key", "ops", "  relay:\n    securityContext:\n      readOnlyRootFilesystem: true\n", "  relay:\n"),
    ("ops frontend key false", "ops", "            - ALL\n        readOnlyRootFilesystem: true\n    backend:", "            - ALL\n        readOnlyRootFilesystem: false\n    backend:"),
    ("ops drops backend key", "ops", "            - ALL\n        readOnlyRootFilesystem: true\noperator:", "            - ALL\noperator:"),
    ("ops drops operator key", "ops", "operator:\n  securityContext:\n    readOnlyRootFilesystem: true\n", "operator:\n"),
    ("ops drops frontend drop ALL", "ops", "    frontend:\n      securityContext:\n        capabilities:\n          drop:\n            - ALL\n", "    frontend:\n      securityContext:\n"),
    ("ops drops decision comment", "ops", "D-CILIUM-RO-ROOTFS", "REMOVED-DECISION"),
    ("cni drops relay gops volume", "cni", '      --set "hubble.relay.extraVolumes[0].name=gops" \\\n', ""),
    ("cni relay gops wrong path", "cni", "hubble.relay.extraVolumeMounts[0].mountPath=/home/gops", "hubble.relay.extraVolumeMounts[0].mountPath=/tmp/gops"),
    ("cni drops operator gops mount", "cni", '      --set "operator.extraVolumeMounts[1].mountPath=/home/gops" \\\n', ""),
    ("cni operator gops sizeLimit drifts", "cni", "operator.extraVolumes[1].emptyDir.sizeLimit=16Mi", "operator.extraVolumes[1].emptyDir.sizeLimit=32Mi"),
    ("ops drops relay gops block", "ops", "    extraVolumes:\n      - name: gops\n        emptyDir:\n          sizeLimit: 16Mi\n    extraVolumeMounts:\n      - name: gops\n        mountPath: /home/gops\n", ""),
    ("ops operator gops wrong path", "ops", "    - name: gops\n      mountPath: /home/gops", "    - name: gops\n      mountPath: /home/other"),
    ("reg drops R436 wiring", "reg", "check R436 ", "check R9999 "),
)


def main() -> int:
    texts = {k: p.read_text(encoding="utf-8") for k, p in FILES.items()}
    errors = check(texts, render=True)
    rendered = _find_cilium_chart() is not None and shutil.which("helm") is not None
    if not rendered and os.environ.get("R436_REQUIRE_RENDER") == "1":
        errors.append("chart render required (R436_REQUIRE_RENDER=1) but cilium-1.19.4.tgz or helm is missing")
    note = "" if rendered else " [chart render skipped: cilium-1.19.4.tgz or helm not found]"
    if errors:
        print("FAIL: " + "; ".join(errors), file=sys.stderr)
        return 1
    if "--mutation-verify" in sys.argv:
        for label, key, old, new in MUTATIONS:
            mutated = copy.deepcopy(texts)
            if old not in mutated[key]:
                print(f"FAIL: mutation target missing: {label}", file=sys.stderr)
                return 1
            mutated[key] = mutated[key].replace(old, new, 1)
            if not (check(mutated) or check(mutated, render=True)):
                print(f"FAIL: mutation escaped: {label}", file=sys.stderr)
                return 1
        print(f"PASS: R436 cilium read-only rootfs parity & render ({len(MUTATIONS)} mutations rejected){note}")
        return 0
    print(f"PASS: R436 cilium read-only rootfs parity & render{note}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
