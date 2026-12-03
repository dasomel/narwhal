#!/usr/bin/env python3
"""R431: cilium-operator /var/run/cilium emptyDir mount for non-root Hive shell.sock (D-CILIUM-OP-RUNDIR)."""

from __future__ import annotations

import copy
import io
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
FILES = {
    "cni": ROOT / "scripts/cluster/03-cni-install.sh",
    "ops": ROOT / "scripts/ops/reconcile-cilium-hardening.sh",
    "reg": ROOT / "scripts/test/regression-check-kakao.sh",
}

# D-CILIUM-RO-ROOTFS (R436) appends the gops emptyDir at index 1; cilium-run stays first.
EXPECTED_VOLUMES = [
    {"name": "cilium-run", "emptyDir": {"sizeLimit": "16Mi"}},
    {"name": "gops", "emptyDir": {"sizeLimit": "16Mi"}},
]
EXPECTED_MOUNTS = [
    {"name": "cilium-run", "mountPath": "/var/run/cilium"},
    {"name": "gops", "mountPath": "/home/gops"},
]
REQUIRED_CNI_FLAGS = (
    '--set "operator.extraVolumes[0].name=cilium-run"',
    '--set "operator.extraVolumes[0].emptyDir.sizeLimit=16Mi"',
    '--set "operator.extraVolumeMounts[0].name=cilium-run"',
    '--set "operator.extraVolumeMounts[0].mountPath=/var/run/cilium"',
)


def _find_cilium_chart() -> Path | None:
    candidates = [
        ROOT / ".review/charts/cilium-1.19.4.tgz",
        *sorted((ROOT.parent / "narwhal").glob("narwhal-airgap-bundle-*/charts/cilium-1.19.4.tgz")),
    ]
    for p in candidates:
        if p.is_file():
            return p
    return None


def _extract_cni_install_block(cni_text: str) -> str | None:
    m = re.search(r'cilium install --version "\$\{CILIUM_VERSION\}"\s*\\\n(.*?)\n\s*\}', cni_text, flags=re.S)
    return m.group(1) if m else None


def _parse_cni_operator_Indexed(install_block: str, field: str) -> list[dict]:
    items: dict[int, dict] = {}
    pat = re.compile(rf'--set\s+"?operator\.{re.escape(field)}\[(\d+)\]\.([^"=\s]+)=([^"\s]*)"?')
    for m in pat.finditer(install_block):
        idx = int(m.group(1))
        key_path = m.group(2).split(".")
        raw_val = m.group(3)
        val: object = True if raw_val == "true" else False if raw_val == "false" else raw_val
        cur = items.setdefault(idx, {})
        for part in key_path[:-1]:
            nxt = cur.get(part)
            if not isinstance(nxt, dict):
                nxt = {}
                cur[part] = nxt
            cur = nxt
        cur[key_path[-1]] = val
    return [items[i] for i in sorted(items)]


def _make_dummy_chart_tgz(dest: Path) -> None:
    with tarfile.open(dest, "w:gz") as tf:
        data = b"apiVersion: v2\nname: cilium\nversion: 1.19.4\n"
        info = tarfile.TarInfo("cilium/Chart.yaml")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))


def _verify_ops_and_render(cni_text: str, ops_text: str, *, render_helm: bool) -> list[str]:
    if shutil.which("yq") is None:
        return ["yq v4 is required for R431 ops merge check"]
    errs: list[str] = []
    live_fixture = {
        "kubeProxyReplacement": True,
        "k8sServiceHost": "192.168.56.100",
        "k8sServicePort": 6443,
        "operator": {
            "replicas": 2,
            "resources": {"requests": {"cpu": "50m", "memory": "128Mi"}, "limits": {"memory": "512Mi"}},
            "image": {"useDigest": False},
        },
    }
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        ops_path = tmp / "reconcile-cilium-hardening.sh"
        ops_path.write_text(ops_text, encoding="utf-8")
        ops_path.chmod(0o755)
        chart_tgz = tmp / "cilium-1.19.4.tgz"
        _make_dummy_chart_tgz(chart_tgz)
        live_yaml = tmp / "live.yaml"
        captured = tmp / "captured.yaml"
        stub_helm = tmp / "helm"
        stub_helm.write_text(
            f'#!/bin/bash\nset -euo pipefail\n'
            f'if [ "$1" = "get" ] && [ "$2" = "values" ]; then cat "{live_yaml}"; exit 0; fi\n'
            f'if [ "$1" = "upgrade" ]; then\n'
            f'  while [ "$#" -gt 0 ]; do\n'
            f'    if [ "$1" = "-f" ]; then cp "$2" "{captured}"; shift 2; continue; fi\n'
            f'    shift\n'
            f'  done\n'
            f'  exit 0\n'
            f'fi\nexit 1\n',
            encoding="utf-8",
        )
        stub_helm.chmod(0o755)
        stub_ok = tmp / "ok"
        stub_ok.write_text("#!/bin/bash\nexit 0\n", encoding="utf-8")
        stub_ok.chmod(0o755)
        # D-CILIUM-ROUTING-GUARD reads the live cilium-config; answer with the baseline so the guard passes.
        stub_kubectl = tmp / "kubectl"
        stub_kubectl.write_text(
            "#!/bin/bash\ncase \"$*\" in\n"
            "  *routing-mode*) printf tunnel ;;\n  *tunnel-protocol*) printf vxlan ;;\n"
            "  *kube-proxy-replacement*) printf true ;;\nesac\nexit 0\n",
            encoding="utf-8",
        )
        stub_kubectl.chmod(0o755)
        env = {
            **os.environ,
            "FINDMNT": str(stub_ok),
            "HELM": str(stub_helm),
            "KUBECTL": str(stub_kubectl),
            "CILIUM_CLI": str(tmp / "none"),
            "CILIUM_CHART_TGZ": str(chart_tgz),
        }

        live_yaml.write_text(yaml.safe_dump(live_fixture, sort_keys=False), encoding="utf-8")
        r1 = subprocess.run(["bash", str(ops_path), "--dry-run"], capture_output=True, text=True, env=env)
        if r1.returncode != 0 or not captured.is_file():
            return [f"reconcile-cilium-hardening.sh --dry-run failed: {r1.stderr.strip()}"]
        merged = yaml.safe_load(captured.read_text(encoding="utf-8")) or {}
        op = merged.get("operator") or {}
        if op.get("replicas") != 2 or op.get("resources") != live_fixture["operator"]["resources"]:
            errs.append(f"ops merge dropped existing operator fields: {op!r}")
        if op.get("extraVolumes") != EXPECTED_VOLUMES:
            errs.append(f"ops merged operator.extraVolumes={op.get('extraVolumes')!r} != {EXPECTED_VOLUMES!r}")
        if op.get("extraVolumeMounts") != EXPECTED_MOUNTS:
            errs.append(f"ops merged operator.extraVolumeMounts={op.get('extraVolumeMounts')!r} != {EXPECTED_MOUNTS!r}")

        # Idempotence: feeding merged values back as live values must keep single-entry lists.
        live_yaml.write_text(captured.read_text(encoding="utf-8"), encoding="utf-8")
        captured.unlink()
        r2 = subprocess.run(["bash", str(ops_path), "--dry-run"], capture_output=True, text=True, env=env)
        if r2.returncode != 0 or not captured.is_file():
            return [*errs, f"reconcile-cilium-hardening.sh second --dry-run failed: {r2.stderr.strip()}"]
        merged2 = yaml.safe_load(captured.read_text(encoding="utf-8")) or {}
        op2 = merged2.get("operator") or {}
        if op2.get("extraVolumes") != EXPECTED_VOLUMES or op2.get("extraVolumeMounts") != EXPECTED_MOUNTS:
            errs.append(f"ops merge not idempotent on converged values: {op2!r}")

        chart = _find_cilium_chart() if render_helm else None
        real_helm = shutil.which("helm")
        if chart is not None and real_helm is not None:
            block = _extract_cni_install_block(cni_text)
            if block is None:
                return [*errs, "missing cilium install block for helm template"]
            set_args: list[str] = []
            for q, p in re.findall(r'--set\s+"([^"]+)"|--set\s+(\S+)', block):
                expr = (q or p).replace("${K8S_API_SERVER}", "192.168.56.100").replace("${POD_NETWORK_CIDR}", "10.244.0.0/16")
                set_args.extend(["--set", expr])
            chart_dir = tmp / "real-chart"
            chart_dir.mkdir()
            subprocess.run(["tar", "xzf", str(chart), "-C", str(chart_dir)], check=True)
            for label, cmd in (
                ("bootstrap", [real_helm, "template", "cilium", str(chart_dir / "cilium"), "-n", "kube-system", "-s", "templates/cilium-operator/deployment.yaml", *set_args]),
                ("reconcile", [real_helm, "template", "cilium", str(chart_dir / "cilium"), "-n", "kube-system", "-s", "templates/cilium-operator/deployment.yaml", "-f", str(captured)]),
            ):
                res = subprocess.run(cmd, capture_output=True, text=True)
                if res.returncode != 0:
                    errs.append(f"helm template ({label}) failed: {res.stderr.strip()}")
                    continue
                docs = [d for d in yaml.safe_load_all(res.stdout) if isinstance(d, dict) and d.get("kind") == "Deployment"]
                if len(docs) != 1:
                    errs.append(f"helm template ({label}) expected 1 Deployment, got {len(docs)}")
                    continue
                spec = docs[0]["spec"]["template"]["spec"]
                vols = [v for v in (spec.get("volumes") or []) if v.get("name") in ("cilium-run", "gops")]
                mounts = [m for m in (spec["containers"][0].get("volumeMounts") or []) if m.get("name") in ("cilium-run", "gops")]
                if vols != EXPECTED_VOLUMES or not isinstance(vols[0].get("emptyDir"), dict):
                    errs.append(f"rendered ({label}) cilium-run volume mismatch: {vols!r}")
                if mounts != EXPECTED_MOUNTS or mounts[0].get("readOnly") is True:
                    errs.append(f"rendered ({label}) cilium-run volumeMount mismatch: {mounts!r}")
                sc = spec.get("securityContext") or {}
                if sc.get("runAsNonRoot") is not True or sc.get("runAsUser") != 10100 or sc.get("runAsGroup") != 10100:
                    errs.append(f"rendered ({label}) operator securityContext regressed: {sc!r}")
    return errs


def check(texts: dict[str, str], *, run_behavior: bool = False, render_helm: bool = False) -> list[str]:
    errors: list[str] = []
    cni, ops, reg = texts["cni"], texts["ops"], texts["reg"]

    if "D-CILIUM-OP-RUNDIR" not in cni:
        errors.append("03-cni-install.sh missing D-CILIUM-OP-RUNDIR comment")
    block = _extract_cni_install_block(cni)
    if block is None:
        return [*errors, "03-cni-install.sh missing cilium install block"]
    for flag in REQUIRED_CNI_FLAGS:
        if flag not in block:
            errors.append(f"03-cni-install.sh cilium install block missing {flag}")
    if "emptyDir={}" in block:
        errors.append("03-cni-install.sh must not use --set emptyDir={} (Helm strvals coerces {} to list [''])")
    cni_vols = _parse_cni_operator_Indexed(block, "extraVolumes")
    cni_mounts = _parse_cni_operator_Indexed(block, "extraVolumeMounts")
    if cni_vols != EXPECTED_VOLUMES:
        errors.append(f"03-cni-install.sh parsed operator.extraVolumes={cni_vols!r} != {EXPECTED_VOLUMES!r}")
    if cni_mounts != EXPECTED_MOUNTS:
        errors.append(f"03-cni-install.sh parsed operator.extraVolumeMounts={cni_mounts!r} != {EXPECTED_MOUNTS!r}")

    if "D-CILIUM-OP-RUNDIR" not in ops:
        errors.append("reconcile-cilium-hardening.sh missing D-CILIUM-OP-RUNDIR comment")
    parts = ops.split("cat > \"${WORK}/hardening-overlay.yaml\" <<'EOF'\n", 1)
    if len(parts) != 2 or "\nEOF\n" not in parts[1]:
        return [*errors, "reconcile-cilium-hardening.sh missing hardening-overlay.yaml heredoc"]
    overlay_raw = parts[1].split("\nEOF\n", 1)[0]
    overlay = yaml.safe_load(overlay_raw) or {}
    op_overlay = overlay.get("operator") or {}
    if op_overlay.get("extraVolumes") != cni_vols:
        errors.append(f"parity mismatch on operator.extraVolumes: cni={cni_vols!r} vs ops={op_overlay.get('extraVolumes')!r}")
    if op_overlay.get("extraVolumeMounts") != cni_mounts:
        errors.append(f"parity mismatch on operator.extraVolumeMounts: cni={cni_mounts!r} vs ops={op_overlay.get('extraVolumeMounts')!r}")

    if "check R431 " not in reg or "check-cilium-operator-shell-sock.py --mutation-verify" not in reg:
        errors.append("regression-check-kakao.sh must register R431 with --mutation-verify")

    if run_behavior:
        errors.extend(_verify_ops_and_render(cni, ops, render_helm=render_helm))
    return errors


MUTATIONS: tuple[tuple[str, str, str, str], ...] = (
    ("cni drops extraVolumes name", "cni", '      --set "operator.extraVolumes[0].name=cilium-run" \\\n', ""),
    ("cni uses broken emptyDir={} list syntax", "cni", "operator.extraVolumes[0].emptyDir.sizeLimit=16Mi", "operator.extraVolumes[0].emptyDir={}"),
    ("cni drops extraVolumeMounts name", "cni", '      --set "operator.extraVolumeMounts[0].name=cilium-run" \\\n', ""),
    ("cni mounts wrong path", "cni", "mountPath=/var/run/cilium", "mountPath=/tmp/cilium-run"),
    ("cni sets readOnly=true on /var/run/cilium", "cni", '--set "operator.extraVolumeMounts[0].mountPath=/var/run/cilium"', '--set "operator.extraVolumeMounts[0].mountPath=/var/run/cilium" \\\n      --set "operator.extraVolumeMounts[0].readOnly=true"'),
    ("cni sizeLimit drifts from overlay", "cni", "operator.extraVolumes[0].emptyDir.sizeLimit=16Mi", "operator.extraVolumes[0].emptyDir.sizeLimit=32Mi"),
    ("cni drops D-CILIUM-OP-RUNDIR comment", "cni", "D-CILIUM-OP-RUNDIR", "REMOVED-DECISION"),
    ("ops drops extraVolumes block", "ops", "  extraVolumes:\n    - name: cilium-run\n      emptyDir:\n        sizeLimit: 16Mi\n    - name: gops\n      emptyDir:\n        sizeLimit: 16Mi\n  extraVolumeMounts:\n    - name: cilium-run\n      mountPath: /var/run/cilium\n    - name: gops\n      mountPath: /home/gops\n", ""),
    ("ops drops extraVolumeMounts block", "ops", "  extraVolumeMounts:\n    - name: cilium-run\n      mountPath: /var/run/cilium\n    - name: gops\n      mountPath: /home/gops\n", ""),
    ("ops mounts wrong path", "ops", "mountPath: /var/run/cilium", "mountPath: /var/run/other"),
    ("ops sets readOnly: true on /var/run/cilium", "ops", "      mountPath: /var/run/cilium", "      mountPath: /var/run/cilium\n      readOnly: true"),
    ("ops sizeLimit drifts from bootstrap", "ops", "        sizeLimit: 16Mi\n    - name: gops", "        sizeLimit: 64Mi\n    - name: gops"),
    ("ops post-merge strips operator.extraVolumes", "ops", '> "${WORK}/merged-values.yaml"', '| "${YQ}" \'del(.operator.extraVolumes)\' > "${WORK}/merged-values.yaml"'),
    ("reg drops R431 wiring", "reg", "check R431 ", "check R9999 "),
)


def main() -> int:
    texts = {k: p.read_text(encoding="utf-8") for k, p in FILES.items()}
    errors = check(texts, run_behavior=True, render_helm=True)
    # The real chart render is the only proof chart 1.19.4 renders the mount; say when it was skipped
    # (no local tgz or helm) and fail under R431_REQUIRE_RENDER=1 instead of passing silently.
    rendered = _find_cilium_chart() is not None and shutil.which("helm") is not None
    if not rendered and os.environ.get("R431_REQUIRE_RENDER") == "1":
        errors.append("chart render required (R431_REQUIRE_RENDER=1) but cilium-1.19.4.tgz or helm is missing")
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
            if not (check(mutated) or check(mutated, run_behavior=True, render_helm=True)):
                print(f"FAIL: mutation escaped: {label}", file=sys.stderr)
                return 1
        print(f"PASS: R431 cilium-operator /var/run/cilium emptyDir parity & render ({len(MUTATIONS)} mutations rejected){note}")
        return 0
    print(f"PASS: R431 cilium-operator /var/run/cilium emptyDir parity & render{note}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
