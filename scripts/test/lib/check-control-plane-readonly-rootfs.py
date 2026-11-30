#!/usr/bin/env python3
"""R439 (D-CP-READONLY-ROOTFS): readOnlyRootFilesystem: true on the control-plane static Pods.

1. The four kubeadm strategic patches (kube-scheduler, kube-controller-manager, kube-apiserver, etcd) set it.
2. The ops helper renders it, refuses a pre-set false, and its ctr/crictl health checks fail when the running
   container root is not read-only (a manifest edit alone proves nothing about the container).
3. Both kube-vip static Pod generators (02-init-cluster.sh, 02-join-control-plane.sh) set it, and mount no volume
   other than the read-only kubeconfig, so nothing the process writes can land on a hostPath it needs.
4. Neither the patches nor the generators add a writable hostPath/emptyDir: the components write nothing outside
   mounts that already exist (measured on the live manifests).
--mutation-verify proves each broken variant is rejected.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
PATCH_DIR = "scripts/ops/lib/kubeadm-patches"
COMPONENTS = ("kube-scheduler", "kube-controller-manager", "kube-apiserver", "etcd")
HELPER = "scripts/ops/lib/control-plane-security-context.py"
FILES = {
    **{c: f"{PATCH_DIR}/{c}+strategic.yaml" for c in COMPONENTS},
    "helper": HELPER,
    "vip-init": "scripts/cluster/02-init-cluster.sh",
    "vip-join": "scripts/cluster/02-join-control-plane.sh",
    "reg": "scripts/test/regression-check-kakao.sh",
}


def vip_pod(text: str) -> dict:
    m = re.search(r"tee /etc/kubernetes/manifests/kube-vip\.yaml\n(.*?)\nEOF\n", text, flags=re.S)
    return yaml.safe_load(re.sub(r"\$\{[^}]*\}", "x", m.group(1))) if m else {}


def load_helper(text: str):
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "helper.py"
        path.write_text(text)
        spec = importlib.util.spec_from_file_location("cp_helper", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod


def pod(comp: str, rofs) -> dict:
    sc = {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}}
    if rofs is not None:
        sc["readOnlyRootFilesystem"] = rofs
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": comp, "namespace": "kube-system"},
            "spec": {"securityContext": {"seccompProfile": {"type": "RuntimeDefault"}},
                     "containers": [{"name": comp, "command": [comp], "securityContext": sc}]}}


def raises(fn, *args) -> bool:
    try:
        fn(*args)
    except AssertionError:
        return True
    return False


def check(texts: dict[str, str]) -> list[str]:
    errors: list[str] = []

    for comp in COMPONENTS:
        doc = yaml.safe_load(texts[comp]) or {}
        containers = [c for c in doc["spec"]["containers"] if c.get("name") == comp]
        sc = (containers[0].get("securityContext") if containers else None) or {}
        if sc.get("readOnlyRootFilesystem") is not True:
            errors.append(f"{comp}+strategic.yaml must set readOnlyRootFilesystem: true")
        if "volumes" in doc["spec"] or "volumeMounts" in (containers[0] if containers else {}):
            errors.append(f"{comp}+strategic.yaml must not add volumes (no writable path is needed)")

    try:
        h = load_helper(texts["helper"])
    except Exception as exc:  # noqa: BLE001 - a broken helper is itself the finding
        return errors + [f"helper does not load: {exc}"]
    for comp in COMPONENTS:
        out = h.expected_pod_doc(pod(comp, None), comp)
        if h.target_container(out, comp)["securityContext"].get("readOnlyRootFilesystem") is not True:
            errors.append(f"helper must render readOnlyRootFilesystem true for {comp}")
    if not raises(h.expected_pod_doc, pod("kube-apiserver", False), "kube-apiserver"):
        errors.append("helper must refuse a pre-set readOnlyRootFilesystem false")

    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        expected = td / "expected.yaml"
        expected.write_text(yaml.safe_dump(h.expected_pod_doc(pod("kube-scheduler", None), "kube-scheduler")))

        def ctr(readonly: bool):
            data = {"_ctrId": "new", "CreatedAt": "2999-01-01T00:00:00Z", "_manifestMtimeNs": 0,
                    "Spec": {"root": {"readonly": readonly},
                             "process": {"noNewPrivileges": True, "capabilities": {k: [] for k in ("bounding", "effective", "permitted")}},
                             "linux": {"seccomp": {"defaultAction": "SCMP_ACT_ERRNO"}}}}
            f = td / "ctr.json"
            f.write_text(json.dumps(data))
            h.ctr_health(str(f), "kube-scheduler", "old", str(expected))

        def cri(readonly: bool, rt_readonly: bool = True):
            runtime_spec = {"root": {"readonly": rt_readonly}, "linux": {"seccomp": {"defaultAction": "SCMP_ACT_ERRNO"}},
                            "process": {"args": ["kube-scheduler"], "noNewPrivileges": True,
                                        "capabilities": {k: [] for k in ("bounding", "effective", "permitted", "inheritable", "ambient")}}}
            data = {"status": {"id": "new", "state": "CONTAINER_RUNNING", "metadata": {"name": "kube-scheduler"}},
                    "info": {"runtimeSpec": runtime_spec, "config": {"linux": {"security_context": {
                        "no_new_privs": True, "readonly_rootfs": readonly, "seccomp": {"profile_type": "RuntimeDefault"},
                        "capabilities": {"drop_capabilities": ["ALL"], "add_capabilities": []}}}}}}
            f = td / "cri.json"
            f.write_text(json.dumps(data))
            h.crictl_health(str(f), "kube-scheduler", "old", str(expected))

        ctr(True)
        cri(True)
        if not raises(ctr, False):
            errors.append("ctr_health must fail when the container root filesystem is writable")
        if not raises(cri, False):
            errors.append("crictl_health must fail when the CRI readonly_rootfs is false")
        if not raises(cri, True, False):
            errors.append("crictl_health must fail when runtimeSpec.root.readonly is false")

    for label in ("vip-init", "vip-join"):
        vip = vip_pod(texts[label])
        if not vip:
            errors.append(f"{label} kube-vip heredoc not found")
            continue
        spec = vip.get("spec") or {}
        container = next((c for c in spec.get("containers", []) if c.get("name") == "kube-vip"), {})
        if (container.get("securityContext") or {}).get("readOnlyRootFilesystem") is not True:
            errors.append(f"{label} kube-vip must set readOnlyRootFilesystem: true")
        vols = [v.get("name") for v in spec.get("volumes", [])]
        mounts = [(m.get("name"), m.get("readOnly")) for m in container.get("volumeMounts", [])]
        if vols != ["kubeconfig"] or mounts != [("kubeconfig", True)]:
            errors.append(f"{label} kube-vip must mount only the read-only kubeconfig, got {vols} {mounts}")

    if "check R439 " not in texts["reg"] or "check-control-plane-readonly-rootfs.py --mutation-verify" not in texts["reg"]:
        errors.append("R439 must be registered in regression-check-kakao.sh")
    return errors


MUTATIONS = [
    *[(f"{c} patch drops readOnlyRootFilesystem", c, "        readOnlyRootFilesystem: true\n", "") for c in COMPONENTS],
    *[(f"{c} patch sets false", c, "readOnlyRootFilesystem: true", "readOnlyRootFilesystem: false") for c in COMPONENTS],
    ("apiserver patch adds a volume", "kube-apiserver", "  containers:\n", "  volumes: [{name: tmp, emptyDir: {}}]\n  containers:\n"),
    ("helper stops rendering it", "helper", "        sc['readOnlyRootFilesystem'] = True\n", "        pass\n"),
    ("helper accepts pre-set false", "helper", "assert rofs is True, f'conflicting", "assert True, f'conflicting"),
    ("ctr_health ignores root.readonly", "helper", "assert (spec.get('root') or {}).get('readonly') is True,", "assert True,"),
    ("crictl_health ignores CRI readonly_rootfs", "helper", "assert cri_sc.get('readonly_rootfs') is True,", "assert True,"),
    ("crictl_health ignores runtimeSpec root", "helper", "assert (runtime_spec.get('root') or {}).get('readonly') is True,", "assert True,"),
    ("kube-vip init drops it", "vip-init", "      readOnlyRootFilesystem: true\n", ""),
    ("kube-vip join drops it", "vip-join", "      readOnlyRootFilesystem: true\n", ""),
    ("kube-vip join sets false", "vip-join", "readOnlyRootFilesystem: true", "readOnlyRootFilesystem: false"),
    ("kube-vip init gains a writable volume", "vip-init", "  volumes:\n  - name: kubeconfig\n", "  volumes:\n  - name: tmp\n    emptyDir: {}\n  - name: kubeconfig\n"),
    ("R439 unregistered", "reg", "check R439 ", "check R4390 "),
]


def main() -> int:
    texts = {k: (ROOT / v).read_text() for k, v in FILES.items()}
    errors = check(texts)
    if errors:
        print("FAIL: R439 control-plane readOnlyRootFilesystem\n  " + "\n  ".join(errors), file=sys.stderr)
        return 1
    if "--mutation-verify" in sys.argv:
        for name, key, old, new in MUTATIONS:
            mutated = copy.deepcopy(texts)
            if old not in mutated[key]:
                print(f"FAIL: mutation target not found for {name}", file=sys.stderr)
                return 1
            mutated[key] = mutated[key].replace(old, new, 1)
            if not check(mutated):
                print(f"FAIL: mutation not rejected: {name}", file=sys.stderr)
                return 1
        print(f"PASS: R439 control-plane readOnlyRootFilesystem ({len(MUTATIONS)} mutations rejected)")
        return 0
    print("PASS: R439 control-plane readOnlyRootFilesystem")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
