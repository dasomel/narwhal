#!/usr/bin/env python3
"""R438 (D-KC-ROFS): Keycloak CR readOnlyRootFilesystem + exact writable emptyDirs, bootstrap/GitOps parity.

The stock image re-augments into /opt/keycloak/lib/quarkus at start (start-optimized=false), so that
dir is an emptyDir seeded by an initContainer from the same image; /opt/keycloak/data and /tmp are
emptyDirs too. The init image must track KEYCLOAK_VERSION (the operator picks the server image).
D-1000-KCADM-HOME: kcadm.sh writes its session to HOME/.keycloak (HOME=/opt/keycloak), so that dir needs a
writable emptyDir as well, or every `kubectl exec ... kcadm.sh config credentials` fails (#1000).
"""

import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
BOOTSTRAP_SH = ROOT / "scripts/cluster/11-keycloak.sh"
GITOPS_CR = ROOT / "gitops/charts/narwhal-platform/templates/keycloak-cr.yaml"

KCADM_DIR = "/opt/keycloak/.keycloak"
MOUNTS = {
    "keycloak-tmp": "/tmp",
    "keycloak-data": "/opt/keycloak/data",
    "keycloak-quarkus": "/opt/keycloak/lib/quarkus",
    "keycloak-cli": KCADM_DIR,
}
# D-KC-ROFS sizeLimit: bounded emptyDirs (live du 2026-11-30: 32K, 196K, 2876K; >=4x headroom).
SIZE_LIMITS = {"keycloak-tmp": "128Mi", "keycloak-data": "64Mi", "keycloak-quarkus": "64Mi", "keycloak-cli": "1Mi"}
INIT_NAME = "keycloak-seed-quarkus"
INIT_CMD = ["cp", "-r", "/opt/keycloak/lib/quarkus/.", "/seed/quarkus/"]


def _version(sh_text: str) -> str:
    m = re.search(r'^KEYCLOAK_VERSION="\$\{KEYCLOAK_VERSION:-([^}]+)\}"', sh_text, re.M)
    assert m, "11-keycloak.sh: KEYCLOAK_VERSION default not found"
    return m.group(1)


def _bootstrap_cr(sh_text: str) -> dict:
    m = re.search(r"kubectl apply -f - <<EOF\n(.*?)\nEOF", sh_text, re.S)
    assert m, "11-keycloak.sh: Keycloak CR heredoc not found"
    rendered = m.group(1).replace("${DOMAIN}", "local.narwhal.internal").replace("${KEYCLOAK_VERSION}", _version(sh_text))
    return yaml.safe_load(rendered)


def _gitops_cr(cr_text: str) -> dict:
    rendered = cr_text.replace("{{ .Values.baseDomain }}", "local.narwhal.internal")
    rendered = re.sub(r"\{\{[^}]+\}\}", "checksum-stub", rendered)
    return yaml.safe_load(rendered)


def _check_pod(spec: dict, version: str, where: str, errs: list[str]) -> None:
    containers = {c["name"]: c for c in spec.get("containers") or []}
    kc = containers.get("keycloak")
    if not kc:
        errs.append(f"{where}: keycloak container missing")
        return
    if (kc.get("securityContext") or {}).get("readOnlyRootFilesystem") is not True:
        errs.append(f"{where}: keycloak container readOnlyRootFilesystem must be true")

    vols = {v["name"]: v for v in spec.get("volumes") or []}
    mounts = {m["name"]: m for m in kc.get("volumeMounts") or []}
    for name, path in MOUNTS.items():
        if vols.get(name, {}).get("emptyDir") != {"sizeLimit": SIZE_LIMITS[name]}:
            errs.append(f"{where}: volume {name} must be an emptyDir with only sizeLimit {SIZE_LIMITS[name]}")
        m = mounts.get(name)
        if path == KCADM_DIR:
            continue  # the mount itself is judged by the path-based D-1000-KCADM-HOME guard below
        if not m or m.get("mountPath") != path or m.get("readOnly"):
            errs.append(f"{where}: keycloak must mount {name} writable at {path}")
    # D-1000-KCADM-HOME: root cause guard, a read-only root needs a writable kcadm config dir.
    # The mount must be the keycloak-cli volume and that volume must resolve to an emptyDir (a configMap or
    # secret volume at that path is read-only at runtime).
    if not any(m.get("mountPath") == KCADM_DIR and not m.get("readOnly") and m.get("name") == "keycloak-cli"
               and "emptyDir" in vols.get(m.get("name"), {}) for m in kc.get("volumeMounts") or []):
        errs.append(f"{where}: readOnlyRootFilesystem needs a writable emptyDir mount (keycloak-cli) at {KCADM_DIR} (kcadm.sh config credentials writes HOME/.keycloak/kcadm.config)")
    paths = [m.get("mountPath") for m in kc.get("volumeMounts") or []]
    if len(paths) != len(set(paths)):
        errs.append(f"{where}: duplicate mountPath in keycloak volumeMounts: {paths}")

    inits = {c["name"]: c for c in spec.get("initContainers") or []}
    init = inits.get(INIT_NAME)
    if not init:
        errs.append(f"{where}: initContainer {INIT_NAME} missing (empty quarkus emptyDir would hide the image's pre-built files)")
        return
    if init.get("image") != f"quay.io/keycloak/keycloak:{version}":
        errs.append(f"{where}: init image {init.get('image')!r} must equal quay.io/keycloak/keycloak:{version} (KEYCLOAK_VERSION)")
    if init.get("command") != INIT_CMD:
        errs.append(f"{where}: init command must be {INIT_CMD}, got {init.get('command')!r}")
    sc = init.get("securityContext") or {}
    want = {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "runAsNonRoot": True,
            "runAsUser": 1000, "runAsGroup": 10100}
    for k, v in want.items():
        if sc.get(k) != v:
            errs.append(f"{where}: init securityContext.{k} must be {v!r}")
    if "ALL" not in ((sc.get("capabilities") or {}).get("drop") or []):
        errs.append(f"{where}: init capabilities.drop must include ALL")
    if (sc.get("seccompProfile") or {}).get("type") != "RuntimeDefault":
        errs.append(f"{where}: init seccompProfile must be RuntimeDefault")
    im = init.get("volumeMounts") or []
    if [(m.get("name"), m.get("mountPath")) for m in im] != [("keycloak-quarkus", "/seed/quarkus")]:
        errs.append(f"{where}: init must mount only keycloak-quarkus at /seed/quarkus, got {im!r}")
    lim = (init.get("resources") or {}).get("limits") or {}
    if not (lim.get("cpu") and lim.get("memory")):
        errs.append(f"{where}: init needs cpu+memory limits")


def check(sh_text: str, cr_text: str) -> list[str]:
    errs: list[str] = []
    version = _version(sh_text)
    pods = {}
    for where, cr in (("11-keycloak.sh", _bootstrap_cr(sh_text)), ("keycloak-cr.yaml", _gitops_cr(cr_text))):
        spec = cr["spec"]["unsupported"]["podTemplate"]["spec"]
        pods[where] = spec
        _check_pod(spec, version, where, errs)
    b, g = pods["11-keycloak.sh"], pods["keycloak-cr.yaml"]
    if b.get("initContainers") != g.get("initContainers"):
        errs.append("initContainers parity mismatch between 11-keycloak.sh and keycloak-cr.yaml")
    pick = lambda s: [v for v in s.get("volumes") or [] if v["name"] in MOUNTS]
    if pick(b) != pick(g):
        errs.append("emptyDir volumes parity mismatch between 11-keycloak.sh and keycloak-cr.yaml")
    pickm = lambda s: [m for m in s["containers"][0].get("volumeMounts") or [] if m["name"] in MOUNTS]
    if pickm(b) != pickm(g):
        errs.append("keycloak writable volumeMounts parity mismatch between 11-keycloak.sh and keycloak-cr.yaml")
    # the CR must not set spec.image: a custom image makes the operator assume the image is already augmented
    for where, text in (("11-keycloak.sh", _bootstrap_cr(sh_text)), ("keycloak-cr.yaml", _gitops_cr(cr_text))):
        if "image" in text["spec"] or "startOptimized" in text["spec"]:
            errs.append(f"{where}: spec.image/startOptimized must stay unset (operator would pass --optimized)")
    return errs


def _replace_last(text: str, old: str, new: str) -> str:
    head, _, tail = text.rpartition(old)
    return head + new + tail


def main() -> int:
    sh_text = BOOTSTRAP_SH.read_text()
    cr_text = GITOPS_CR.read_text()
    errs = check(sh_text, cr_text)
    if errs:
        for e in errs:
            print(f"FAIL: {e}", file=sys.stderr)
        return 1
    if "--mutation-verify" not in sys.argv:
        print("ok: Keycloak readOnlyRootFilesystem + writable emptyDirs + seed initContainer verified")
        return 0

    # (old, new, which): applied to the LAST occurrence unless first=True (init container lines come first)
    both = [
        ("              readOnlyRootFilesystem: true\n", "", False),
        ("              readOnlyRootFilesystem: true\n", "", True),
        ('command: ["cp", "-r", "/opt/keycloak/lib/quarkus/.", "/seed/quarkus/"]', 'command: ["true"]', True),
        ("  mountPath: /opt/keycloak/lib/quarkus\n", "  mountPath: /opt/keycloak/lib/quarkus2\n", False),
        ("  mountPath: /opt/keycloak/data\n", "  mountPath: /opt/keycloak/data2\n", False),
        ("  mountPath: /tmp\n", "  mountPath: /var/tmp\n", False),
        ("              - name: keycloak-cli\n                mountPath: /opt/keycloak/.keycloak\n", "", False),
        ("  mountPath: /opt/keycloak/.keycloak\n", "  mountPath: /opt/keycloak/.keycloak2\n", False),
        ("          - name: keycloak-cli\n            emptyDir:\n              sizeLimit: 1Mi\n", "", False),
        ("          - name: keycloak-cli\n            emptyDir:\n              sizeLimit: 1Mi\n", "          - name: keycloak-cli\n            emptyDir: {}\n", False),
        ("          - name: keycloak-tmp\n            emptyDir:\n", "          - name: keycloak-tmp\n            emptyDir:\n              medium: Memory\n", False),
        ("          - name: keycloak-tmp\n            emptyDir:\n              sizeLimit: 128Mi\n", "          - name: keycloak-tmp\n            emptyDir: {}\n", False),
        ("          - name: keycloak-data\n            emptyDir:\n              sizeLimit: 64Mi\n", "          - name: keycloak-data\n            emptyDir: {}\n", False),
        ("          - name: keycloak-quarkus\n            emptyDir:\n              sizeLimit: 64Mi\n", "          - name: keycloak-quarkus\n            emptyDir: {}\n", False),
        ("              sizeLimit: 64Mi\n", "              sizeLimit: 10Gi\n", False),
        ("              runAsUser: 1000\n", "              runAsUser: 0\n", True),
        ("name: keycloak-seed-quarkus\n", "name: keycloak-seed\n", True),
    ]
    caught = 0
    for target, text in (("sh", sh_text), ("cr", cr_text)):
        for old, new, first in both:
            assert old in text, f"mutation anchor missing in {target}: {old!r}"
            mutated = text.replace(old, new, 1) if first else _replace_last(text, old, new)
            res = check(mutated, cr_text) if target == "sh" else check(sh_text, mutated)
            if not res:
                print(f"mutation survived ({target}): {old!r}", file=sys.stderr)
                return 1
            caught += 1
    # D-1000-KCADM-HOME guard proof: applied to BOTH copies so parity holds, the volume stays and only the
    # path-based guard (writable mount at KCADM_DIR) can fail.
    mount = "              - name: keycloak-cli\n                mountPath: /opt/keycloak/.keycloak\n"
    for label, new in (("kcadm mount dropped", ""), ("kcadm mount readOnly", mount + "                readOnly: true\n")):
        assert mount in sh_text and mount in cr_text, "kcadm mount anchor missing"
        res = check(sh_text.replace(mount, new, 1), cr_text.replace(mount, new, 1))
        if [e for e in res if "needs a writable emptyDir mount" not in e] or len(res) != 2:
            print(f"mutation not caught only by the kcadm guard ({label}): {res}", file=sys.stderr)
            return 1
        caught += 1
    # read-only volume type at the kcadm path: the mount points at a configMap volume, keycloak-cli stays unmounted.
    vol = "          - name: keycloak-cli\n            emptyDir:\n              sizeLimit: 1Mi\n"
    cm_mount = "              - name: keycloak-cli-cm\n                mountPath: /opt/keycloak/.keycloak\n"
    cm_vol = vol + "          - name: keycloak-cli-cm\n            configMap:\n              name: kcadm-config\n"
    assert vol in sh_text and vol in cr_text, "kcadm volume anchor missing"
    res = check(sh_text.replace(mount, cm_mount, 1).replace(vol, cm_vol, 1), cr_text.replace(mount, cm_mount, 1).replace(vol, cm_vol, 1))
    if [e for e in res if "needs a writable emptyDir mount" not in e] or len(res) != 2:
        print(f"mutation not caught only by the kcadm guard (configMap at kcadm path): {res}", file=sys.stderr)
        return 1
    caught += 1
    # init image drift vs KEYCLOAK_VERSION (the operator-chosen image)
    # Derived from KEYCLOAK_VERSION so a version bump needs no edit here (never a literal version).
    pinned = f"quay.io/keycloak/keycloak:{_version(sh_text)}"
    drift = cr_text.replace(pinned, f"{pinned}-drift", 1)
    assert drift != cr_text, "init image literal not found in keycloak-cr.yaml"
    if not check(sh_text, drift):
        print("mutation survived: init image drift", file=sys.stderr)
        return 1
    caught += 1
    custom = cr_text.replace("  instances: 1\n", f"  instances: 1\n  image: {pinned}\n", 1)
    if not check(sh_text, custom):
        print("mutation survived: spec.image set", file=sys.stderr)
        return 1
    caught += 1
    print(f"ok: Keycloak readOnlyRootFilesystem + writable emptyDirs + seed initContainer verified; {caught} mutations caught")
    return 0


if __name__ == "__main__":
    sys.exit(main())
