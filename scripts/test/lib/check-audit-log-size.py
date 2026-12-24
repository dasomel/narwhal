#!/usr/bin/env python3
"""R512: apiserver audit log size and total bound (narwhal#1160, D-1160-AUDIT-SIZE).

Usage: check-audit-log-size.py [--mutation-verify]

Pins:
  - 02-init-cluster.sh (kubeadm ClusterConfiguration) sets audit-log-maxsize 1000, maxbackup 10, maxage 30, once each.
    maxsize: alloy-logs reads audit.log only, so a smaller file loses bursts. maxbackup: CIS 1.2.21 needs >= 10.
    Total bound: (maxbackup + 1) x maxsize <= 11000 MiB on the control-plane root disk;
  - no audit-log-mode or audit-log-compress flag (batch drops events; compression does not bound the size) and the
    log path the Alloy source reads;
  - no other script sets an audit-log-max* flag (joins, Kakao and upgrades use the kubeadm-config of 02-init);
  - compliance-hardening.md states the same values;
  - the existing-cluster procedure in unified-observability-contract.md says one node at a time, and its blocks,
    run here against stub kubectl, df and sleep: they write both values, keep the first backup, change nothing when
    an API server is not ready, the disk is short, a flag is missing or the manifest changed after the backup, wait
    for the new pod, and the kubeadm-config rollback changes maxsize only. Needs yq and bash; skipped without yq.
"""
import copy
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from hang_timeout import HANG_TIMEOUT

INIT = "scripts/cluster/02-init-cluster.sh"
DOC = "docs/common/unified-observability-contract.md"
HARDENING = "docs/common/compliance-hardening.md"
REG = "scripts/test/regression-check-kakao.sh"
FILES = {"init": INIT, "doc": DOC, "hardening": HARDENING, "reg": REG}

MAXSIZE, MAXBACKUP, MAXAGE = 1000, 10, 30
CIS_MIN_BACKUP = 10
TOTAL_BOUND_MIB = 11000
FLAG = re.compile(r"audit-log-max(?:size|backup|age)")
LOG_PATH = "/var/log/kubernetes/audit/audit.log"


def flag_values(init: str, name: str) -> list[str]:
    return re.findall(rf'^\s*- name: audit-log-{name}\n\s*value: "?([0-9]+)"?\s*$', init, re.M)


def other_sources(root: Path) -> list[str]:
    hits = []
    for path in sorted((root / "scripts").rglob("*")):
        rel = path.relative_to(root).as_posix()
        if path.is_file() and path.suffix in (".sh", ".py", ".yaml") and not rel.startswith("scripts/test/") and rel != INIT:
            if FLAG.search(path.read_text(encoding="utf-8", errors="replace")):
                hits.append(rel)
    return hits


def blocks(doc: str) -> dict[str, str]:
    found = re.findall(r"```bash\n# audit-size (\S+?)\)?(?:[ :][^\n]*)?\n(.*?)```", doc, re.S)
    return dict(found)


MANIFEST = """apiVersion: v1
kind: Pod
metadata:
  name: kube-apiserver
spec:
  containers:
    - name: kube-apiserver
      command:
        - kube-apiserver
        - --audit-log-maxage=30
        - --audit-log-maxbackup=5
        - --audit-log-maxsize=100
        - --secure-port=6443
"""
CLUSTER_CONFIG = """apiVersion: kubeadm.k8s.io/v1beta4
kind: ClusterConfiguration
apiServer:
  extraArgs:
    - name: audit-log-maxbackup
      value: "5"
    - name: audit-log-maxsize
      value: "100"
    - name: profiling
      value: "false"
"""
# kubectl, df and sleep are the only host commands stubbed; yq, cp, install and mv act on a temporary directory.
STUBS = r"""
sleep() { :; }
kubectl() {
  case "$*" in
    *"10.0.0.9:6443"*"--raw /readyz"*) [ "${OTHER_READY}" = 1 ] ;;
    *"--raw /readyz"*) [ "${READY}" = 1 ] ;;
    # the new pod appears on the third poll
    *"get pod"*annotations*) echo poll >> "${POLLS}"; [ "$(grep -c poll "${POLLS}")" -ge 3 ] && echo 1000x10 ;;
    *"get pod"*command*|*"wait --for"*) : ;;
    *"get cm kubeadm-config"*) cat "${CC}" ;;
    *"patch cm kubeadm-config"*) echo patch >> "${CALLS}"; yq -p=json '.data.ClusterConfiguration' <<<"${@: -1}" > "${CC}" ;;
    *) return 1 ;;
  esac
}
df() { printf 'fs 1024-blocks Used Available\n/dev/x %s 0 %s\n' "${DISK_KB}" "${AVAIL_KB}"; }
"""


def behaviour(doc: str) -> list[str]:
    if not shutil.which("yq"):
        print("SKIP: yq unavailable; R512 procedure cases not run")
        return []
    b = blocks(doc)
    if set(b) != {"disk", "0", "1", "2", "3", "롤백", "0-롤백"}:
        return [f"contract: audit-size blocks disk, 0, 1, 2, 3, 롤백 and 0-롤백 required, got {sorted(b)}"]
    errors: list[str] = []
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)

        def run(names: list[str], **env: str) -> str:
            script = "\n".join(b[n] for n in names)
            for old, new in (
                ("/etc/kubernetes/manifests/kube-apiserver.yaml", f"{d}/manifest.yaml"),
                ("/etc/kubernetes/.narwhal-tmp", f"{d}/tmp"),
                ("/var/lib/narwhal/audit-log-size", f"{d}/backup"),
                ("/var/log/kubernetes/audit", f"{d}/log"),
                ("<k8s 노드명>", "n1"),
                ("<노드IP>", "127.0.0.1"),
                ("<다른 control plane IP를 공백으로 구분, 1대면 비움>", "10.0.0.9"),
            ):
                script = script.replace(old, new)
            base = {"READY": "1", "DISK_KB": str(200 * 1024**2), "AVAIL_KB": str(120 * 1024**2), "CC": f"{d}/cc.yaml", "CALLS": f"{d}/calls", "OTHER_READY": "1", "POLLS": f"{d}/polls"}
            r = subprocess.run(["bash", "-c", STUBS + script], env=os.environ | base | env, capture_output=True, text=True, timeout=HANG_TIMEOUT)
            return r.stdout + r.stderr

        manifest, backup = d / "manifest.yaml", d / "backup/1000x10/kube-apiserver.yaml"

        def reset(text: str = MANIFEST) -> None:
            shutil.rmtree(d / "backup", ignore_errors=True)
            manifest.write_text(text)

        def args() -> list[str]:
            out = subprocess.run(["yq", "-o=json", ".spec.containers[0].command", str(manifest)], capture_output=True, text=True, timeout=HANG_TIMEOUT)
            return json.loads(out.stdout or "null")

        if "STOP" not in run(["disk"], DISK_KB=str(50 * 1024**2), AVAIL_KB=str(19 * 1024**2)) or "OK:" not in run(["disk"]):
            errors.append("the disk block must say OK with room and STOP without")
        want = ["kube-apiserver", "--audit-log-maxage=30", f"--audit-log-maxbackup={MAXBACKUP}", f"--audit-log-maxsize={MAXSIZE}", "--secure-port=6443"]
        for label, env, text in (
            ("API not ready", {"READY": "0"}, MANIFEST),
            ("another control plane is not ready", {"OTHER_READY": "0"}, MANIFEST),
            ("disk too small", {"DISK_KB": str(50 * 1024**2), "AVAIL_KB": str(19 * 1024**2)}, MANIFEST),
            ("a flag is missing", {}, MANIFEST.replace("        - --audit-log-maxsize=100\n", "")),
        ):
            reset(text)
            run(["1", "2"], **env)
            if manifest.read_text() != text or backup.exists():
                errors.append(f"procedure changed something although {label}")
        reset()
        if "STOP" not in run(["롤백"]) or manifest.read_text() != MANIFEST:
            errors.append("rollback without a backup must say STOP and change nothing")
        run(["1", "2"])
        (d / "polls").unlink(missing_ok=True)
        run(["1", "3"])
        if not (d / "polls").exists() or (d / "polls").read_text().count("poll") != 3:
            errors.append("step 3 must poll until the new pod carries the annotation, then stop")
        if args() != want or not backup.exists() or backup.read_text() != MANIFEST:
            errors.append(f"procedure did not apply the pinned values with a backup of the old manifest: {args()}")
        run(["1", "2"])
        if args() != want or backup.read_text() != MANIFEST:
            errors.append("a second run must keep the values and the first backup")
        run(["롤백"])
        if manifest.read_text() != MANIFEST:
            errors.append("rollback must restore the backed up manifest")
        reset()
        run(["1", "2"])
        # an upgrade after the backup: another manifest, old size again
        changed = MANIFEST.replace("--secure-port=6443", "--secure-port=6443\n        - --new-after-upgrade=true")
        manifest.write_text(changed)
        run(["1", "2"])
        if manifest.read_text() != changed:
            errors.append("procedure must stop when the manifest changed after the backup")

        cc = d / "cc.yaml"
        cc.write_text(CLUSTER_CONFIG)
        run(["0"])
        new_cc = CLUSTER_CONFIG.replace('value: "100"', f'value: "{MAXSIZE}"').replace('value: "5"', f'value: "{MAXBACKUP}"')
        if cc.read_text().strip() != new_cc.strip():
            errors.append(f"block 0 must write both values and nothing else in ClusterConfiguration, got {cc.read_text()!r}")
        later = new_cc.replace('value: "false"', 'value: "false"\n    - name: oidc-client-id\n      value: kubernetes')
        cc.write_text(later)
        run(["0-롤백"])
        if cc.read_text().strip() != later.replace(f'value: "{MAXSIZE}"', 'value: "100"').strip():
            errors.append(f"the kubeadm-config rollback must change audit-log-maxsize only, got {cc.read_text()!r}")
        missing = CLUSTER_CONFIG.replace("audit-log-maxsize", "audit-log-other")
        cc.write_text(missing)
        (d / "calls").unlink(missing_ok=True)
        run(["0"])
        if cc.read_text() != missing or (d / "calls").exists():
            errors.append("block 0 must not patch a ClusterConfiguration without both entries")
    return errors


def check(t: dict[str, str], extra: list[str]) -> list[str]:
    errors: list[str] = []
    for name, value in (("maxsize", MAXSIZE), ("maxbackup", MAXBACKUP), ("maxage", MAXAGE)):
        got = flag_values(t["init"], name)
        if got != [str(value)]:
            errors.append(f"{INIT}: audit-log-{name} must be set once to {value}, got {got}")
    sizes, backups = flag_values(t["init"], "maxsize"), flag_values(t["init"], "maxbackup")
    if sizes and backups:
        if int(backups[0]) < CIS_MIN_BACKUP:
            errors.append(f"audit-log-maxbackup must be at least {CIS_MIN_BACKUP} (CIS 1.2.21)")
        if (int(backups[0]) + 1) * int(sizes[0]) > TOTAL_BOUND_MIB:
            errors.append(f"(maxbackup + 1) x maxsize must stay within {TOTAL_BOUND_MIB} MiB")
    for name in ("mode", "compress", "batch-max-size"):
        if f"audit-log-{name}" in t["init"]:
            errors.append(f"{INIT}: audit-log-{name} must not be set")
    if re.findall(r"- name: audit-log-path\n\s*value: (\S+)", t["init"]) != [LOG_PATH]:
        errors.append(f"{INIT}: audit-log-path must be {LOG_PATH}")
    section = t["doc"].partition("D-1160-AUDIT-SIZE`, R512)")[2].partition("## 감사 로그 경보 대응\n")[0]
    if "**한 번에 한 노드씩, 사람이 지켜보며**" not in section:
        errors.append(f"{DOC}: the size procedure must say one control plane at a time")
    errors += [f"{p}: sets an audit-log-max* flag; the only source is {INIT}" for p in extra]
    if f"maxage={MAXAGE}/maxbackup={MAXBACKUP}/maxsize={MAXSIZE}`" not in t["hardening"]:
        errors.append(f"{HARDENING}: audit log values differ from {INIT}")
    if f"`--audit-log-maxsize={MAXSIZE}`(MiB), `--audit-log-maxbackup={MAXBACKUP}`, `--audit-log-maxage={MAXAGE}`" not in t["doc"]:
        errors.append(f"{DOC}: D-1160-AUDIT-SIZE section must state the pinned values")
    if "check R512 " not in t["reg"] or "check-audit-log-size.py --mutation-verify" not in t["reg"]:
        errors.append(f"{REG} must register R512 with check-audit-log-size.py --mutation-verify")
    return errors


MUTATIONS: list[tuple[str, str, str, str]] = [
    ("size back to 100", "init", 'value: "1000"', 'value: "100"'),
    ("fewer backups than CIS allows", "init", '- name: audit-log-maxbackup\n      value: "10"', '- name: audit-log-maxbackup\n      value: "5"'),
    ("size above the disk bound", "init", 'value: "1000"', 'value: "2000"'),
    ("maxage changed", "init", '- name: audit-log-maxage\n      value: "30"', '- name: audit-log-maxage\n      value: "7"'),
    ("flag set twice", "init", '    - name: audit-log-maxsize\n', '    - name: audit-log-maxsize\n      value: "100"\n    - name: audit-log-maxsize\n'),
    ("hardening doc drifts", "hardening", "maxsize=1000`", "maxsize=100`"),
    ("contract states another size", "doc", "`--audit-log-maxsize=1000`(MiB)", "`--audit-log-maxsize=100`(MiB)"),
    ("procedure writes another size", "doc", '"--audit-log-maxsize=1000" |', '"--audit-log-maxsize=100" |'),
    ("procedure applies without the preflight", "doc", 'if [ "$OK" = 1 ]; then\n  yq', 'if true; then\n  yq'),
    ("procedure ignores the disk", "doc", "ok = ($4 - 13*1024*1024 >= $2 * 0.15)", "ok = 1"),
    ("procedure overwrites the backup", "doc", '[ "$OK" = 1 ] && [ ! -e "$B/kube-apiserver.yaml" ]', '[ "$OK" = 1 ]'),
    ("procedure ignores a stale backup", "doc", '  OK=; echo "STOP: $B 백업 뒤에', '  echo "STOP: $B 백업 뒤에'),
    ("kubeadm-config patched without both entries", "doc", "= 2 ]; then\n  echo \"이전 값:\"", "!= 9 ]; then\n  echo \"이전 값:\""),
    ("batch mode", "init", "    - name: audit-log-maxsize\n", "    - name: audit-log-mode\n      value: batch\n    - name: audit-log-maxsize\n"),
    ("compression", "init", "    - name: audit-log-maxsize\n", "    - name: audit-log-compress\n      value: \"true\"\n    - name: audit-log-maxsize\n"),
    ("another log path", "init", "value: /var/log/kubernetes/audit/audit.log", "value: /var/log/kubernetes/audit.log"),
    ("one node at a time removed", "doc", "**한 번에 한 노드씩, 사람이 지켜보며**", "모두 함께"),
    ("procedure drops the flag count check", "doc", "[ \"$(grep -cE -- '- --audit-log-max(size|backup)=' \"$M\")\" = 2 ]", "true"),
    ("rollback without the backup test", "doc", "if [ -s \"$B/kube-apiserver.yaml\" ]; then\n  install", "if true; then\n  install"),
    ("procedure does not write maxbackup", "doc", "\"--audit-log-maxbackup=10\" |", "\"--audit-log-maxbackup=5\" |"),
    ("step 3 does not wait for the new pod", "doc", "= 1000x10 ] \\\n    &&", "!= x ] \\\n    &&"),
    ("other control planes not checked", "doc", "|| { OK=; echo \"STOP: control plane", "|| { echo \"STOP: control plane"),
    ("disk block always OK", "doc", "printf \"%s: 여유", "ok = 1; printf \"%s: 여유"),
    ("kubeadm-config rollback keeps the new size", "doc", "= strenv(OLD)' \"$C\"", "= \"1000\"' \"$C\""),
    ("not registered", "reg", "check-audit-log-size.py --mutation-verify", "check-audit-log-size.py"),
]


def main() -> int:
    root = Path(__file__).resolve().parents[3]
    texts = {k: (root / p).read_text(encoding="utf-8") for k, p in FILES.items()}
    extra = other_sources(root)
    errors = check(texts, extra) + behaviour(texts["doc"])
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    if "--mutation-verify" in sys.argv:
        for name, key, old, new in MUTATIONS:
            mutated = copy.deepcopy(texts)
            if old not in mutated[key]:
                print(f"FAIL: mutation target not found for {name}", file=sys.stderr)
                return 1
            # the audit policy procedure earlier in the contract has identical lines: start at this section
            start = mutated[key].index("D-1160-AUDIT-SIZE`, R512)") if key == "doc" else 0
            if old not in mutated[key][start:]:
                print(f"FAIL: mutation target not found in the section for {name}", file=sys.stderr)
                return 1
            mutated[key] = mutated[key][:start] + mutated[key][start:].replace(old, new, 1)
            # procedure mutations that only the stub run can see are skipped without yq
            stubbed = key == "doc" and not check(mutated, extra)
            if stubbed and not shutil.which("yq"):
                continue
            if not check(mutated, extra) and not behaviour(mutated["doc"]):
                print(f"FAIL: mutation not rejected: {name}", file=sys.stderr)
                return 1
        if not check(texts, ["scripts/cluster/02-join-control-plane.sh"]):
            print("FAIL: a second source of the flags must be rejected", file=sys.stderr)
            return 1
        print(f"PASS: R512 audit log size, total bound and procedure pinned ({len(MUTATIONS) + 1} mutations rejected)")
        return 0
    print("PASS: R512 audit log size, total bound and procedure pinned")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
