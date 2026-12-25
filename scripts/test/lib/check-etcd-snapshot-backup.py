#!/usr/bin/env python3
"""R517 (#1178): the scheduled, encrypted control-plane etcd snapshot.

Static contract of gitops/resources/etcd-backup.yaml and its wiring, then the manifest's own encrypt
and upload scripts run against a temp tree with a real openssl and a fake `aws`, and the activation
and encryption-key checks run against a fake kubectl. Not a cluster test. --mutation-verify proves
each rule fires.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

from hang_timeout import HANG_TIMEOUT

ROOT = Path(__file__).resolve().parents[3]
MANIFEST = "gitops/resources/etcd-backup.yaml"
OPENBAO = "gitops/resources/openbao-backup.yaml"
ALERTS = "gitops/resources/prometheus-alerts.yaml"
NETPOL = "gitops/resources/storage-ingress-policy.yaml"
LIB_S3 = "scripts/common/lib.sh"
LIB_ACT = "scripts/common/lib-openbao-backup.sh"
STORAGE = "scripts/cluster/08-4-storage.sh"
PHASE2 = "scripts/cluster/06-phase2-start.sh"
VERIFY = "scripts/test/verify-backup.sh"
IMAGES = "scripts/airgap/images.txt"
KUBEADM = "scripts/airgap/lib/kubeadm-images.tsv"
VERSIONS = "Vagrantfile"
FILES = (MANIFEST, OPENBAO, ALERTS, NETPOL, LIB_S3, LIB_ACT, STORAGE, PHASE2, VERIFY, IMAGES, KUBEADM, VERSIONS)


def pod_of(root):
    cj = yaml.safe_load((root / MANIFEST).read_text())
    return cj, cj["spec"]["jobTemplate"]["spec"]["template"]["spec"]


def static(root):
    cj, pod = pod_of(root)
    spec, job = cj["spec"], cj["spec"]["jobTemplate"]["spec"]
    assert spec["schedule"] == "15 */6 * * *" and spec["concurrencyPolicy"] == "Forbid", "6h schedule, Forbid"
    assert job["activeDeadlineSeconds"] <= 3600 and job["backoffLimit"] <= 2, "bounded job"
    assert pod["nodeSelector"] == {"node-role.kubernetes.io/control-plane": ""}, "control planes only"
    assert any(t.get("key") == "node-role.kubernetes.io/control-plane" for t in pod["tolerations"]), "toleration"
    assert pod["automountServiceAccountToken"] is False and not pod.get("hostNetwork"), "no SA token, no hostNetwork"
    steps = pod["initContainers"] + pod["containers"]
    assert [c["name"] for c in steps] == ["snapshot", "verify", "encrypt", "upload"], "status check before encryption"
    by = {c["name"]: c for c in steps}
    for c in steps:
        sc = c["securityContext"]
        assert sc["readOnlyRootFilesystem"] and sc["allowPrivilegeEscalation"] is False, c["name"]
        assert sc["capabilities"]["drop"] == ["ALL"] and not sc.get("privileged"), c["name"]
        assert c["resources"]["limits"]["memory"] and c["resources"]["limits"]["cpu"], c["name"]
    vols = {v["name"]: v for v in pod["volumes"]}
    hostpaths = sorted(v["hostPath"]["path"] for v in pod["volumes"] if "hostPath" in v)
    assert hostpaths == [f"/etc/kubernetes/pki/etcd/{n}" for n in ("ca.crt", "healthcheck-client.crt", "healthcheck-client.key")], \
        f"only the client-auth files: {hostpaths}"
    assert all(v["hostPath"]["type"] == "File" for v in pod["volumes"] if "hostPath" in v), "hostPath type File"
    mounts = {c["name"]: {m["name"]: m.get("readOnly", False) for m in c["volumeMounts"]} for c in steps}
    pki = {n for n, v in vols.items() if "hostPath" in v}
    assert pki <= set(mounts["snapshot"]) and all(mounts["snapshot"][n] for n in pki), "PKI read-only in snapshot"
    assert not any(pki & set(mounts[n]) for n in ("verify", "encrypt", "upload")), "PKI only in snapshot"
    assert set(mounts["upload"]) == {"out", "s3", "tmp-upload"} and mounts["upload"]["out"], "upload sees ciphertext only"
    assert "s3" not in mounts["encrypt"] and "recipient" in mounts["encrypt"], "encrypt has no S3 keys"
    assert vols["work"]["emptyDir"] == {"medium": "Memory", "sizeLimit": "1Gi"}, "plaintext in bounded memory"
    assert "medium" not in vols["out"]["emptyDir"] and vols["out"]["emptyDir"]["sizeLimit"], "ciphertext on bounded disk"
    assert vols["recipient"]["configMap"]["optional"] is False, "missing recipient must stop the pod"
    for name in ("snapshot", "verify"):
        limit = by[name]["resources"]["limits"]["memory"]
        assert int(limit.removesuffix("Mi")) >= 1024 + 256, f"{name} memory limit must cover the 1Gi tmpfs: {limit}"
    labels = cj["spec"]["jobTemplate"]["spec"]["template"]["metadata"]["labels"]
    assert labels["velero.io/exclude-from-backup"] == "true", "Velero must not back up the plaintext"
    command = " ".join(by["snapshot"]["command"])
    assert "--endpoints=https://$(HOST_IP):2379" in command and "healthcheck-client.key" in command \
        and command.endswith("snapshot save /work/etcd.snap"), command
    assert by["verify"]["command"][:4] == ["/usr/local/bin/etcdutl", "snapshot", "status", "/work/etcd.snap"], "status"

    listed = set((root / IMAGES).read_text().split())
    for c in steps:
        assert c["image"] in listed, f"{c['image']} is not in images.txt"
    minor = re.search(r'K8S_PATCH_VERSION[^\n]*?"(\d+\.\d+)\.\d+"', (root / VERSIONS).read_text()).group(1)
    row = [l.split("\t") for l in (root / KUBEADM).read_text().splitlines()
           if l.split("\t")[0].lstrip("v").startswith(minor)]
    etcd = [f for r in row for f in r if re.fullmatch(r"(?:registry\.k8s\.io/etcd:)?\d+\.\d+\.\d+-\d+", f)]
    assert etcd, f"no etcd tag for {minor} in {KUBEADM}"
    assert by["snapshot"]["image"].endswith(etcd[0].rsplit(":", 1)[-1]) and by["verify"]["image"] == by["snapshot"]["image"], \
        f"etcd image must follow kubeadm's {etcd[0]}"

    pin = {e["name"]: e.get("value") for e in by["encrypt"]["env"]}["RECIPIENT_FPR"]
    bao = yaml.safe_load_all((root / OPENBAO).read_text())
    bao_pin = [e["value"] for d in bao if d and d.get("kind") == "CronJob"
               for c in d["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"]
               for e in c["env"] if e["name"] == "RECIPIENT_FPR"]
    assert [pin] == bao_pin, "the two backups must pin the same recipient"

    lib = (root / LIB_S3).read_text()
    assert 'etcd)   echo "storage etcd-backup-s3-credentials ACCESS_KEY_ID ACCESS_SECRET_KEY etcd-backup"' in lib
    assert '[ "${names[$i]}" = etcd ] || actions=' in lib, "the etcd identity must not get Read"
    assert re.search(r"^for bucket in [^\n]*\betcd-backup\b", (root / STORAGE).read_text(), re.M), "bucket is created"
    netpol = [d for d in yaml.safe_load_all((root / NETPOL).read_text())
              if d and d["metadata"]["name"] == "seaweedfs-s3-ingress-policy"][0]
    assert any(f.get("podSelector", {}).get("matchLabels") == {"app.kubernetes.io/name": "etcd-snapshot"}
               for r in netpol["spec"]["ingress"] for f in r["from"]), "S3 ingress from the snapshot pod"
    phase2 = (root / PHASE2).read_text()
    assert "openbao_backup_check_activation etcd-snapshot" in phase2, "Phase 2 reports the activation state"


def alert_rule(root):
    for doc in yaml.safe_load_all((root / ALERTS).read_text()):
        for group in (doc or {}).get("spec", {}).get("groups", []):
            for rule in group["rules"]:
                if rule.get("alert") == "EtcdSnapshotBackupStale":
                    return rule
    raise AssertionError("alert EtcdSnapshotBackupStale is missing")


def alerts(root):
    rule = alert_rule(root)
    assert rule["for"] == "15m" and rule["labels"]["severity"] == "critical"
    if not shutil.which("promtool"):
        print("SKIP: promtool unavailable; R517 alert cases not run")
        return
    sel = '{namespace="storage",cronjob="etcd-snapshot"}'
    fire = [{"exp_labels": {"severity": "critical", "namespace": "storage", "cronjob": "etcd-snapshot"},
             "exp_annotations": rule["annotations"]}]

    def case(values, at, expect):
        series = [{"series": f"{m}{sel}", "values": v} for m, v in values.items()]
        return {"interval": "1m", "input_series": series,
                "alert_rule_test": [{"eval_time": at, "alertname": "EtcdSnapshotBackupStale",
                                     "exp_alerts": fire if expect else []}]}

    old, seen, last = "0x600", "kube_cronjob_created", "kube_cronjob_status_last_successful_time"
    tests = [
        case({seen: old, last: "60x600"}, "8h10m", False),       # 8h old, inside for:
        case({seen: old, last: "60x600"}, "8h20m", True),        # stale
        case({seen: old, last: "25200x600"}, "9h", False),       # succeeded 2h ago
        case({seen: old}, "8h20m", True),                        # never succeeded
        case({seen: old}, "7h", False),                          # fresh cluster
        case({seen: old, "kube_cronjob_spec_suspend": "1x600"}, "9h", False),
    ]
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        (t / "rules.yaml").write_text(yaml.safe_dump({"groups": [{"name": "g", "rules": [rule]}]}))
        (t / "test.yaml").write_text(yaml.safe_dump({"rule_files": ["rules.yaml"], "tests": tests}))
        p = subprocess.run(["promtool", "test", "rules", "test.yaml"], cwd=t, capture_output=True, text=True,
                           timeout=HANG_TIMEOUT)
        assert p.returncode == 0, f"promtool: {p.stdout}{p.stderr}"


_CERTS = {}


def certs():
    if not _CERTS:
        tmp = tempfile.TemporaryDirectory()
        t = Path(tmp.name)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "30", "-subj", "/CN=t",
                        "-keyout", str(t / "key.pem"), "-out", str(t / "cert.pem")],
                       check=True, capture_output=True, timeout=HANG_TIMEOUT)
        out = subprocess.run(["openssl", "x509", "-in", str(t / "cert.pem"), "-noout", "-fingerprint", "-sha256"],
                             check=True, capture_output=True, text=True, timeout=HANG_TIMEOUT).stdout
        _CERTS.update(dir=tmp, key=t / "key.pem", cert=t / "cert.pem", fpr=out.split("=", 1)[1].strip())
    return _CERTS


def fake_snapshot():
    body = os.urandom(512 * 64)
    return body + hashlib.sha256(body).digest()


def run_encrypt(root, data, cert=None, fpr=None, break_openssl=False):
    c = certs()
    script = [x for x in pod_of(root)[1]["initContainers"] if x["name"] == "encrypt"][0]["command"][2]
    tmp = tempfile.TemporaryDirectory()
    t = Path(tmp.name)
    for d in ("work", "out", "recipient", "bin"):
        (t / d).mkdir()
    if data is not None:
        (t / "work/etcd.snap").write_bytes(data)
    (t / "recipient/recipient.pem").write_text(c["cert"].read_text() if cert is None else cert)
    for old, new in (("CERT=/recipient/recipient.pem", f"CERT={t}/recipient/recipient.pem"),
                     ("PLAIN=/work/etcd.snap", f"PLAIN={t}/work/etcd.snap"), ("OUT=/out", f"OUT={t}/out")):
        assert script.count(old) == 1, old
        script = script.replace(old, new)
    env = dict(os.environ, RECIPIENT_FPR=c["fpr"] if fpr is None else fpr)
    if break_openssl:
        real = shutil.which("openssl")
        (t / "bin/openssl").write_text(f'#!/bin/sh\ncase " $* " in *" cms -encrypt "*)\n  while [ "$1" != -out ]; do shift; done\n  # CMS-shaped output, then a failure\n  printf "\\060\\200\\006\\011\\052\\206\\110\\206\\367\\015\\001\\007\\003xx\\000\\000" > "$2"; exit 1 ;;\nesac\nexec {real} "$@"\n')
        (t / "bin/openssl").chmod(0o755)
        env["PATH"] = f"{t}/bin:{env['PATH']}"
    p = subprocess.run(["/bin/sh", "-ec", script], env=env, capture_output=True, text=True, timeout=HANG_TIMEOUT)
    return tmp, p, sorted((t / "out").iterdir()), (t / "work/etcd.snap").exists()


def behavior_encrypt(root):
    c = certs()
    good = fake_snapshot()
    tmp, p, out, plain = run_encrypt(root, good)
    assert p.returncode == 0 and len(out) == 1 and not plain, f"good snapshot: {p.stderr}"
    assert re.fullmatch(r"etcd-\d{8}T\d{6}Z\.snap\.cms", out[0].name), out[0].name
    dec = subprocess.run(["openssl", "cms", "-decrypt", "-binary", "-inform", "DER", "-in", str(out[0]),
                          "-inkey", str(c["key"]), "-recip", str(c["cert"])], capture_output=True, timeout=HANG_TIMEOUT)
    assert dec.returncode == 0 and dec.stdout == good, "decrypts to the snapshot"

    flipped = bytearray(good)
    flipped[1000] ^= 1
    cases = {
        "cut 100 bytes": dict(data=good[:-100]), "hash cut off": dict(data=good[:-32]),
        "cut to half": dict(data=good[: len(good) // 2]), "flipped bit": dict(data=bytes(flipped)),
        "cut on a page": dict(data=good[:512 * 8 + 32]), "empty": dict(data=b""), "no snapshot": dict(data=None),
        "empty recipient": dict(data=good, cert=""), "wrong fingerprint": dict(data=good, fpr="00:11"),
        "private key": dict(data=good, cert=c["cert"].read_text() + c["key"].read_text()),
        "openssl fails": dict(data=good, break_openssl=True),
        "private key text": dict(data=good, cert=c["cert"].read_text() + "PRIVATE KEY\n"),
    }
    for name, kw in cases.items():
        tmp, p, out, plain = run_encrypt(root, **kw)
        assert p.returncode != 0 and not out and not plain, f"{name}: rc={p.returncode} out={out} plain={plain}"


FAKE_AWS = """#!/usr/bin/env python3
import hashlib, json, os, sys
store = os.environ["STORE"]
args = sys.argv[1:]
open(os.environ["CALLS"], "a").write(json.dumps(args) + "\\n")
opt = {a: args[i + 1] for i, a in enumerate(args[:-1]) if a.startswith("--")}
op = args[args.index("s3api") + 1]
fail = os.environ.get("FAIL", "")
if fail == op:
    sys.exit(1)
if op == "put-object":
    data = open(opt["--body"], "rb").read()
    if fail != "lost":
        open(os.path.join(store, opt["--key"]), "wb").write(data)
    print('"%s"' % ("0" * 32 if fail == "etag" else hashlib.md5(data).hexdigest()))
elif op == "list-objects-v2":
    for name in sorted(os.listdir(store)):
        data = open(os.path.join(store, name), "rb").read()
        print('%s\\t%d\\t"%s"' % (name, len(data), hashlib.md5(data).hexdigest()))
elif op == "delete-object":
    os.remove(os.path.join(store, opt["--key"]))
"""


def behavior_upload(root):
    upload = pod_of(root)[1]["containers"][0]
    script = upload["command"][2]
    keep = {e["name"]: e.get("value") for e in upload["env"]}["KEEP_DAYS"]
    now = "etcd-%s.snap.cms"
    from datetime import datetime, timedelta, timezone
    stamp = lambda days: now % (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y%m%dT%H%M%SZ")
    old1, old2, recent, foreign = stamp(30), stamp(8), stamp(6), "etcd-0-manual-copy"
    new, future = stamp(0), stamp(-1)

    def run(fail="", extra_out=False, name=new):
        tmp = tempfile.TemporaryDirectory()
        t = Path(tmp.name)
        for d in ("out", "s3", "store", "bin"):
            (t / d).mkdir()
        (t / "out" / name).write_bytes(b"ciphertext")
        if extra_out:
            (t / "out" / stamp(1)).write_bytes(b"x")
        (t / "s3/ACCESS_KEY_ID").write_text("AKIDFIXTURE")
        (t / "s3/ACCESS_SECRET_KEY").write_text("SECRETFIXTURE")
        for k in (old1, old2, recent, foreign):
            (t / "store" / k).write_bytes(b"old")
        (t / "bin/aws").write_text(FAKE_AWS)
        (t / "bin/aws").chmod(0o755)
        s = script.replace("/out/", f"{t}/out/").replace("/s3/", f"{t}/s3/")
        env = dict(os.environ, PATH=f"{t}/bin:{os.environ['PATH']}", STORE=str(t / "store"), CALLS=str(t / "calls"),
                   FAIL=fail, S3_ENDPOINT="http://s3.invalid", BUCKET="etcd-backup", KEEP_DAYS=keep, HOME=str(t))
        p = subprocess.run(["/bin/sh", "-ec", s], env=env, capture_output=True, text=True, timeout=HANG_TIMEOUT)
        calls = (t / "calls").read_text() if (t / "calls").exists() else ""
        assert "SECRETFIXTURE" not in calls + p.stdout + p.stderr and "AKIDFIXTURE" not in calls, "key leaked"
        return p, set(os.listdir(t / "store"))

    p, left = run()
    assert p.returncode == 0 and left == {new, recent, foreign}, f"retention: {p.stderr} {left}"
    # a clock far ahead must not make this run's own object expire
    p, left = run(name=old2)
    assert p.returncode == 0 and old2 in left, f"own object kept: {p.stderr} {left}"
    for fail in ("put-object", "etag", "lost", "list-objects-v2"):
        p, left = run(fail=fail)
        assert p.returncode != 0 and {old1, old2, recent} <= left, f"{fail}: must delete nothing ({left})"
    p, left = run(fail="delete-object")
    assert p.returncode != 0, "a failed delete must fail the job"
    p, left = run(extra_out=True)
    assert p.returncode != 0 and {old1, old2} <= left, "two files in /out"


FAKE_KUBECTL = """#!/bin/sh
case " $* " in
  *" get cronjob etcd-snapshot "*) printf '%s' "${CJ:-}" ;;
  *" get configmap openbao-backup-recipient "*) printf '%s' "${CM:-}" ;;
  *" get configmap etcd-backup-enc-record "*) printf '%s' "${RECORD:-}" ;;
esac
"""


def behavior_checks(root):
    c = certs()
    cj = json.dumps({"kind": "CronJob", "spec": {"jobTemplate": {"spec": {"template": {"spec": {
        "initContainers": [{"env": [{"name": "RECIPIENT_FPR", "value": c["fpr"]}]}], "containers": [{}]}}}}},
        "status": {"lastSuccessfulTime": "2000-01-01T00:00:00Z"}})
    cm = json.dumps({"data": {"recipient.pem": c["cert"].read_text()}})
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        (t / "kubectl").write_text(FAKE_KUBECTL)
        (t / "sudo").write_text('#!/bin/sh\nshift\nexec "$@"\n')
        for f in ("kubectl", "sudo"):
            (t / f).chmod(0o755)
        (t / "enc.yaml").write_text("fixture")
        base = dict(os.environ, PATH=f"{t}:{os.environ['PATH']}", ETCD_ENC_FILE=str(t / "enc.yaml"))

        def verify(**env):
            p = subprocess.run(["bash", str(root / VERIFY), "--section=etcd"], env=dict(base, **env),
                               capture_output=True, text=True, timeout=HANG_TIMEOUT)
            return p.returncode, p.stdout

        rc, out = verify(CJ=cj, CM="")
        assert rc == 1 and "DEGRADED" in out and "is missing" in out, out
        rc, out = verify(CJ=cj, CM=cm)
        assert rc == 1 and "is stale" in out and "no record that" in out, out
        fresh = cj.replace("2000-01-01T00:00:00Z", subprocess.run(["date", "-u", "+%Y-%m-%dT%H:%M:%SZ"],
                           capture_output=True, text=True, check=True, timeout=HANG_TIMEOUT).stdout.strip())
        rc, out = verify(CJ=fresh, CM=cm, RECORD="0" * 64)
        assert rc == 0 and "changed since it was recorded" in out, out
        rc, out = verify(CJ=fresh, CM=cm, RECORD=hashlib.sha256(b"fixture").hexdigest())
        assert rc == 0 and "matches the recorded offline copy" in out and "[WARN]" not in out, out


def check(root):
    static(root)
    behavior_encrypt(root)
    behavior_upload(root)
    behavior_checks(root)
    alerts(root)


MUTATIONS = (
    ("server key mounted", MANIFEST, "path: /etc/kubernetes/pki/etcd/healthcheck-client.key", "path: /etc/kubernetes/pki/etcd/server.key"),
    ("plaintext on disk", MANIFEST, "                medium: Memory\n                sizeLimit: 1Gi", "                sizeLimit: 1Gi"),
    ("unbounded plaintext", MANIFEST, "sizeLimit: 1Gi", "sizeLimit: 4Gi"),
    ("limit below tmpfs", MANIFEST, "memory: 1280Mi", "memory: 512Mi"),
    ("not pinned to control planes", MANIFEST, "node-role.kubernetes.io/control-plane: \"\"", "kubernetes.io/os: linux"),
    ("optional recipient", MANIFEST, "optional: false", "optional: true"),
    ("other pin", MANIFEST, "6E:DD:44", "00:DD:44"),
    ("no status check", MANIFEST, '"snapshot", "status", "/work/etcd.snap"', '"version"'),
    ("image not in the airgap list", MANIFEST, "registry.k8s.io/etcd:3.7.3-0", "registry.k8s.io/etcd:3.7.4-0"),
    ("no hash check", MANIFEST, '[ "${GOT_SUM}" = "${WANT_SUM}" ] || fail', 'true || fail'),
    ("no private key refusal", MANIFEST, "grep -q 'PRIVATE KEY'", "grep -q 'NO_SUCH'"),
    ("plaintext left behind", MANIFEST, """trap 'rm -f "${PLAIN}" "${TMP}"' EXIT""", """trap 'rm -f "${TMP}"' EXIT"""),
    ("publish a failed encrypt", MANIFEST, '-keyopt rsa_padding_mode:oaep\n', '-keyopt rsa_padding_mode:oaep || true\n'),
    ("ETag ignored", MANIFEST, '[ "${ETAG}" = "\\"${MD5}\\"" ] || fail', 'true || fail'),
    ("listing ignored", MANIFEST, "END { exit !f }", "END { exit 0 }"),
    ("own object expires", MANIFEST, "$1 != new && $1 < cut", "$1 < cut"),
    ("delete failure ignored", MANIFEST, '--key "${old}" >/dev/null\n', '--key "${old}" >/dev/null || true\n'),
    ("deletes foreign objects", MANIFEST, r"grep -E '^etcd-[0-9]{8}T[0-9]{6}Z\.snap\.cms$'", "grep -E '.'"),
    ("retention too short", MANIFEST, 'value: "7"', 'value: "1"'),
    ("etcd identity may read", LIB_S3, '[ "${names[$i]}" = etcd ] || actions=', "true && actions="),
    ("no bucket", STORAGE, "cnpg-backup etcd-backup; do", "cnpg-backup; do"),
    ("no netpol", NETPOL, "app.kubernetes.io/name: etcd-snapshot", "app.kubernetes.io/name: nothing"),
    ("no phase 2 report", PHASE2, "openbao_backup_check_activation etcd-snapshot", "openbao_backup_check_activation"),
    ("init container pin unread", LIB_ACT, '(pod.get("initContainers") or []) + ', ""),
    ("key change unnoticed", VERIFY, '[ "${ENC_RECORD}" != "${ENC_SUM}" ]', "false"),
    ("stale passes", VERIFY, "-le 28800", "-le 999999999999"),
    ("alert too late", ALERTS, 'cronjob="etcd-snapshot"}) > 28800)\n                and', 'cronjob="etcd-snapshot"}) > 2880000)\n                and'),
    ("never-succeeded silent", ALERTS, 'kube_cronjob_created{namespace="storage",cronjob="etcd-snapshot"}) > 28800', 'kube_cronjob_created{namespace="storage",cronjob="etcd-snapshot"}) > 2880000'),
)


def mutation_verify():
    survivors = []
    for name, rel, old, new in MUTATIONS:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            for f in FILES:
                (t / f).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / f, t / f)
            text = (t / rel).read_text()
            assert old in text, f"mutation anchor missing ({name}): {old!r}"
            (t / rel).write_text(text.replace(old, new))
            try:
                check(t)
            except Exception:  # any failure of the check rejects the mutation
                continue
            survivors.append(name)
    assert not survivors, f"mutations not rejected: {survivors}"
    print(f"{len(MUTATIONS)} mutations rejected")


if __name__ == "__main__":
    check(ROOT)
    if "--mutation-verify" in sys.argv[1:]:
        mutation_verify()
    print("R517 etcd snapshot backup: OK")
