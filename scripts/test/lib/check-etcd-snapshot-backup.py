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
APP = "gitops/charts/narwhal-apps/templates/etcd-backup.yaml"
FILES = (APP, MANIFEST, OPENBAO, ALERTS, NETPOL, LIB_S3, LIB_ACT, STORAGE, PHASE2, VERIFY, IMAGES, KUBEADM, VERSIONS)


def pod_of(root):
    cj = yaml.safe_load((root / MANIFEST).read_text())
    return cj, cj["spec"]["jobTemplate"]["spec"]["template"]["spec"]


def static(root):
    cj, pod = pod_of(root)
    spec, job = cj["spec"], cj["spec"]["jobTemplate"]["spec"]
    assert spec["schedule"] == "15 */6 * * *" and spec["concurrencyPolicy"] == "Replace", "6h schedule, Replace"
    assert job["activeDeadlineSeconds"] == 1200 and job["backoffLimit"] <= 2, "bounded job"
    assert spec["startingDeadlineSeconds"] == 1200 and not spec.get("suspend"), "20 min start window, not suspended"
    app = (root / APP).read_text()
    assert 'include: "etcd-backup.yaml"' in app and "path: resources" in app, "the Application deploys the manifest"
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
    notes = cj["spec"]["jobTemplate"]["spec"]["template"]["metadata"]["annotations"]
    assert notes["backup.velero.io/backup-volumes-excludes"] == "work,out", "volume exclusion"
    upload = by["upload"]
    assert upload["securityContext"]["runAsNonRoot"] is True and upload["securityContext"]["runAsUser"] > 0, "upload non-root"
    env = {e["name"]: e.get("value") for e in upload["env"]}
    assert env["S3_ENDPOINT"] == "http://seaweedfs-s3.storage.svc.cluster.local:8333" and env["BUCKET"] == "etcd-backup", env
    assert env["KEEP_MIN"] == "28" and env["KEEP_DAYS"] == "7", env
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


JOB = '{namespace="storage",cronjob="etcd-snapshot"}'
_LAST = f"max by (namespace, cronjob) (kube_cronjob_status_last_successful_time{JOB})"
_CREATED = f"max by (namespace, cronjob) (kube_cronjob_created{JOB})"
STALE_EXPR = f"""(((time() - {_LAST} > 28800) and on (namespace, cronjob) ({_LAST} > 0))
  or ((time() - {_CREATED} > 28800) unless on (namespace, cronjob) ({_LAST} > 0)))"""


def alert_rule(root, name="EtcdSnapshotBackupStale"):
    for doc in yaml.safe_load_all((root / ALERTS).read_text()):
        for group in (doc or {}).get("spec", {}).get("groups", []):
            for rule in group["rules"]:
                if rule.get("alert") == name:
                    return rule
    raise AssertionError(f"alert {name} is missing")


def alerts(root):
    rule, gone = alert_rule(root), alert_rule(root, "EtcdSnapshotBackupAbsent")
    assert rule["for"] == "15m" and rule["labels"]["severity"] == "critical"
    assert gone["for"] == "15m" and gone["labels"]["severity"] == "critical"
    # CI has no promtool, so the expressions are pinned as well; the promtool cases below show that they are right.
    assert "".join(rule["expr"].split()) == "".join(STALE_EXPR.split()), "EtcdSnapshotBackupStale: expression changed"
    assert gone["expr"].strip() == f"absent(kube_cronjob_created{JOB})", "EtcdSnapshotBackupAbsent: expression changed"
    if not shutil.which("promtool"):
        print("SKIP: promtool unavailable; R517 alert cases not run")
        return
    sel = JOB
    fire = {r["alert"]: [{"exp_labels": {"severity": "critical", "namespace": "storage", "cronjob": "etcd-snapshot"},
                          "exp_annotations": r["annotations"]}] for r in (rule, gone)}

    def case(values, at, expect=(), suspend="0x600"):
        if values:
            values = dict(values, kube_cronjob_spec_suspend=suspend)
        series = [{"series": f"{m}{sel}", "values": v} for m, v in values.items()]
        return {"interval": "1m", "input_series": series,
                "alert_rule_test": [{"eval_time": at, "alertname": a, "exp_alerts": fire[a] if a in expect else []}
                                    for a in fire]}

    old, seen, last = "0x600", "kube_cronjob_created", "kube_cronjob_status_last_successful_time"
    stale, absent = ("EtcdSnapshotBackupStale",), ("EtcdSnapshotBackupAbsent",)
    tests = [
        case({seen: old, last: "60x600"}, "8h10m"),              # 8h old, inside for:
        case({seen: old, last: "60x600"}, "8h20m", stale),       # stale
        case({seen: old, last: "25200x600"}, "9h"),              # succeeded 2h ago
        case({seen: old}, "8h20m", stale),                       # never succeeded
        case({seen: old}, "7h"),                                 # fresh cluster
        case({seen: old, last: "60x600"}, "9h", stale, "1x600"),  # suspended
        case({seen: "0x60 stale"}, "1h30m", absent),             # deleted
        case({}, "20m", absent),                                 # no kube-state-metrics data
    ]
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        (t / "rules.yaml").write_text(yaml.safe_dump({"groups": [{"name": "g", "rules": [rule, gone]}]}))
        (t / "test.yaml").write_text(yaml.safe_dump({"rule_files": ["rules.yaml"], "tests": tests}))
        p = subprocess.run(["promtool", "test", "rules", "test.yaml"], cwd=t, capture_output=True, text=True,
                           timeout=HANG_TIMEOUT)
        assert p.returncode == 0, f"promtool: {p.stdout}{p.stderr}"


_CERTS = {}


def make_cert(t, name, newkey=("rsa:3072",), days="30"):
    """A self-signed certificate: (key path, certificate text, SHA-256 fingerprint)."""
    key, cert = t / f"{name}.key", t / f"{name}.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", *newkey, "-nodes", "-days", days, "-subj", "/CN=t",
                    "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True, timeout=HANG_TIMEOUT)
    out = subprocess.run(["openssl", "x509", "-in", str(cert), "-noout", "-fingerprint", "-sha256"],
                         check=True, capture_output=True, text=True, timeout=HANG_TIMEOUT).stdout
    return key, cert.read_text(), out.split("=", 1)[1].strip()


def certs():
    if not _CERTS:
        tmp = tempfile.TemporaryDirectory()
        t = Path(tmp.name)
        key, cert, fpr = make_cert(t, "good")
        (t / "cert.pem").write_text(cert)
        _CERTS.update(dir=tmp, key=key, cert=t / "cert.pem", fpr=fpr)
        # each is pinned by its own fingerprint, so only the key or lifetime rule can refuse it
        _CERTS["bad"] = {
            "weak key": make_cert(t, "weak", ("rsa:2048",)),
            "EC key": make_cert(t, "ec", ("ec", "-pkeyopt", "ec_paramgen_curve:prime256v1")),
            "expiring": make_cert(t, "expiring", days="1"),
        }
    return _CERTS


def fake_snapshot():
    body = os.urandom(512 * 64)
    return body + hashlib.sha256(body).digest()


def run_encrypt(root, data, cert=None, fpr=None, break_openssl=None):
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
        # CMS-shaped output then a failure; or a success with a wrong head / cut-off output
        good = "\\060\\200\\006\\011\\052\\206\\110\\206\\367\\015\\001\\007\\003xx"
        body, rc = {"fail": (good + "\\000\\000", 1), "bad head": ("x" * 20 + "\\000\\000", 0),
                    "cut off": (good, 0)}[break_openssl]
        real = shutil.which("openssl")
        (t / "bin/openssl").write_text(
            '#!/bin/sh\ncase " $* " in *" cms -encrypt "*)\n  while [ "$1" != -out ]; do shift; done\n'
            f'  printf "{body}" > "$2"; exit {rc} ;;\nesac\nexec {real} "$@"\n')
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
    how = subprocess.run(["openssl", "cms", "-cmsout", "-print", "-inform", "DER", "-in", str(out[0])],
                         capture_output=True, text=True, timeout=HANG_TIMEOUT).stdout
    assert "aes-256-cbc" in how and "rsaesOaep" in how, "AES-256 content, RSA-OAEP key wrap"

    flipped = bytearray(good)
    flipped[1000] ^= 1
    cases = {
        "cut 100 bytes": dict(data=good[:-100]), "hash cut off": dict(data=good[:-32]),
        "cut to half": dict(data=good[: len(good) // 2]), "flipped bit": dict(data=bytes(flipped)),
        "cut on a page": dict(data=good[:512 * 8 + 32]), "empty": dict(data=b""), "no snapshot": dict(data=None),
        "empty recipient": dict(data=good, cert=""), "wrong fingerprint": dict(data=good, fpr="00:11"),
        "private key": dict(data=good, cert=c["cert"].read_text() + c["key"].read_text()),
        "openssl fails": dict(data=good, break_openssl="fail"),
        "not EnvelopedData": dict(data=good, break_openssl="bad head"),
        "ciphertext cut off": dict(data=good, break_openssl="cut off"),
        "private key text": dict(data=good, cert=c["cert"].read_text() + "PRIVATE KEY\n"),
    }
    for name, (_, cert, fpr) in c["bad"].items():
        cases[name] = dict(data=good, cert=cert, fpr=fpr)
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
    sent = data[:-1] if fail == "short-store" else data
    if fail != "lost":
        open(os.path.join(store, opt["--key"]), "wb").write(sent)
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
    vals = {e["name"]: e.get("value") for e in upload["env"]}
    from datetime import datetime, timedelta, timezone
    at = datetime.now(timezone.utc)
    stamp = lambda days, sec=0: "etcd-%s.snap.cms" % (at - timedelta(days=days, seconds=sec)).strftime("%Y%m%dT%H%M%SZ")
    keep = 28
    young = {stamp(1, n) for n in range(keep - 2)}  # with this run's object: one short of `keep`
    old1, old2, old3 = stamp(8), stamp(9), stamp(30)
    foreign, new = "etcd-0-manual-copy", stamp(0)

    def run(names, fail="", extra_out=False, name=new):
        tmp = tempfile.TemporaryDirectory()
        t = Path(tmp.name)
        for d in ("out", "s3", "store", "bin"):
            (t / d).mkdir()
        (t / "out" / name).write_bytes(b"ciphertext")
        if extra_out:
            (t / "out" / stamp(1)).write_bytes(b"x")
        (t / "s3/ACCESS_KEY_ID").write_text("AKIDFIXTURE")
        (t / "s3/ACCESS_SECRET_KEY").write_text("SECRETFIXTURE")
        for k in names:
            (t / "store" / k).write_bytes(b"old")
        (t / "bin/aws").write_text(FAKE_AWS)
        (t / "bin/aws").chmod(0o755)
        s = script.replace("/out/", f"{t}/out/").replace("/s3/", f"{t}/s3/")
        env = dict(os.environ, PATH=f"{t}/bin:{os.environ['PATH']}", STORE=str(t / "store"), CALLS=str(t / "calls"),
                   FAIL=fail, S3_ENDPOINT="http://s3.invalid", BUCKET="etcd-backup", KEEP_DAYS=vals["KEEP_DAYS"],
                   KEEP_MIN=vals["KEEP_MIN"], HOME=str(t))
        p = subprocess.run(["/bin/sh", "-ec", s], env=env, capture_output=True, text=True, timeout=HANG_TIMEOUT)
        calls = (t / "calls").read_text() if (t / "calls").exists() else ""
        assert "SECRETFIXTURE" not in calls + p.stdout + p.stderr and "AKIDFIXTURE" not in calls, "key leaked"
        return p, set(os.listdir(t / "store"))

    everything = young | {old1, old2, old3, foreign}
    p, left = run(everything)
    # young + new = 27, so the newest old object is the 28th and stays
    assert p.returncode == 0 and left == young | {new, old1, foreign}, f"retention: {p.stderr} {sorted(left)}"
    assert "sha256=" + hashlib.sha256(b"ciphertext").hexdigest() in p.stdout, "the log carries the ciphertext SHA-256"
    # 40 snapshots younger than 7 days: every one stays even above `keep`
    young40 = {stamp(6, n) for n in range(40)}
    p, left = run(young40)
    assert p.returncode == 0 and left == young40 | {new}, f"young > keep: {p.stderr} {len(left)}"
    # a clock far ahead: every stored snapshot looks expired, the newest `keep` names stay all the same
    aged = [stamp(30 + n) for n in range(40)]
    p, left = run(aged)
    assert p.returncode == 0 and left == {new, *aged[: keep - 1]}, f"clock ahead: {p.stderr} {len(left)}"
    # this run's object is older than every stored one (clock behind): it is never expired
    mine = stamp(400)
    p, left = run([stamp(10, n) for n in range(30)], name=mine)
    assert p.returncode == 0 and mine in left, f"own object kept: {p.stderr}"
    for fail in ("put-object", "etag", "lost", "short-store", "list-objects-v2"):
        p, left = run(everything, fail=fail)
        assert p.returncode != 0 and everything <= left and "snapshot OK:" not in p.stdout, \
            f"{fail}: must delete nothing and not log OK"
    p, left = run(everything, fail="delete-object")
    assert p.returncode != 0 and "sha256=" + hashlib.sha256(b"ciphertext").hexdigest() in p.stdout, \
        "a failed delete must fail the job after logging the uploaded snapshot's SHA-256"
    p, left = run(everything, extra_out=True)
    assert p.returncode != 0 and everything <= left, "two files in /out"


FAKE_KUBECTL = """#!/bin/sh
case " $* " in
  *" get cronjob etcd-snapshot "*) printf '%s' "${CJ:-}" ;;
  *" get configmap openbao-backup-recipient "*) printf '%s' "${CM:-}" ;;
  *" get secret etcd-backup-s3-credentials "*)
    [ "${S3SECRET:-}" = FAIL ] && exit 1
    printf '%s' "${S3SECRET-secret/etcd-backup-s3-credentials}" ;;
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
        assert rc == 1 and "more than 8h ago" in out and "no record that" in out, out
        rc, out = verify(CJ=cj, CM=cm, S3SECRET="")
        assert rc == 1 and "etcd-backup-s3-credentials is missing" in out, out
        never = cj.replace('"lastSuccessfulTime": "2000-01-01T00:00:00Z"', '')
        rc, out = verify(CJ=never, CM=cm)
        assert rc == 0 and "no successful run yet" in out and "[PASS] etcd snapshot" not in out, out
        fresh = cj.replace("2000-01-01T00:00:00Z", subprocess.run(["date", "-u", "+%Y-%m-%dT%H:%M:%SZ"],
                           capture_output=True, text=True, check=True, timeout=HANG_TIMEOUT).stdout.strip())
        rc, out = verify(CJ=fresh, CM=cm, RECORD="0" * 64)
        assert rc == 0 and "changed since it was recorded" in out, out
        rc, out = verify(CJ=fresh, CM=cm, RECORD=hashlib.sha256(b"fixture").hexdigest())
        assert rc == 0 and "matches the recorded offline copy" in out and "[WARN]" not in out, out
        rc, out = verify(CJ=fresh, CM=cm, S3SECRET="FAIL")
        assert rc == 0 and "unable to query Secret storage/etcd-backup-s3-credentials" in out \
            and "[PASS] etcd snapshot" not in out, out

        p2 = (root / PHASE2).read_text()
        p2_snip = p2[p2.index("# The etcd snapshot (#1178)"):p2.index('\nelse\n  echo "WARN: openbao-snapshot')]

        def phase2(**env):
            cmd = (f'set -euo pipefail; source "{root / LIB_ACT}"; DEGRADED_REASONS=(); ob_wait_attempts=1; ob_wait_interval=0\n'
                   f'{p2_snip}\nif [[ "${{#DEGRADED_REASONS[@]}}" -gt 0 ]]; then printf "DEGRADED:%s\\n" "${{DEGRADED_REASONS[@]}}"; fi')
            p = subprocess.run(["bash", "-c", cmd], env=dict(base, **env), capture_output=True, text=True,
                               check=True, timeout=HANG_TIMEOUT)
            return p.stdout

        p2_pending = phase2(CJ=never, CM=cm)
        assert "no successful run yet" in p2_pending and "DEGRADED:" not in p2_pending, p2_pending
        assert "DEGRADED:etcd-snapshot backup:" in phase2(CJ=never, CM=cm, S3SECRET="")
        assert "unable to query Secret storage/etcd-backup-s3-credentials (rc=2;" in phase2(CJ=fresh, CM=cm, S3SECRET="FAIL")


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
    ("no minimum kept", MANIFEST, "'NR > keep && $1 != new", "'$1 != new"),
    ("no age check", MANIFEST, " && $1 < cut", ""),
    ("minimum too small", MANIFEST, 'value: "28"', 'value: "3"'),
    ("AES-128", MANIFEST, "-aes-256-cbc", "-aes-128-cbc"),
    ("3DES", MANIFEST, "-aes-256-cbc", "-des-ede3-cbc"),
    ("no OAEP", MANIFEST, " -keyopt rsa_padding_mode:oaep", ""),
    ("RSA 1024 accepted", MANIFEST, "-ge 3072", "-ge 1024"),
    ("expiry not checked ahead", MANIFEST, "-checkend 86400", "-checkend 0"),
    ("no head check", MANIFEST, '[ "${HEAD}" = "308006092a864886f70d010703" ] || fail', 'true || fail'),
    ("no tail check", MANIFEST, '[ "${TAIL}" = "0000" ] || fail', 'true || fail'),
    ("suspended", MANIFEST, '  concurrencyPolicy: Replace\n', '  concurrencyPolicy: Replace\n  suspend: true\n'),
    ("a dead node blocks later runs", MANIFEST, '  concurrencyPolicy: Replace\n', '  concurrencyPolicy: Forbid\n'),
    ("start window 5s", MANIFEST, "startingDeadlineSeconds: 1200", "startingDeadlineSeconds: 5"),
    ("listing by key only", MANIFEST, "$1 == k && $2 == s && $3 == e", "$1 == k"),
    ("Velero label removed", MANIFEST, 'velero.io/exclude-from-backup: "true"', 'velero.io/exclude-from-backup: "false"'),
    ("Velero annotation removed", MANIFEST, "backup-volumes-excludes: work,out", "backup-volumes-excludes: none"),
    ("upload as root", MANIFEST, "runAsNonRoot: true", "runAsNonRoot: false"),
    ("wrong S3 host", MANIFEST, "seaweedfs-s3.storage.svc", "seaweedfs-s3.other.svc"),
    ("no SHA-256 in the log", MANIFEST, ", sha256=${SHA})", ")"),
    ("Application deploys nothing", APP, 'include: "etcd-backup.yaml"', 'include: "none.yaml"'),
    ("S3 Secret not looked at", LIB_ACT, '[ -z "${s3_secret}" ]', "false"),
    ("S3 Secret read error ignored", LIB_ACT,
     "s3-credentials -n storage --ignore-not-found -o name 2>/dev/null) || rc=$?",
     "s3-credentials -n storage --ignore-not-found -o name 2>/dev/null) || true"),
    ("age not looked at", LIB_ACT, '[ "${success_age}" -gt 28800 ]', "false"),
    ("never succeeded is ok", LIB_ACT, 'OPENBAO_BACKUP_STATE="pending"', 'OPENBAO_BACKUP_STATE="ok"'),
    ("suspend silences", ALERTS, """etcd-snapshot"}) > 0)\n              )\n            )\n""", """etcd-snapshot"}) > 0)\n              )\n            )\n            unless on (namespace, cronjob) (max by (namespace, cronjob) (kube_cronjob_spec_suspend{namespace="storage",cronjob="etcd-snapshot"}) >= 0)\n"""),
    ("no absent alert", ALERTS, 'absent(kube_cronjob_created{namespace="storage",cronjob="etcd-snapshot"})', 'vector(0) > 1'),
    ("etcd identity may read", LIB_S3, '[ "${names[$i]}" = etcd ] || actions=', "true && actions="),
    ("no bucket", STORAGE, "cnpg-backup etcd-backup; do", "cnpg-backup; do"),
    ("no netpol", NETPOL, "app.kubernetes.io/name: etcd-snapshot", "app.kubernetes.io/name: nothing"),
    ("no phase 2 report", PHASE2, "openbao_backup_check_activation etcd-snapshot", "openbao_backup_check_activation"),
    ("Phase 2 treats pending as degraded", PHASE2, "ok|suspended|pending)", "ok|suspended)"),
    ("init container pin unread", LIB_ACT, '(pod.get("initContainers") or []) + ', ""),
    ("key change unnoticed", VERIFY, '[ "${ENC_RECORD}" != "${ENC_SUM}" ]', "false"),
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
