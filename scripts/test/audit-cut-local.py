#!/usr/bin/env python3
"""Local run of the audit log pipeline (D-1155-CUT, #1155). Not part of the static suite.

Usage: audit-cut-local.py ALLOY LOKI [--cpu-lines N]

ALLOY and LOKI are the paths of the pinned release binaries (check their SHA256SUMS first). The three
kube_apiserver_audit components are read from this repository, both processes listen on 127.0.0.1 only
and are stopped at the end. The portal parser is not run here.
"""
import argparse
import importlib.util
import json
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
THRESHOLD = 131072
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("r457", ROOT / "scripts/test/lib/check-audit-log-pipeline.py")
r457 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r457)


def pipeline() -> str:
    copies = []
    for path, read in ((r457.K8SMON, r457.values_object), (r457.MON_SH, r457.boot_values)):
        copies.append(r457.audit_blocks(r457.collector(read((ROOT / path).read_text()))["extraConfig"]))
    assert copies[0] == copies[1] and len(copies[0]) == 3, "GitOps and bootstrap audit blocks differ"
    return "".join(f'{kind} "kube_apiserver_audit" {{\n{body}}}\n' for kind, body in copies[0].items())


def event(tag: str, **over) -> dict:
    e = {"kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Metadata", "auditID": tag, "stage": "ResponseComplete",
         "requestURI": "/api/v1/pods", "verb": "get", "user": {"username": "alice", "groups": ["system:authenticated"]},
         "sourceIPs": ["10.0.0.1"], "userAgent": "kubectl", "objectRef": {"resource": "pods", "namespace": "default"},
         "responseStatus": {"code": 200}, "requestReceivedTimestamp": "2026-12-23T10:00:00.000000Z",
         "stageTimestamp": "2026-12-23T10:00:00.100000Z", "annotations": {"authorization.k8s.io/decision": "allow"}}
    e.update(over)
    return e


def enc(e: dict) -> bytes:
    text = json.dumps(e, separators=(",", ":"), ensure_ascii=False)
    return text.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e").encode()


def sized(tag: str, size: int) -> bytes:
    return enc(event(tag, requestURI="a" * (size - len(enc(event(tag, requestURI=""))))))


LONG = "/x?" + "&" * 30000  # six bytes each on the wire: a line over the threshold
IMP = "impersonatedUser"
CRED, POD = "authentication.kubernetes.io/credential-id", "authentication.kubernetes.io/pod-name"
ISSUED = "authentication.kubernetes.io/issued-credential-id"


def maximum(tag: str, ch: str) -> bytes:
    """Every client field over its cap at once, with the longest annotation keys the apiserver accepts."""
    c = ch * 9000
    extra = {"authentication.kubernetes.io/" + k: [c, c, c] for k in ("credential-id", "pod-name", "pod-uid", "node-name", "node-uid")}
    user = {"username": c, "uid": c, "groups": [ch * 400] * 70, "extra": extra}
    ann = {"authorization.k8s.io/decision": c, "authorization.k8s.io/reason": c, ISSUED: c}
    ann.update({f"authentication.k8s.io/{'k' * 62}{i}": c for i in range(9)})
    status = {"status": c, "reason": c, "message": c, "code": 403}
    ref = {k: c for k in ("resource", "namespace", "name", "uid", "apiGroup", "apiVersion", "resourceVersion", "subresource")}
    return enc(event(tag + c, verb=c, requestURI=c * 2, userAgent=c, user=user, impersonatedUser=user, objectRef=ref,
                     authenticationMetadata={"impersonationConstraint": c}, responseStatus=status, annotations=ann,
                     sourceIPs=["ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255"] * 50))


def cases() -> dict[str, bytes]:
    many = {f"k{i:06d}": ["v"] for i in range(60000)}
    many.update({CRED: ["JTI=1"], POD: ["p"]})
    out = {
        "normal": enc(event("normal", requestURI="/x?a=1&b=<한글>\u2028", verb="\t")),
        "normal-nested-mark": enc(event("normal-nested-mark", user={"username": "narwhalTruncated", "extra": {"narwhalTruncated": ["x"]}})),
        "normal-many-extras": enc(event("normal-many-extras", impersonatedUser={"username": "v", "extra": {f"k{i}": ["v"] for i in range(100)}})),
        "at-threshold": sized("at-threshold", THRESHOLD),
        "over-threshold": sized("over-threshold", THRESHOLD + 1),
        "url": enc(event("url", requestURI="/x?" + "&" * 200000)),
        "xff": enc(event("xff", sourceIPs=["1.1.1.1"] * 130000 + ["192.0.2.9"])),
        "audit-id": enc(event("audit-id-" + "A" * 300000)),
        "multibyte": enc(event("multibyte", requestURI=LONG, user={"username": "x" + "가" * 600, "groups": []})),
        "bad-utf8": enc(event("bad-utf8", requestURI=LONG, userAgent="@@")).replace(b"@@", b"\xff" * 9000),
        "groups": enc(event("groups", impersonatedUser={"username": "v", "groups": [f"system:p{i:05d}" for i in range(20000)] + ["system:masters"]})),
        "extras": enc(event("extras", impersonatedUser={"username": "v", "extra": many})),
        "annotations": enc(event("annotations", annotations={"authorization.k8s.io/decision": "forbid", ISSUED: "JTI=2", "authentication.k8s.io/legacy-token": "t",
                                                              **{f"example.com/a{i}": "y" * 100 for i in range(2000)}})),
        "forged-mark": enc(event("forged-mark", requestURI=LONG, narwhalTruncated={"originalBytes": 1})),
        "body": enc(event("body", requestObject={"d": "s" * 200000})),
        "lease": enc(event("lease", verb="update", userAgent="u" * 200000, user={"username": "system:kube-scheduler"},
                           objectRef={"resource": "leases", "namespace": "kube-system", "name": "n"})),
    }
    out.update({f"max-{n}": maximum(f"max-{n}", ch) for n, ch in (("control", "\x01"), ("quote", '"'), ("emoji", "😀"))})
    return out


def verify(raw: dict[str, bytes], got: dict[str, str]) -> list[str]:
    bad: list[str] = []

    def need(ok: bool, what: str) -> None:
        if not ok:
            bad.append(what)

    need(set(raw) - set(got) == {"body", "lease"}, f"missing lines must be the body and lease drops, got {sorted(set(raw) - set(got))}")
    ev = {k: json.loads(v) for k, v in got.items()}
    for k, line in got.items():
        if len(raw[k]) <= THRESHOLD:
            need(line.encode() == raw[k], f"{k}: not byte-identical")
        else:
            mark = ev[k].get("narwhalTruncated") or {}
            need(mark.get("originalBytes") == len(raw[k]), f"{k}: mark missing or wrong")
            need(len(line.encode()) < r457.LOKI_MAX_LINE, f"{k}: {len(line.encode())} bytes")
    if bad:
        return bad
    cut = {k: v["narwhalTruncated"] for k, v in ev.items() if "narwhalTruncated" in v and len(raw[k]) > THRESHOLD}
    need("requestURI" in cut["url"]["cutFields"] and len(ev["url"]["requestURI"]) <= 8192, "url: requestURI not cut")
    need(len(ev["xff"]["sourceIPs"]) == 17 and ev["xff"]["sourceIPs"][-1] == "192.0.2.9", "xff: first 16 and the peer")
    need(len(ev["audit-id"]["auditID"]) == 300, "audit-id: not cut")
    name = ev["multibyte"]["user"]["username"]
    need("\ufffd" not in name and "user.username" in cut["multibyte"]["cutFields"] and len(name.encode()) <= 600, "multibyte: bad cut")
    need(len(ev["bad-utf8"]["userAgent"]) >= 190, f"bad-utf8: userAgent has {len(ev['bad-utf8']['userAgent'])} characters")
    need("system:masters" in ev["groups"][IMP]["groups"] and cut["groups"]["groupCounts"] == {IMP: 20001}, "groups: administrator group or count lost")
    need(set(ev["extras"][IMP]["extra"]) == {CRED, POD} and f"{IMP}.extra" in cut["extras"]["droppedFrom"], "extras: known keys")
    need(set(ev["annotations"]["annotations"]) == {"authorization.k8s.io/decision", ISSUED, "authentication.k8s.io/legacy-token"}
         and "annotations" in cut["annotations"]["droppedFrom"], f"annotations: kept {sorted(ev['annotations']['annotations'])}")
    return bad


def port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("alloy")
    ap.add_argument("loki")
    ap.add_argument("--cpu-lines", type=int, default=30)
    args = ap.parse_args()
    d = Path(tempfile.mkdtemp(prefix="audit-cut-local."))
    log, lp, ap_port = d / "audit.log", port(), port()
    log.touch()
    (d / "loki.yaml").write_text(f"""
auth_enabled: false
server: {{http_listen_address: 127.0.0.1, http_listen_port: {lp}, grpc_listen_address: 127.0.0.1, grpc_listen_port: {port()}, log_level: warn, grpc_server_max_recv_msg_size: 67108864, grpc_server_max_send_msg_size: 67108864}}
common: {{path_prefix: {d}/loki, replication_factor: 1, instance_addr: 127.0.0.1, ring: {{kvstore: {{store: inmemory}}}}, storage: {{filesystem: {{chunks_directory: {d}/loki/c, rules_directory: {d}/loki/r}}}}}}
memberlist: {{bind_addr: [127.0.0.1]}}
analytics: {{reporting_enabled: false}}
ingester: {{wal: {{enabled: false}}}}  # a disk over 90 % full would throttle every write
querier: {{max_concurrent: 2}}
frontend_worker: {{grpc_client_config: {{max_send_msg_size: 67108864, max_recv_msg_size: 67108864}}}}
limits_config: {{ingestion_rate_mb: 64, ingestion_burst_size_mb: 128, per_stream_rate_limit: 64MB, per_stream_rate_limit_burst: 128MB}}
schema_config: {{configs: [{{from: "2024-01-01", store: tsdb, object_store: filesystem, schema: v13, index: {{prefix: index_, period: 24h}}}}]}}
""")
    conf = pipeline().replace("/var/log/kubernetes/audit/audit.log", str(log)).replace('"30s"', '"1s"')
    (d / "config.alloy").write_text(conf + f'loki.write "loki" {{\n  endpoint {{\n    url = "http://127.0.0.1:{lp}/loki/api/v1/push"\n  }}\n}}\n')
    procs: list[subprocess.Popen] = []

    def get(p: int, path: str) -> str:
        return urllib.request.urlopen(f"http://127.0.0.1:{p}{path}", timeout=60).read().decode()

    def until(what: str, ok) -> None:
        deadline = time.time() + 300
        while time.time() < deadline:
            try:
                if ok():
                    return
            except OSError:
                pass
            time.sleep(0.5)
        raise SystemExit(f"FAIL: timeout waiting for {what}; logs in {d}")

    def metric(p: int, prefix: str) -> float:
        return sum(float(l.split()[-1]) for l in get(p, "/metrics").splitlines() if l.startswith(prefix))

    def start(name: str, cmd: list[str], p: int, ready: str) -> None:
        with open(d / f"{name}.log", "w") as out:
            procs.append(subprocess.Popen(cmd, stdout=out, stderr=subprocess.STDOUT, cwd=d, env={"HOSTNAME": "cp-local", "HOME": str(d)}))
        until(f"{name} ready", lambda: get(p, ready))

    def send(lines: list[bytes], expected: int) -> None:
        before = metric(ap_port, "loki_write_sent_entries_total")
        with open(log, "ab") as f:
            f.write(b"".join(line + b"\n" for line in lines))
        until(f"{expected} sent lines", lambda: metric(ap_port, "loki_write_sent_entries_total") >= before + expected)

    try:
        start("loki", [args.loki, f"-config.file={d}/loki.yaml"], lp, "/ready")
        start("alloy", [args.alloy, "run", str(d / "config.alloy"), f"--server.http.listen-addr=127.0.0.1:{ap_port}",
                        f"--storage.path={d}/alloy", "--disable-reporting"], ap_port, "/-/ready")
        time.sleep(4)
        raw = cases()
        for k, line in raw.items():
            send([line], 0 if k in ("body", "lease") else 1)
        query = urllib.parse.urlencode({"query": '{job="kube-apiserver-audit"}', "limit": 100, "since": "30m", "direction": "forward"})
        lines = [v[1] for s in json.loads(get(lp, "/loki/api/v1/query_range?" + query))["data"]["result"] for v in s["values"]]
        got = {}
        for line in lines:
            aid = json.loads(line)["auditID"]
            got[max((k for k in raw if aid.startswith(k)), key=len)] = line
        (d / "loki-lines.jsonl").write_text("".join(f"{v}\n" for v in got.values()))
        errors = verify(raw, got)
        if metric(lp, "loki_discarded_samples_total"):
            errors.append("Loki discarded a line")
        print("sizes (in -> out): " + ", ".join(f"{k} {len(raw[k])} -> {len(v.encode())}" for k, v in got.items()))
        imp = {"username": "v", "extra": {f"k{i:06d}": ["v"] for i in range(60000)}}
        ann = {f"example.com/a{i:06d}": "v" for i in range(30000)}
        for what, line in (("60000 extras", enc(event("cpu", impersonatedUser=imp))), ("30000 annotations", enc(event("cpu", annotations=ann)))):
            t0, c0 = time.time(), metric(ap_port, "process_cpu_seconds_total")
            send([line] * args.cpu_lines, args.cpu_lines)
            print(f"CPU: {args.cpu_lines} lines of {what} ({len(line)} bytes): Alloy CPU {metric(ap_port, 'process_cpu_seconds_total') - c0:.1f} s, wall {time.time() - t0:.1f} s")
    finally:
        for p in reversed(procs):
            p.terminate()
            try:
                p.wait(40)
            except subprocess.TimeoutExpired:
                p.kill()
    print("\n".join(f"FAIL: {e}" for e in errors) or f"PASS: {len(raw)} cases; logs in {d}")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
