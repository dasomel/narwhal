#!/usr/bin/env python3
"""R519 (#1178 follow-up): daily host-side pull of the newest encrypted etcd snapshot.

Verifies the static contract of `scripts/ops/pull-etcd-snapshot.sh`,
`scripts/ops/launchd/io.narwhal.etcd-snapshot-pull.plist.template` and
`docs/runbooks/etcd-snapshot-backup.md`, then executes `pull-etcd-snapshot.sh` under `/bin/bash`
against stubs (`kubectl`, `launchctl`, `osascript`) and a local HTTP server acting as the SeaweedFS
filer. `--mutation-verify` proves every guard fires.
"""
from __future__ import annotations

import datetime
import hashlib
import http.server
import json
import os
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import urllib.parse
from pathlib import Path

from hang_timeout import HANG_TIMEOUT

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = "scripts/ops/pull-etcd-snapshot.sh"
PLIST_TPL = "scripts/ops/launchd/io.narwhal.etcd-snapshot-pull.plist.template"
RUNBOOK = "docs/runbooks/etcd-snapshot-backup.md"
FILES = (SCRIPT, PLIST_TPL, RUNBOOK)
BASH_BIN = "/bin/bash" if Path("/bin/bash").is_file() else "bash"

_CMS_CACHE: dict[bytes, bytes] = {}


def make_cms_ciphertext(payload: bytes = b"fake-etcd-snapshot-db-payload" * 32) -> bytes:
    """Real BER indefinite-length CMS EnvelopedData DER produced by openssl, matching the CronJob."""
    if payload in _CMS_CACHE:
        return _CMS_CACHE[payload]
    with tempfile.TemporaryDirectory(prefix="narwhal-r519-cms-") as tmp:
        t = Path(tmp)
        key, cert, plain, out = t / "r.key", t / "r.pem", t / "in.bin", t / "out.cms"
        plain.write_bytes(payload)
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "2",
             "-subj", "/CN=r519", "-keyout", str(key), "-out", str(cert)],
            check=True, capture_output=True, timeout=HANG_TIMEOUT,
        )
        subprocess.run(
            ["openssl", "cms", "-encrypt", "-binary", "-aes-256-cbc", "-outform", "DER", "-stream",
             "-in", str(plain), "-out", str(out), "-recip", str(cert), "-keyopt", "rsa_padding_mode:oaep"],
            check=True, capture_output=True, timeout=HANG_TIMEOUT,
        )
        data = out.read_bytes()
    assert data[:13].hex() == "308006092a864886f70d010703" and data[-2:].hex() == "0000"
    _CMS_CACHE[payload] = data
    return data


def stamp_name(hours_ago: int = 1, extra_sec: int = 0) -> str:
    dt = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=hours_ago, seconds=extra_sec)
    return f"etcd-{dt.strftime('%Y%m%dT%H%M%SZ')}.snap.cms"


def static_check(root: Path) -> None:
    script_path = root / SCRIPT
    tpl_path = root / PLIST_TPL
    runbook_path = root / RUNBOOK
    assert script_path.is_file(), f"missing {SCRIPT}"
    assert tpl_path.is_file(), f"missing {PLIST_TPL}"
    assert runbook_path.is_file(), f"missing {RUNBOOK}"

    syn = subprocess.run([BASH_BIN, "-n", str(script_path)], capture_output=True, text=True, timeout=HANG_TIMEOUT)
    assert syn.returncode == 0, f"bash -n failed: {syn.stderr}"

    src = script_path.read_text(encoding="utf-8")
    assert "set -euo pipefail" in src and "umask 077" in src, "strict mode and umask 077 required"
    for forbidden in ("declare -A", "mapfile", "readarray"):
        assert not re.search(rf"\b{re.escape(forbidden)}\b", src), f"bash 4+ feature forbidden: {forbidden}"
    assert not re.search(r"\$\{[A-Za-z_][A-Za-z0-9_]*(\^\^|,,)\}", src), "bash 4+ case modification forbidden"

    # Never needs, asks for or accepts a private key, nor reads cluster S3 credentials.
    code_lines = "\n".join(l for l in src.splitlines() if not l.lstrip().startswith("#"))
    for bad_key in ("PRIVATE KEY", "-inkey", "--private-key", "etcd-backup-s3-credentials", "ACCESS_SECRET_KEY"):
        assert bad_key not in code_lines, f"pull script must not touch key/credential material: {bad_key}"
    assert "port-forward seaweedfs-filer-0 :8888" in code_lines, "must port-forward filer on a free local port (:8888)"
    assert "8888:8888" not in code_lines, "must not hardcode local port 8888"
    assert 'KEEP="${KEEP:-14}"' in code_lines, "default retention KEEP must be 14"
    assert 'MAX_AGE_HOURS="${MAX_AGE_HOURS:-48}"' in code_lines, "default staleness limit MAX_AGE_HOURS must be 48"

    tpl = tpl_path.read_text(encoding="utf-8")
    assert "<!-- Managed by narwhal pull-etcd-snapshot.sh -->" in tpl, "plist template needs managed marker"
    rendered_sample = tpl
    for ph, val in (
        ("__SCRIPT_PATH__", "/opt/narwhal/scripts/ops/pull-etcd-snapshot.sh"),
        ("__KUBECONFIG_PATH__", "/Users/op/.kube/config"),
        ("__CONTEXT__", "narwhal"),
        ("__TARGET_DIR__", "/Users/op/narwhal-backups/etcd"),
        ("__KEEP__", "14"),
        ("__MAX_AGE_HOURS__", "48"),
        ("__HOME__", "/Users/op"),
        ("__LOG_PATH__", "/Users/op/Library/Logs/io.narwhal.etcd-snapshot-pull.log"),
    ):
        assert ph in rendered_sample, f"plist template missing {ph}"
        rendered_sample = rendered_sample.replace(ph, val)
    pl = plistlib.loads(rendered_sample.encode("utf-8"))
    assert pl["Label"] == "io.narwhal.etcd-snapshot-pull"
    assert pl["RunAtLoad"] is True and pl["StartInterval"] == 86400, "launchd agent must run at load and once a day"
    assert pl["StandardOutPath"].startswith("/Users/op/Library/Logs/")
    assert pl["StandardErrorPath"].startswith("/Users/op/Library/Logs/")

    rb = runbook_path.read_text(encoding="utf-8")
    for required in (
        "scripts/ops/pull-etcd-snapshot.sh",
        "--install-agent",
        "--uninstall-agent",
        "--status",
        "개인키를 쓰지 않습니다",
        "5.4절",
        "운영자 Mac 자체가 보호 대상",
        "/etc/kubernetes/enc/encryption-config.yaml",
        "/etc/kubernetes/pki/",
        "~/narwhal-backups/etcd` 안이나 snapshot 옆에 두지 마십시오",
        "운영자 Mac과 클러스터를 동시에 잃는",
    ):
        assert required in rb, f"{RUNBOOK} missing required guidance: {required}"


class FilerState:
    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self.objects: dict[str, bytes] = {}
        self.extra_names: list[str] = []
        self.page_size: int = 1000
        self.mode: str = "ok"
        self.head_calls: list[str] = []
        self.get_calls: list[str] = []
        self.list_calls: int = 0


def start_filer_server(state: FilerState) -> http.server.ThreadingHTTPServer:
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path in ("/buckets/etcd-backup", "/buckets/etcd-backup/"):
                state.list_calls += 1
                if state.mode == "list_500":
                    self.send_response(500)
                    self.end_headers()
                    return
                if "application/json" not in (self.headers.get("Accept") or ""):
                    self.send_response(406)
                    self.end_headers()
                    return
                qs = urllib.parse.parse_qs(parsed.query)
                after = (qs.get("lastFileName") or [""])[0]
                all_names = sorted(set(state.objects) | set(state.extra_names))
                if after:
                    all_names = [n for n in all_names if n > after]
                batch = all_names[: state.page_size]
                more = len(all_names) > state.page_size
                entries = [{"FullPath": f"/buckets/etcd-backup/{n}", "FileSize": len(state.objects.get(n, b"x"))}
                           for n in batch]
                payload = json.dumps({
                    "Path": "/buckets/etcd-backup",
                    "Entries": entries if entries else None,
                    "Limit": state.page_size,
                    "LastFileName": batch[-1] if batch else "",
                    "ShouldDisplayLoadMore": more,
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            self._serve_object(head_only=False)

        def do_HEAD(self) -> None:
            self._serve_object(head_only=True)

        def _serve_object(self, head_only: bool) -> None:
            parsed = urllib.parse.urlsplit(self.path)
            prefix = "/buckets/etcd-backup/"
            if not parsed.path.startswith(prefix):
                self.send_response(404)
                self.end_headers()
                return
            name = parsed.path[len(prefix):]
            if name not in state.objects:
                self.send_response(404)
                self.end_headers()
                return
            if head_only:
                state.head_calls.append(name)
            else:
                state.get_calls.append(name)
            if state.mode == "http_500" and not head_only:
                self.send_response(500)
                self.end_headers()
                return
            body = state.objects[name]
            md5 = hashlib.md5(body).hexdigest()
            etag = f'"{md5}"'
            if state.mode == "bad_etag":
                etag = '"' + ("0" * 32 if md5 != "0" * 32 else "1" * 32) + '"'
            elif state.mode == "weak_etag":
                etag = f'W/"{md5}"'
            elif state.mode == "multipart_etag":
                etag = f'"{md5}-2"'
            elif state.mode == "drift_on_get" and not head_only:
                etag = '"' + ("f" * 32 if md5 != "f" * 32 else "e" * 32) + '"'
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("ETag", etag)
            self.end_headers()
            if not head_only:
                out = body[:-5] if state.mode == "short_body" else body
                self.wfile.write(out)

    class Server(http.server.ThreadingHTTPServer):
        daemon_threads = True

    srv = Server(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


# Fast POSIX /bin/sh kubectl stub (~1ms startup vs ~35ms Python startup on macOS).
KUBECTL_STUB = """#!/bin/sh
printf '%s\\n' "$*" >> "${KUBECTL_LOG}"
kc="${KUBECONFIG:-${HOME}/.kube/config}"
ctx=""
cmd=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --kubeconfig) kc="$2"; shift 2 ;;
    --kubeconfig=*) kc="${1#*=}"; shift ;;
    --context) ctx="$2"; shift 2 ;;
    --context=*) ctx="${1#*=}"; shift ;;
    --request-timeout) shift 2 ;;
    --request-timeout=*) shift ;;
    *) cmd="${cmd}${cmd:+ }$1"; shift ;;
  esac
done
[ -f "${kc}" ] || exit 1
case "${cmd}" in
  "config current-context")
    cur="$(sed -n 's/^current=//p' "${kc}")"
    [ -n "${cur}" ] || exit 1
    printf '%s\\n' "${cur}"
    exit 0
    ;;
  "config view --minify"*)
    [ -n "${ctx}" ] || ctx="$(sed -n 's/^current=//p' "${kc}")"
    val="$(sed -n "s/^ctx:${ctx}=//p" "${kc}")"
    [ -n "${val}" ] || exit 1
    printf '%s\\n' "${val}"
    exit 0
    ;;
  "get --raw /readyz")
    case "${STUB_READYZ:-ok}" in
      ok) printf 'ok\\n'; exit 0 ;;
      unauthorized) printf 'Error from server (Unauthorized): Unauthorized\\n' >&2; exit 1 ;;
      *) printf 'Unable to connect to the server: dial tcp 192.168.56.100:6443: connect: connection refused\\n' >&2; exit 1 ;;
    esac
    ;;
  *"port-forward"*)
    [ "${STUB_PF_FAIL:-0}" = "1" ] && { printf 'error: unable to forward port\\n' >&2; exit 1; }
    case " ${cmd} " in
      *" seaweedfs-filer-0 "*":8888 "*) ;;
      *) printf 'unexpected port-forward: %s\\n' "${cmd}" >&2; exit 1 ;;
    esac
    printf 'Forwarding from 127.0.0.1:%s -> 8888\\n' "${STUB_FILER_PORT}"
    exec sleep 30
    ;;
  *"logs"*)
    case " ${cmd} " in
      *" --tail=-1 "*) ;;
      *) printf 'logs missing --tail=-1: %s\\n' "${cmd}" >&2; exit 1 ;;
    esac
    [ -f "${STUB_LOGS_FILE}" ] && cat "${STUB_LOGS_FILE}"
    exit 0
    ;;
esac
printf 'unexpected kubectl call: %s\\n' "${cmd}" >&2
exit 1
"""

LAUNCHCTL_STUB = """#!/bin/sh
printf '%s\\n' "$*" >> "${LAUNCHCTL_LOG}"
[ "${LAUNCHCTL_FAIL:-0}" = "1" ] && exit 1
exit 0
"""

OSASCRIPT_STUB = """#!/bin/sh
printf '%s\\n' "$*" >> "${OSASCRIPT_LOG}"
exit 0
"""

KC_TEMPLATE = """current={current}
ctx:narwhal=narwhal|https://192.168.56.100:6443
ctx:narwhal-token=narwhal|https://192.168.56.100:6443
ctx:narwhal-kakao=narwhal-kakao|https://127.0.0.1:6443
ctx:wrong-cluster=beluga|https://10.9.9.9:6443
"""


class Harness:
    def __init__(self, root: Path, tmp: Path, filer_state: FilerState, filer_port: int) -> None:
        self.root = root
        self.tmp = tmp
        self.filer = filer_state
        self.filer_port = filer_port
        self.cms_a = make_cms_ciphertext(b"snapshot-A-payload" * 40)
        self.cms_b = make_cms_ciphertext(b"snapshot-B-payload" * 45)
        self.sha_a = hashlib.sha256(self.cms_a).hexdigest()
        self.sha_b = hashlib.sha256(self.cms_b).hexdigest()

        self.bin_dir = tmp / "bin"
        self.bin_dir.mkdir()
        for name, body in (("kubectl", KUBECTL_STUB), ("launchctl", LAUNCHCTL_STUB), ("osascript", OSASCRIPT_STUB)):
            p = self.bin_dir / name
            p.write_text(body, encoding="utf-8")
            p.chmod(0o755)

        self.home = tmp / "home"
        (self.home / ".kube").mkdir(parents=True)
        self.default_kc = self.home / ".kube/config"
        self.default_kc.write_text(KC_TEMPLATE.format(current="narwhal"), encoding="utf-8")
        self.alt_kc = tmp / "alt-kubeconfig"
        self.alt_kc.write_text(KC_TEMPLATE.format(current="wrong-cluster"), encoding="utf-8")

        self.logs_file = tmp / "pod.logs"
        self.k_log = tmp / "kubectl.log"
        self.l_log = tmp / "launchctl.log"
        self.o_log = tmp / "osascript.log"

    def run_pull(
        self,
        args: tuple[str, ...] = (),
        *,
        readyz: str = "ok",
        logs: str = "",
        pf_fail: bool = False,
        kc_current: str = "narwhal",
        extra_env: dict[str, str] | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], list[str], list[str], list[str]]:
        self.default_kc.write_text(KC_TEMPLATE.format(current=kc_current), encoding="utf-8")
        self.logs_file.write_text(logs, encoding="utf-8")
        for lf in (self.k_log, self.l_log, self.o_log):
            if lf.exists():
                lf.unlink()
        env = {
            **os.environ,
            "HOME": str(self.home),
            "PATH": f"{self.bin_dir}:{os.environ['PATH']}",
            "STUB_FILER_PORT": str(self.filer_port),
            "STUB_READYZ": readyz,
            "STUB_PF_FAIL": "1" if pf_fail else "0",
            "STUB_LOGS_FILE": str(self.logs_file),
            "KUBECTL_LOG": str(self.k_log),
            "LAUNCHCTL_LOG": str(self.l_log),
            "OSASCRIPT_LOG": str(self.o_log),
        }
        for unset_k in ("KUBECONFIG", "CONTEXT", "EXPECTED_CONTEXT", "ETCD_SNAPSHOT_DIR", "KEEP", "MAX_AGE_HOURS"):
            env.pop(unset_k, None)
        if extra_env:
            env.update(extra_env)
        cp = subprocess.run(
            [BASH_BIN, str(self.root / SCRIPT), *args],
            env=env, capture_output=True, text=True, timeout=HANG_TIMEOUT,
        )
        k_calls = self.k_log.read_text(encoding="utf-8").splitlines() if self.k_log.exists() else []
        l_calls = self.l_log.read_text(encoding="utf-8").splitlines() if self.l_log.exists() else []
        o_calls = self.o_log.read_text(encoding="utf-8").splitlines() if self.o_log.exists() else []
        return cp, k_calls, l_calls, o_calls


def sc_context(h: Harness) -> None:
    for bad_args, cur, extra in (
        ((), "wrong-cluster", None),
        ((), "narwhal-kakao", None),
        (("--context", "wrong-cluster"), "narwhal", None),
        ((), "narwhal", {"CONTEXT": "wrong-cluster"}),
        (("--kubeconfig", str(h.alt_kc)), "narwhal", None),
    ):
        cp, k_calls, _, _ = h.run_pull(bad_args, kc_current=cur, extra_env=extra)
        assert cp.returncode == 2, f"wrong context must exit 2 ({bad_args}, cur={cur}): rc={cp.returncode}"
        assert "unexpected" in cp.stderr, f"must explain context refusal: {cp.stderr}"
        assert not any("/readyz" in c or "port-forward" in c for c in k_calls), "wrong context must not touch cluster API"


def sc_copy_and_uptodate(h: Harness) -> None:
    older_name = stamp_name(6)
    newest_name = stamp_name(1)
    h.filer.reset()
    h.filer.page_size = 2
    h.filer.objects = {older_name: h.cms_a, newest_name: h.cms_b}
    h.filer.extra_names = ["foreign.txt", "etcd-manual.snap.cms", "etcd-20260230T000000Z.snap.cms"]
    ok_log = f"snapshot OK: s3://etcd-backup/{newest_name} ({len(h.cms_b)} bytes, CMS/AES-256-CBC, sha256={h.sha_b})\n"

    target_dir = h.home / "narwhal-backups/etcd"
    target_dir.mkdir(parents=True, exist_ok=True)
    target_dir.chmod(0o755)  # script must tighten pre-existing directory mode to 0700

    cp, _, _, o_calls = h.run_pull(logs=ok_log)
    pulled = target_dir / newest_name
    assert cp.returncode == 0, f"good copy failed: {cp.stderr}"
    assert "Cluster: narwhal (context: narwhal, server: https://192.168.56.100:6443)" in cp.stdout
    assert "log-verified" in cp.stdout and pulled.read_bytes() == h.cms_b
    assert stat.S_IMODE(target_dir.stat().st_mode) == 0o700, "target dir must be 0700"
    assert stat.S_IMODE(pulled.stat().st_mode) == 0o600, "snapshot file must be 0600"
    assert [p.name for p in target_dir.iterdir()] == [newest_name], "no temp or extra files left"
    assert h.filer.list_calls >= 2, "pagination must have been exercised"
    assert not o_calls, "fresh snapshot must not trigger stale notification"

    # Explicit --kubeconfig and --context narwhal-kakao also work.
    kakao_dir = h.tmp / "kakao-backups"
    cp_k, _, _, _ = h.run_pull(("--kubeconfig", str(h.alt_kc), "--context", "narwhal-kakao", "--dir", str(kakao_dir)), logs=ok_log)
    assert cp_k.returncode == 0 and "Cluster: narwhal-kakao" in cp_k.stdout
    assert (kakao_dir / newest_name).read_bytes() == h.cms_b

    # Up to date: no second GET download, enforces 0600.
    pulled.chmod(0o644)
    h.filer.get_calls.clear()
    cp2, _, _, _ = h.run_pull(logs=ok_log)
    assert cp2.returncode == 0 and "up to date:" in cp2.stdout
    assert h.filer.get_calls == [], f"up-to-date must not re-download body: {h.filer.get_calls}"
    assert stat.S_IMODE(pulled.stat().st_mode) == 0o600


def sc_failures_and_nolog(h: Harness) -> None:
    newest_name = stamp_name(1)
    fdir = h.tmp / "fail-dir"
    fdir.mkdir(mode=0o700)
    pulled = fdir / newest_name
    pulled.write_bytes(h.cms_b)
    pulled.chmod(0o600)
    ok_log = f"snapshot OK: s3://etcd-backup/{newest_name} ({len(h.cms_b)} bytes, CMS/AES-256-CBC, sha256={h.sha_b})\n"

    bad_head = bytearray(h.cms_a)
    bad_head[0] ^= 0xFF
    bad_tail = bytearray(h.cms_a)
    bad_tail[-1] = 0x01
    newer_bad = stamp_name(0, extra_sec=10)

    failure_cases = [
        ("wrong ETag (new name)", "bad_etag", {newer_bad: h.cms_a},
         f"snapshot OK: s3://etcd-backup/{newer_bad} ({len(h.cms_a)} bytes, CMS/AES-256-CBC, sha256={h.sha_a})\n"),
        ("weak ETag", "weak_etag", {newer_bad: h.cms_a}, ""),
        ("multipart ETag", "multipart_etag", {newer_bad: h.cms_a}, ""),
        ("wrong ETag on existing good name", "bad_etag", {newest_name: h.cms_b}, ok_log),
        ("wrong SHA-256", "ok", {newer_bad: h.cms_a},
         f"snapshot OK: s3://etcd-backup/{newer_bad} ({len(h.cms_a)} bytes, CMS/AES-256-CBC, sha256={'a' * 64})\n"),
        ("pod log byte size mismatch", "ok", {newer_bad: h.cms_a},
         f"snapshot OK: s3://etcd-backup/{newer_bad} ({len(h.cms_a) + 512} bytes, CMS/AES-256-CBC, sha256={h.sha_a})\n"),
        ("malformed snapshot OK sha256", "ok", {newer_bad: h.cms_a},
         f"snapshot OK: s3://etcd-backup/{newer_bad} ({len(h.cms_a)} bytes, CMS/AES-256-CBC, sha256=1234)\n"),
        ("wrong SHA-256 on existing good name", "ok", {newest_name: h.cms_b},
         f"snapshot OK: s3://etcd-backup/{newest_name} ({len(h.cms_b)} bytes, CMS/AES-256-CBC, sha256={'b' * 64})\n"),
        ("different bytes under existing good name without log", "ok", {newest_name: h.cms_a}, ""),
        ("damaged CMS head", "ok", {newer_bad: bytes(bad_head)},
         f"snapshot OK: s3://etcd-backup/{newer_bad} ({len(bad_head)} bytes, CMS/AES-256-CBC, sha256={hashlib.sha256(bytes(bad_head)).hexdigest()})\n"),
        ("truncated CMS tail", "ok", {newer_bad: bytes(bad_tail)},
         f"snapshot OK: s3://etcd-backup/{newer_bad} ({len(bad_tail)} bytes, CMS/AES-256-CBC, sha256={hashlib.sha256(bytes(bad_tail)).hexdigest()})\n"),
        ("cut-short HTTP body", "short_body", {newer_bad: h.cms_a}, ""),
        ("HTTP 500 on download", "http_500", {newer_bad: h.cms_a}, ""),
        ("HTTP 500 on listing", "list_500", {newer_bad: h.cms_a}, ""),
        ("ETag drift between HEAD and GET", "drift_on_get", {newer_bad: h.cms_a}, ""),
        ("empty bucket", "ok", {}, ""),
    ]
    for label, mode, objs, log_text in failure_cases:
        h.filer.reset()
        h.filer.mode = mode
        h.filer.objects = objs
        cp, _, _, _ = h.run_pull(("--dir", str(fdir)), logs=log_text)
        assert cp.returncode == 1, f"{label}: expected rc=1, got rc={cp.returncode} ({cp.stdout} / {cp.stderr})"
        assert [p.name for p in fdir.iterdir()] == [newest_name], f"{label}: left temp or deleted good file"
        assert pulled.read_bytes() == h.cms_b, f"{label}: good file modified"

    # No log line: succeeds when size, ETag MD5 and CMS framing pass.
    nolog_dir = h.tmp / "nolog-dir"
    older_name = stamp_name(6)
    h.filer.reset()
    h.filer.objects = {newest_name: h.cms_b}
    other_log = f"snapshot OK: s3://etcd-backup/{older_name} ({len(h.cms_a)} bytes, CMS/AES-256-CBC, sha256={h.sha_a})\n"
    cp, _, _, _ = h.run_pull(("--dir", str(nolog_dir)), logs=other_log)
    assert cp.returncode == 0 and (nolog_dir / newest_name).read_bytes() == h.cms_b, f"no-log case failed: {cp.stderr}"
    assert "no 'snapshot OK' log line found" in cp.stderr


def sc_unreachable_and_status(h: Harness) -> None:
    fresh_dir = h.tmp / "fresh-status"
    fresh_dir.mkdir(mode=0o700)
    fresh_name = stamp_name(2)
    (fresh_dir / fresh_name).write_bytes(h.cms_b)

    cp, _, _, o_calls = h.run_pull(("--dir", str(fresh_dir)), readyz="unreachable")
    lines = [l for l in (cp.stdout + cp.stderr).splitlines() if l.strip()]
    assert cp.returncode == 3, f"cluster unreachable must exit 3, got {cp.returncode}"
    assert len(lines) == 1 and "UNREACHABLE:" in lines[0] and "narwhal" in lines[0], f"expected 1 clear line: {lines}"
    assert not o_calls, "fresh local copy must not notify on unreachable cluster"

    cp_auth, _, _, _ = h.run_pull(("--dir", str(fresh_dir)), readyz="unauthorized")
    assert cp_auth.returncode == 1

    empty_dir = h.tmp / "empty-status"
    cp_empty, k_calls, _, _ = h.run_pull(("--status", "--dir", str(empty_dir)), readyz="unreachable")
    assert cp_empty.returncode == 1 and "STALE:" in cp_empty.stdout and k_calls == []

    dmg_dir = h.tmp / "dmg-status"
    dmg_dir.mkdir(mode=0o700)
    (dmg_dir / stamp_name(1)).write_bytes(b"corrupt-non-cms")
    cp_dmg, _, _, _ = h.run_pull(("--status", "--dir", str(dmg_dir)))
    assert cp_dmg.returncode == 1 and "ignoring damaged local file" in cp_dmg.stderr

    cp_ok, k_calls, _, o_calls = h.run_pull(("--status", "--dir", str(fresh_dir)), readyz="unreachable")
    assert cp_ok.returncode == 0 and "OK:" in cp_ok.stdout and k_calls == [] and not o_calls

    stale_dir = h.tmp / "stale-dir"
    stale_dir.mkdir(mode=0o700)
    stale_name = stamp_name(49)
    (stale_dir / stale_name).write_bytes(h.cms_a)
    cp_stale, _, _, o_calls = h.run_pull(("--status", "--dir", str(stale_dir)))
    assert cp_stale.returncode == 1 and "STALE:" in cp_stale.stdout and stale_name in cp_stale.stdout
    assert len(o_calls) == 1 and "display notification" in o_calls[0]

    mid_dir = h.tmp / "mid-dir"
    mid_dir.mkdir(mode=0o700)
    (mid_dir / stamp_name(30)).write_bytes(h.cms_a)
    assert h.run_pull(("--status", "--dir", str(mid_dir)))[0].returncode == 0
    assert h.run_pull(("--status", "--dir", str(mid_dir), "--max-age-hours", "24"))[0].returncode == 1

    cp_unreach_stale, _, _, o_calls = h.run_pull(("--dir", str(stale_dir)), readyz="unreachable")
    u_lines = [l for l in (cp_unreach_stale.stdout + cp_unreach_stale.stderr).splitlines() if l.strip()]
    assert cp_unreach_stale.returncode == 3 and len(u_lines) == 1 and len(o_calls) == 1


def sc_retention(h: Harness) -> None:
    ret_dir = h.tmp / "retention-dir"
    ret_dir.mkdir(mode=0o700)
    s1, s2, s3, s4, s5 = stamp_name(10), stamp_name(8), stamp_name(6), stamp_name(4), stamp_name(1)
    for sn in (s1, s2, s3, s4):
        p = ret_dir / sn
        p.write_bytes(h.cms_a)
        p.chmod(0o600)
    foreign_files = {
        "notes.txt": b"operator note",
        "openbao-20261220T043000Z.snap.cms": b"other backup",
        "etcd-manual.snap.cms": b"manual export",
        "etcd-20260230T000000Z.snap.cms": b"invalid calendar date",
    }
    for fn, fbytes in foreign_files.items():
        (ret_dir / fn).write_bytes(fbytes)
    (ret_dir / "keep-subdir").mkdir()
    (ret_dir / "keep-subdir/file.txt").write_text("keep", encoding="utf-8")

    # Failed pull with 4 > keep=3 valid snapshots must delete NOTHING.
    h.filer.reset()
    h.filer.mode = "bad_etag"
    h.filer.objects = {s5: h.cms_b}
    cp, _, _, _ = h.run_pull(("--dir", str(ret_dir), "--keep", "3"))
    assert cp.returncode == 1
    assert {s1, s2, s3, s4} <= {p.name for p in ret_dir.iterdir()}, "failed pull must not expire snapshots"

    # Up-to-date pull (s4 already newest on disk) must delete NOTHING ("delete only after a new good file").
    h.filer.reset()
    h.filer.objects = {s4: h.cms_a}
    cp, _, _, _ = h.run_pull(("--dir", str(ret_dir), "--keep", "3"))
    assert cp.returncode == 0 and "up to date:" in cp.stdout
    assert {s1, s2, s3, s4} <= {p.name for p in ret_dir.iterdir()}, "up-to-date must not delete old snapshots"

    # New good pull (s5) prunes s1 and s2, keeps s3/s4/s5 and all foreign entries.
    h.filer.reset()
    h.filer.objects = {s5: h.cms_b}
    cp, _, _, _ = h.run_pull(("--dir", str(ret_dir), "--keep", "3"))
    assert cp.returncode == 0
    remaining = {p.name for p in ret_dir.iterdir()}
    assert remaining == {s3, s4, s5, *foreign_files, "keep-subdir"}, f"unexpected retention result: {remaining}"
    for fn, fbytes in foreign_files.items():
        assert (ret_dir / fn).read_bytes() == fbytes
    assert (ret_dir / "keep-subdir/file.txt").read_text(encoding="utf-8") == "keep"

    # Default KEEP=14 keeps 14 and expires the 15th.
    def14_dir = h.tmp / "keep14-dir"
    def14_dir.mkdir(mode=0o700)
    old14 = [stamp_name(40 - i) for i in range(14)]
    for sn in old14:
        (def14_dir / sn).write_bytes(h.cms_a)
    newest15 = stamp_name(1)
    h.filer.reset()
    h.filer.objects = {newest15: h.cms_b}
    cp14, _, _, _ = h.run_pull(("--dir", str(def14_dir),))
    assert cp14.returncode == 0
    assert {p.name for p in def14_dir.iterdir()} == {*old14[1:], newest15}, "default KEEP=14 must keep 14"


def sc_agent(h: Harness) -> None:
    plist_file = h.home / "Library/LaunchAgents/io.narwhal.etcd-snapshot-pull.plist"
    snap_keep = h.home / "narwhal-backups/etcd"
    snap_keep.mkdir(parents=True, exist_ok=True)
    kept_file = snap_keep / stamp_name(2)
    kept_file.write_bytes(h.cms_a)

    cp_bad_inst, _, l_calls, _ = h.run_pull(("--install-agent",), kc_current="wrong-cluster")
    assert cp_bad_inst.returncode == 2 and not plist_file.exists() and not l_calls

    plist_file.parent.mkdir(parents=True, exist_ok=True)
    foreign_plist = b"<?xml version='1.0'?><plist version='1.0'><dict><key>Label</key><string>foreign</string></dict></plist>"
    plist_file.write_bytes(foreign_plist)
    cp_fi, _, l_calls_i, _ = h.run_pull(("--install-agent",))
    assert cp_fi.returncode == 1 and "foreign file" in cp_fi.stderr and plist_file.read_bytes() == foreign_plist and not l_calls_i
    cp_fu, _, l_calls_u, _ = h.run_pull(("--uninstall-agent",))
    assert cp_fu.returncode == 1 and "foreign file" in cp_fu.stderr and plist_file.read_bytes() == foreign_plist and not l_calls_u
    plist_file.unlink()

    cp_inst, _, l_calls, _ = h.run_pull(("--install-agent", "--keep", "10"))
    assert cp_inst.returncode == 0 and "Installed launchd agent" in cp_inst.stdout and plist_file.is_file()
    pl_doc = plistlib.loads(plist_file.read_bytes())
    prog_args = pl_doc["ProgramArguments"]
    assert prog_args[0] == "/bin/bash"
    for idx in (1, 3, 7):
        assert prog_args[idx].startswith("/"), f"expected absolute path in ProgramArguments[{idx}]: {prog_args[idx]}"
    assert prog_args[prog_args.index("--context") + 1] == "narwhal"
    assert prog_args[prog_args.index("--keep") + 1] == "10"
    assert pl_doc["RunAtLoad"] is True and pl_doc["StartInterval"] == 86400
    assert pl_doc["StandardOutPath"] == str(h.home / "Library/Logs/io.narwhal.etcd-snapshot-pull.log")
    assert pl_doc["StandardErrorPath"] == str(h.home / "Library/Logs/io.narwhal.etcd-snapshot-pull.log")
    assert any(c.startswith("bootstrap gui/") and str(plist_file) in c for c in l_calls), l_calls

    cp_upd, _, l_calls_upd, _ = h.run_pull(("--install-agent", "--keep", "14"))
    assert cp_upd.returncode == 0
    assert any("bootout" in c for c in l_calls_upd) and any("bootstrap" in c for c in l_calls_upd)
    assert plistlib.loads(plist_file.read_bytes())["ProgramArguments"][-3] == "14"

    cp_un, _, l_calls_un, _ = h.run_pull(("--uninstall-agent",))
    assert cp_un.returncode == 0 and "Uninstalled launchd agent" in cp_un.stdout and not plist_file.exists()
    assert any("bootout" in c for c in l_calls_un) and kept_file.is_file()
    cp_un2, _, _, _ = h.run_pull(("--uninstall-agent",))
    assert cp_un2.returncode == 0


SCENARIOS = {
    "context": sc_context,
    "copy": sc_copy_and_uptodate,
    "failures": sc_failures_and_nolog,
    "status": sc_unreachable_and_status,
    "retention": sc_retention,
    "agent": sc_agent,
}


def run_scenarios(root: Path, filer_state: FilerState, filer_port: int, which: tuple[str, ...]) -> None:
    static_check(root)
    if not which:
        return
    with tempfile.TemporaryDirectory(prefix="narwhal-r519-") as tmp_s:
        h = Harness(root, Path(tmp_s), filer_state, filer_port)
        for name in which:
            SCENARIOS[name](h)


# (description, rel_path, old, new, targeted_scenarios; empty tuple = static_check catches it)
MUTATIONS: tuple[tuple[str, str, str, str, tuple[str, ...]], ...] = (
    ("ambient wrong context accepted", SCRIPT,
     "      narwhal|narwhal-oidc|narwhal-token) ;;",
     "      *) ;;", ("context",)),
    ("ambient narwhal-kakao silently accepted", SCRIPT,
     "      narwhal|narwhal-oidc|narwhal-token) ;;",
     "      narwhal|narwhal-oidc|narwhal-token|narwhal-kakao) ;;", ("context",)),
    ("explicit wrong context accepted", SCRIPT,
     "      narwhal|narwhal-oidc|narwhal-token|narwhal-kakao|narwhal-kakao-oidc|narwhal-kakao-token) ;;",
     "      *) ;;", ("context",)),
    ("cluster banner omitted", SCRIPT,
     'echo "Cluster: ${CLUSTER_NAME} (context: ${RESOLVED_CONTEXT}, server: ${CLUSTER_SERVER})"',
     ":", ("copy",)),
    ("unreachable cluster counts as success", SCRIPT,
     "  exit 3",
     "  exit 0", ("status",)),
    ("unreachable cluster shares generic error exit code", SCRIPT,
     "  exit 3",
     "  exit 1", ("status",)),
    ("hardcoded port 8888 instead of free local port", SCRIPT,
     "port-forward seaweedfs-filer-0 :8888",
     "port-forward seaweedfs-filer-0 8888:8888", ()),
    ("target directory mode 0755", SCRIPT,
     'chmod 0700 "${TARGET_DIR}"',
     'chmod 0755 "${TARGET_DIR}"', ("copy",)),
    ("snapshot file mode 0644", SCRIPT,
     "chmod 0600 ",
     "chmod 0644 ", ("copy",)),
    ("pod log size check skipped", SCRIPT,
     '[ "${HEAD_SIZE}" != "${LOG_SIZE}" ]',
     "false", ("failures",)),
    ("ETag MD5 check skipped", SCRIPT,
     '[ "${GOT_MD5}" = "${HEAD_ETAG}" ]',
     "true", ("failures",)),
    ("pod log SHA-256 check skipped", SCRIPT,
     '  [ "${GOT_SHA256}" = "${LOG_SHA256}" ]',
     "  true", ("failures",)),
    ("missing log line fails pull", SCRIPT,
     '  echo "NOTE: no \'snapshot OK\' log line found for ${SNAP_NAME}; verified size, filer ETag MD5, and CMS framing" >&2',
     '  fail_pull "log line required"', ("failures",)),
    ("CMS header check skipped", SCRIPT,
     '[ "${head_hex}" = "308006092a864886f70d010703" ]',
     "true", ("failures",)),
    ("CMS trailer check skipped", SCRIPT,
     '[ "${tail_hex}" = "0000" ]',
     "true", ("failures",)),
    ("retention touches foreign etcd-* files", SCRIPT,
     '    snap_stamp_epoch "${base}" || continue\n    valid_names+=("${base}")',
     '    valid_names+=("${base}")', ("retention",)),
    ("retention runs on up-to-date without new file", SCRIPT,
     '    echo "up to date: ${DEST_FILE} (${LOCAL_SIZE} bytes, md5=${LOCAL_MD5}${LOG_SHA256:+, log-verified})"\n    notify_if_stale\n    exit 0',
     '    echo "up to date: ${DEST_FILE}"\n    rm -f "${TARGET_DIR}"/etcd-*.snap.cms\n    exit 0', ("retention",)),
    ("default retention changed from 14", SCRIPT,
     'KEEP="${KEEP:-14}"',
     'KEEP="${KEEP:-7}"', ()),
    ("default staleness limit changed from 48h", SCRIPT,
     'MAX_AGE_HOURS="${MAX_AGE_HOURS:-48}"',
     'MAX_AGE_HOURS="${MAX_AGE_HOURS:-72}"', ()),
    ("stale --status exits 0", SCRIPT,
     '    notify_stale "Newest etcd snapshot ${NEWEST_GOOD_NAME} is ${age_hours}h old (limit ${MAX_AGE_HOURS}h)."\n    exit 1',
     '    notify_stale "Newest etcd snapshot ${NEWEST_GOOD_NAME} is ${age_hours}h old (limit ${MAX_AGE_HOURS}h)."\n    exit 0', ("status",)),
    ("--status counts damaged file as good", SCRIPT,
     '    if ! check_cms_framing "${entry}"; then',
     "    if false; then", ("status",)),
    ("osascript notification removed", SCRIPT,
     '  osascript -e "display notification \\"${safe_msg}\\" with title \\"Narwhal etcd snapshot backup\\"" >/dev/null 2>&1 || true',
     "  :", ("status",)),
    ("--install-agent overwrites foreign plist", SCRIPT,
     '      echo "ERROR: refusing to overwrite foreign file: ${plist_path}" >&2\n      exit 1',
     "      updating=1", ("agent",)),
    ("--uninstall-agent deletes foreign plist", SCRIPT,
     '    echo "ERROR: refusing to remove foreign file: ${plist_path}" >&2\n    exit 1',
     "    :", ("agent",)),
    ("plist template loses RunAtLoad", PLIST_TPL,
     "  <key>RunAtLoad</key>\n  <true/>",
     "  <key>RunAtLoad</key>\n  <false/>", ()),
    ("plist template interval not daily", PLIST_TPL,
     "  <integer>86400</integer>",
     "  <integer>3600</integer>", ()),
    ("script accepts private key option", SCRIPT,
     'MODE="pull"',
     'MODE="pull"\nPRIV="-inkey"', ()),
    ("runbook drops separate enc/PKI warning", RUNBOOK,
     "~/narwhal-backups/etcd` 안이나 snapshot 옆에 두지 마십시오",
     "함께 보관합니다", ()),
    ("runbook drops Mac+cluster simultaneous loss limit", RUNBOOK,
     "운영자 Mac과 클러스터를 동시에 잃는",
     "모든 재해를 다루는", ()),
)


def main() -> int:
    filer_state = FilerState()
    server = start_filer_server(filer_state)
    try:
        port = server.server_address[1]
        run_scenarios(ROOT, filer_state, port, tuple(SCENARIOS))
        if "--mutation-verify" in sys.argv[1:]:
            survivors: list[str] = []
            for name, rel, old, new, which in MUTATIONS:
                with tempfile.TemporaryDirectory(prefix="narwhal-r519-mut-") as tmp:
                    t = Path(tmp)
                    for f in FILES:
                        (t / f).parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(ROOT / f, t / f)
                    text = (t / rel).read_text(encoding="utf-8")
                    assert old in text, f"mutation anchor missing ({name}): {old!r}"
                    (t / rel).write_text(text.replace(old, new), encoding="utf-8")
                    try:
                        run_scenarios(t, filer_state, port, which)
                    except Exception:
                        continue
                    survivors.append(name)
            assert not survivors, f"mutations survived: {survivors}"
            print(f"PASS: R519 etcd snapshot pull ({len(MUTATIONS)} mutations rejected)")
        else:
            print("PASS: R519 etcd snapshot pull")
        return 0
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
