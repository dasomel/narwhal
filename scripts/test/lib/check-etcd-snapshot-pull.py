#!/usr/bin/env python3
"""R519 (#1178, #1207): daily host-side copy of the newest encrypted etcd snapshot and Gitea backup.

Runs `scripts/ops/pull-etcd-snapshot.py` against stubs (`kubectl`, `launchctl`, `osascript`) and a
local HTTP server acting as the SeaweedFS filer, each scenario with its own HOME.
`--mutation-verify` proves that the guards fire.
"""
from __future__ import annotations

import atexit
import concurrent.futures
import datetime
import hashlib
import http.server
import json
import os
import plistlib
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

from hang_timeout import HANG_TIMEOUT

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = "scripts/ops/pull-etcd-snapshot.py"
RUNBOOK = "docs/runbooks/etcd-snapshot-backup.md"
GITEA_RUNBOOK = "docs/runbooks/gitea-backup.md"
CONTEXT = "vagrant-narwhal"
SERVER = "https://192.168.56.100:6443"
AGENT = "Library/LaunchAgents/io.narwhal.etcd-snapshot-pull.plist"
FOREIGN = ("notes.txt", "openbao-20261220T043000Z.snap.cms", "etcd-manual.snap.cms",
           "etcd-20260230T000000Z.snap.cms", "gitea-manual.tar.gz.cms",
           "gitea-20260230T000000Z.tar.gz.cms")

STUBS = {
    "kubectl": f"""#!/bin/sh
echo "$*" >> "$STUB_DIR/kubectl.log"
case "$*" in
  *"--context {CONTEXT} "*) ;;
  *) echo "context was not found" >&2; exit 1 ;;
esac
case "$*" in
  *"config view"*) printf '%s' {SERVER} ;;
  *"get --raw /readyz"*)
    [ -z "$STUB_READYZ" ] || [ "$(grep -c readyz "$STUB_DIR/kubectl.log")" -gt "${{STUB_REFUSED:-99}}" ] ||
      {{ echo "$STUB_READYZ" >&2; exit 1; }} ;;
  *"-n storage port-forward seaweedfs-filer-0 :8888"*)
    [ -z "$STUB_PF_FAIL" ] || {{ echo "error: unable to forward port"; exit 1; }}
    echo $$ > "$STUB_DIR/pf.pid"
    echo "Forwarding from 127.0.0.1:$STUB_PORT -> 8888"
    exec sleep 60 ;;
  *"-n storage logs -l app.kubernetes.io/name=etcd-snapshot -c upload --tail=-1"*)
    cat "$STUB_DIR/pod.log" ;;
  *"-n devtools logs -l app.kubernetes.io/name=gitea-backup -c upload --tail=-1"*)
    if [ -f "$STUB_DIR/gitea_pod.log" ]; then
      cat "$STUB_DIR/gitea_pod.log"
    else
      cat "$STUB_DIR/pod.log"
    fi ;;
  *"-n devtools get cronjob gitea-backup"*)
    [ -z "$STUB_GITEA_CJ_FAIL" ] || {{ echo "forbidden" >&2; exit 1; }}
    [ -z "$STUB_GITEA_CJ" ] || printf '%s\\n' "cronjob.batch/gitea-backup" ;;
  *) echo "unexpected kubectl call: $*" >&2; exit 1 ;;
esac
""",
    "launchctl": '#!/bin/sh\necho "$*" >> "$STUB_DIR/launchctl.log"\n'
                 '[ "$1" != bootstrap ] || [ -z "$STUB_LAUNCHCTL_FAIL" ]\n',
    "osascript": '#!/bin/sh\necho "$*" >> "$STUB_DIR/osascript.log"\n',
}

_CMS_DIR = tempfile.TemporaryDirectory(prefix="narwhal-r519-cms-")
atexit.register(_CMS_DIR.cleanup)
_CMS_CACHE: dict[bytes, bytes] = {}


def make_cms(payload: bytes) -> bytes:
    """A real CMS EnvelopedData file made by openssl the way the CronJobs make it."""
    if payload in _CMS_CACHE:
        return _CMS_CACHE[payload]
    tmp = Path(_CMS_DIR.name)
    key, cert = tmp / "r.key", tmp / "r.pem"
    if not cert.exists():
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                        "-subj", "/CN=r519", "-keyout", str(key), "-out", str(cert)],
                       check=True, capture_output=True, timeout=HANG_TIMEOUT)
    data = subprocess.run(["openssl", "cms", "-encrypt", "-binary", "-aes-256-cbc", "-outform", "DER",
                           "-stream", "-recip", str(cert)],
                          input=payload, check=True, capture_output=True, timeout=HANG_TIMEOUT).stdout
    _CMS_CACHE[payload] = data
    return data


def name(hours_ago: float) -> str:
    when = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=hours_ago)
    return f"etcd-{when:%Y%m%dT%H%M%SZ}.snap.cms"


def gitea_name(hours_ago: float) -> str:
    when = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=hours_ago)
    return f"gitea-{when:%Y%m%dT%H%M%SZ}.tar.gz.cms"


def ok_line(snapshot: str, data: bytes, sha: str = "") -> str:
    return (f"snapshot OK: s3://etcd-backup/{snapshot} ({len(data)} bytes, CMS/AES-256-CBC, "
            f"sha256={sha or hashlib.sha256(data).hexdigest()})\n")


def gitea_ok_line(backup: str, data: bytes, sha: str = "") -> str:
    return (f"backup OK: s3://gitea-backup/{backup} ({len(data)} bytes, CMS/AES-256-CBC, "
            f"sha256={sha or hashlib.sha256(data).hexdigest()})\n")


class Filer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), Handler)
        self.objects: dict[str, bytes] = {}
        self.mode = "ok"
        self.gitea_objects: dict[str, bytes] | None = None
        self.gitea_mode: str | None = None
        threading.Thread(target=self.serve_forever, args=(0.05,), daemon=True).start()

    def handle_error(self, request: object, client_address: object) -> None:
        pass  # the script closes an "up to date" download without reading it


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args: object) -> None:
        pass

    def do_GET(self) -> None:
        path, _, query = self.path.partition("?")
        if path.startswith("/buckets/etcd-backup/"):
            bucket = "etcd-backup"
            objects = self.server.objects
            mode = self.server.mode
        elif path.startswith("/buckets/gitea-backup/"):
            bucket = "gitea-backup"
            objects = self.server.gitea_objects
            mode = self.server.gitea_mode or self.server.mode
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if objects is None:
            status = 500 if (self.server.gitea_mode == "list_500") else 404
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        leaf = path.removeprefix(f"/buckets/{bucket}/")
        headers = {}
        if not leaf:
            names = sorted([*objects, *FOREIGN])
            body = json.dumps({"Entries": [{"FullPath": f"/buckets/{bucket}/{n}"} for n in names],
                               "ShouldDisplayLoadMore": mode == "more"}).encode()
            status = 500 if mode == "list_500" else 200
            if query != "limit=1000" or self.headers.get("Accept") != "application/json":
                status = 406
        else:
            body = objects.get(leaf, b"")
            status = 500 if mode == "get_500" or leaf not in objects else 200
            md5 = hashlib.md5(body).hexdigest()
            headers["ETag"] = {"bad_etag": "0" * 32, "multipart": f"{md5}-2"}.get(mode, md5)
        self.send_response(status)
        for key, value in {"Content-Length": str(len(body)), **headers}.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body[:-5] if mode == "short" and leaf else body)


class Box:
    """One scenario: a HOME, stubs, a filer and real CMS backups."""

    def __init__(self, root: Path, tmp: Path, filer: Filer) -> None:
        self.root, self.tmp, self.filer = root, tmp, filer
        self.a, self.b = make_cms(b"snapshot-A" * 400), make_cms(b"snapshot-B" * 500)
        self.ga, self.gb = make_cms(b"gitea-A" * 400), make_cms(b"gitea-B" * 500)
        (tmp / "bin").mkdir()
        for stub, body in STUBS.items():
            (tmp / "bin" / stub).write_text(body, encoding="utf-8")
            (tmp / "bin" / stub).chmod(0o755)
        self.home = tmp / "home"
        (self.home / ".kube").mkdir(parents=True)
        (self.home / ".kube/config").touch()
        self.dir = self.home / "narwhal-backups/etcd"
        self.gitea_dir = self.home / "narwhal-backups/gitea"
        self.env = {**os.environ, "HOME": str(self.home), "STUB_DIR": str(tmp),
                    "PATH": f"{tmp / 'bin'}:{os.environ['PATH']}",
                    "STUB_PORT": str(filer.server_address[1]), "ETCD_PULL_WAIT": "0"}
        self.env.pop("KUBECONFIG", None)

    def run(self, *args: str, rc: int = 0, context: bool = True, log: str = "",
            gitea_log: str | None = None, **env: str) -> str:
        for old in self.tmp.glob("*.log"):
            old.unlink()
        (self.tmp / "pod.log").write_text(log, encoding="utf-8")
        gitea_log_file = self.tmp / "gitea_pod.log"
        if gitea_log is None:
            gitea_log_file.unlink(missing_ok=True)
        else:
            gitea_log_file.write_text(gitea_log, encoding="utf-8")
        argv = [sys.executable, str(self.root / SCRIPT), *args]
        if context:
            argv += ["--context", CONTEXT]
        done = subprocess.run(argv, env={**self.env, **env}, capture_output=True, text=True,
                              timeout=HANG_TIMEOUT)
        out = done.stdout + done.stderr
        assert done.returncode == rc, f"{args}: rc={done.returncode}, expected {rc}: {out}"
        return out

    def calls(self, stub: str) -> list[str]:
        log = self.tmp / f"{stub}.log"
        return log.read_text(encoding="utf-8").splitlines() if log.exists() else []

    def put(self, directory: Path, snapshot: str, data: bytes) -> Path:
        directory.mkdir(parents=True, exist_ok=True)
        (directory / snapshot).write_bytes(data)
        return directory / snapshot

    def files(self, directory: Path) -> set[str]:
        return {p.name for p in directory.iterdir()} if directory.exists() else set()


def sc_context(box: Box) -> None:
    for args in ((), ("--install-agent",)):
        out = box.run(*args, rc=2, context=False)
        assert "--context is required" in out and not box.calls("kubectl"), out
        out = box.run(*args, "--context", "beluga", rc=2, context=False)
        assert "'beluga' not found" in out and len(box.calls("kubectl")) == 1, out
    assert not (box.home / AGENT).exists() and not box.calls("launchctl")


def sc_copy(box: Box) -> None:
    newest = name(1)
    box.filer.objects = {name(6): box.a, newest: box.b}
    box.dir.mkdir(parents=True)
    box.dir.chmod(0o755)
    out = box.run(log=ok_line(newest, box.b))
    pulled = box.dir / newest
    assert f"context: {CONTEXT}, server: {SERVER}" in out and "log-verified" in out, out
    assert pulled.read_bytes() == box.b and box.files(box.dir) == {newest}
    assert box.dir.stat().st_mode & 0o777 == 0o700 and pulled.stat().st_mode & 0o777 == 0o600
    assert not box.calls("osascript")
    try:
        os.kill(int((box.tmp / "pf.pid").read_text()), 0)
    except ProcessLookupError:
        pass
    else:
        raise AssertionError("port-forward was left running")
    pulled.chmod(0o644)
    inode = pulled.stat().st_ino
    out = box.run(log=ok_line(newest, box.b))
    assert "up to date:" in out and pulled.stat().st_ino == inode, out
    assert pulled.stat().st_mode & 0o777 == 0o600
    # A damaged local file is replaced, and a missing log line is said.
    pulled.write_bytes(b"damaged")
    out = box.run(log=ok_line(name(6), box.a))
    assert "no 'snapshot OK' log line found" in out and pulled.read_bytes() == box.b, out


def sc_failures(box: Box) -> None:
    good, newer = name(1), name(0.01)
    bad_head, bad_tail = b"\x31" + box.a[1:], box.a[:-1] + b"\x01"
    pulled = box.put(box.dir, good, box.b)
    # (expected message, filer mode, objects, pod log)
    cases = [
        ("does not match the filer ETag", "bad_etag", {newer: box.a}, ""),
        ("differs from the cluster", "bad_etag", {good: box.b}, ""),
        ("no usable Content-Length/MD5 ETag", "multipart", {newer: box.a}, ""),
        ("does not match 'snapshot OK' log", "ok", {newer: box.a}, ok_line(newer, box.a, "a" * 64)),
        ("differs from the cluster", "ok", {good: box.b}, ok_line(good, box.b, "b" * 64)),
        ("differs from the cluster", "ok", {good: box.a}, ""),
        ("not a complete CMS", "ok", {newer: bad_head}, ok_line(newer, bad_head)),
        ("not a complete CMS", "ok", {newer: bad_tail}, ok_line(newer, bad_tail)),
        ("Content-Length is", "short", {newer: box.a}, ""),
        ("HTTP Error 500", "get_500", {newer: box.a}, ""),
        ("HTTP Error 500", "list_500", {newer: box.a}, ""),
        ("more than 1000 objects", "more", {newer: box.a}, ""),
        ("no etcd-<UTC>.snap.cms", "ok", {}, ""),
    ]
    for message, mode, objects, log in cases:
        box.filer.mode, box.filer.objects = mode, objects
        out = box.run(rc=1, log=log)
        assert message in out and "Traceback" not in out, f"{mode}: expected '{message}': {out}"
        assert box.files(box.dir) == {good} and pulled.read_bytes() == box.b, f"{mode}: {message}"
    out = box.run(rc=1, STUB_PF_FAIL="1")
    assert "port-forward to storage/seaweedfs-filer-0 failed" in out, out


def sc_status(box: Box) -> None:
    # (age of the only copy in hours, extra options, exit code)
    for hours, extra, rc in ((47, (), 0), (49, (), 1), (30, ("--max-age-hours", "24"), 1)):
        directory = box.tmp / f"age-{hours}"
        snapshot = box.put(directory, name(hours), box.a).name
        out = box.run("--status", "--dir", str(directory), *extra, rc=rc, context=False)
        assert snapshot in out and out.startswith("STALE:" if rc else "OK:"), out
        assert len(box.calls("osascript")) == rc and not box.calls("kubectl")
        out = box.run("--dir", str(directory), *extra, rc=3, STUB_READYZ="connection refused")
        assert len(out.splitlines()) == 1 and out.startswith("UNREACHABLE:"), out
        assert CONTEXT in out and len(box.calls("osascript")) == rc
        assert "Local Network" not in out, out
        assert sum("readyz" in call for call in box.calls("kubectl")) == 1
    for directory in (box.tmp / "none", box.put(box.tmp / "dmg", name(1), b"not-cms").parent):
        out = box.run("--status", "--dir", str(directory), rc=1, context=False)
        assert "no good snapshot copy" in out, out
    # Refused by macOS: it asks the user only while the agent stays alive, so the script tries again.
    refused = {"STUB_READYZ": "dial tcp 192.0.2.1:6443: connect: no route to host"}
    out = box.run(rc=3, **refused)
    assert len(out.splitlines()) == 1 and "allow Local Network" in out, out
    assert sum("readyz" in call for call in box.calls("kubectl")) == 12
    box.filer.objects = {name(1): box.a}
    assert "pulled:" in box.run("--dir", str(box.tmp / "asked"), STUB_REFUSED="3", **refused)
    out = box.run(rc=1, STUB_READYZ="error: You must be logged in (Unauthorized)")
    assert "rejected the credentials" in out, out
    box.filer.objects = {name(72): box.a}  # the CronJob stopped: the pull works, the copy is old
    for said in ("pulled:", "up to date:"):
        out = box.run(rc=1)
        assert said in out and "STALE:" in out and len(box.calls("osascript")) == 1, out
    # A snapshot named in the future (a node clock was ahead) must neither win nor look fresh.
    future, real = name(-720), name(2)
    box.filer.objects = {future: box.a, real: box.b}
    assert f"/{real} " in box.run() and future not in box.files(box.dir)
    alone = box.put(box.tmp / "future", future, box.a).parent
    assert "no good snapshot copy" in box.run("--status", "--dir", str(alone), rc=1, context=False)


def sc_retention(box: Box) -> None:
    old = [name(hours) for hours in (10, 8, 6, 4)]
    newest = name(1)
    for snapshot in old:
        box.put(box.dir, snapshot, box.a)
    for foreign in FOREIGN:
        box.put(box.dir, foreign, b"foreign")
    everything = box.files(box.dir)
    box.filer.mode, box.filer.objects = "bad_etag", {newest: box.b}
    box.run("--keep", "3", rc=1)
    box.filer.mode, box.filer.objects = "ok", {old[-1]: box.a}
    box.run("--keep", "3")
    assert box.files(box.dir) == everything, "only a new good file may expire old ones"
    box.filer.objects = {newest: box.b}
    box.run("--keep", "3")
    assert box.files(box.dir) == {*old[2:], newest, *FOREIGN}, box.files(box.dir)
    default = box.tmp / "default-keep"
    fourteen = [name(40 - i) for i in range(14)]
    for snapshot in fourteen:
        box.put(default, snapshot, box.a)
    box.run("--dir", str(default))
    assert box.files(default) == {*fourteen[1:], newest}, "default keep must be 14"


def sc_agent(box: Box) -> None:
    plist = box.home / AGENT
    plist.parent.mkdir(parents=True)
    kept = box.put(box.dir, name(2), box.a)
    for foreign in (plistlib.dumps({"Label": "foreign", "ProgramArguments": []}), b"not a plist"):
        plist.write_bytes(foreign)
        for option in ("--install-agent", "--uninstall-agent"):
            out = box.run(option, rc=1)
            assert "foreign file" in out and plist.read_bytes() == foreign, out
            assert not box.calls("launchctl")
    # Our own agent, installed from a path that no longer exists, is replaced and can be removed.
    moved = plistlib.dumps({"Label": "io.narwhal.etcd-snapshot-pull", "ProgramArguments": ["/gone/pull-etcd-snapshot.py"]})
    plist.write_bytes(moved)
    box.run("--uninstall-agent", context=False)
    assert not plist.exists()
    plist.write_bytes(moved)
    box.run("--install-agent", "--keep", "10")
    doc = plistlib.loads(plist.read_bytes())
    log = str(box.home / "Library/Logs/io.narwhal.etcd-snapshot-pull.log")
    assert doc["ProgramArguments"][1:] == [
        str((box.root / SCRIPT).resolve()), "--context", CONTEXT,
        "--kubeconfig", str(box.home / ".kube/config"), "--dir", str(box.dir),
        "--keep", "10", "--max-age-hours", "48"], doc
    assert doc["RunAtLoad"] is True and set(doc["StartCalendarInterval"]) == {"Hour", "Minute"}
    assert doc["StandardOutPath"] == log and doc["StandardErrorPath"] == log
    # bootout by label, always first: a loaded agent whose plist was deleted would block the bootstrap
    assert [c.split()[0] for c in box.calls("launchctl")] == ["bootout", "bootstrap"]
    assert box.calls("launchctl")[0].endswith("/io.narwhal.etcd-snapshot-pull")
    # The agent's own command and PATH must work without the caller's environment.
    box.filer.objects = {name(1): box.b}
    keep = {k: v for k, v in box.env.items() if k.startswith(("HOME", "STUB_"))}
    (box.tmp / "pod.log").write_text("", encoding="utf-8")
    done = subprocess.run(doc["ProgramArguments"], env={**keep, **doc["EnvironmentVariables"]},
                          capture_output=True, text=True, timeout=HANG_TIMEOUT)
    assert done.returncode == 0 and "pulled:" in done.stdout, done.stdout + done.stderr
    box.run("--install-agent")
    assert [c.split()[0] for c in box.calls("launchctl")] == ["bootout", "bootstrap"]
    assert "bootstrap failed" in box.run("--install-agent", rc=1, STUB_LAUNCHCTL_FAIL="1")
    box.run("--uninstall-agent", context=False)
    assert not plist.exists() and kept.is_file() and box.calls("launchctl")[0].startswith("bootout")
    assert "is not installed" in box.run("--uninstall-agent", context=False)


def sc_gitea_copy(box: Box) -> None:
    """Both etcd and gitea copy in one run over one port-forward, plus --only/--dir/retention."""
    e_new, g_old, g_new = name(1), gitea_name(8), gitea_name(1)
    box.filer.objects = {name(6): box.a, e_new: box.b}
    box.filer.gitea_objects = {g_old: box.ga, g_new: box.gb}
    out = box.run(log=ok_line(e_new, box.b), gitea_log=gitea_ok_line(g_new, box.gb))
    e_pulled, g_pulled = box.dir / e_new, box.gitea_dir / g_new
    assert e_pulled.is_file() and e_pulled.read_bytes() == box.b, out
    assert g_pulled.is_file() and g_pulled.read_bytes() == box.gb, out
    assert out.count("log-verified") == 2, out
    assert box.dir.stat().st_mode & 0o777 == 0o700 and e_pulled.stat().st_mode & 0o777 == 0o600
    assert box.gitea_dir.stat().st_mode & 0o777 == 0o700 and g_pulled.stat().st_mode & 0o777 == 0o600
    assert sum("port-forward" in c for c in box.calls("kubectl")) == 1
    assert not box.calls("osascript")

    # An existing agent passing the default --dir still pulls both kinds.
    e_newer, g_newer = name(0.5), gitea_name(0.5)
    box.filer.objects = {e_newer: box.a}
    box.filer.gitea_objects = {g_newer: box.ga}
    out = box.run("--dir", str(box.dir), log=ok_line(e_newer, box.a), gitea_log=gitea_ok_line(g_newer, box.ga))
    assert (box.dir / e_newer).is_file() and (box.dir / e_newer).read_bytes() == box.a, out
    assert (box.gitea_dir / g_newer).is_file() and (box.gitea_dir / g_newer).read_bytes() == box.ga, out

    # Re-run: both up to date, permissions restored to 0600, damaged gitea file replaced.
    (box.gitea_dir / g_newer).chmod(0o644)
    inode = (box.gitea_dir / g_newer).stat().st_ino
    out = box.run(log=ok_line(e_newer, box.a), gitea_log=gitea_ok_line(g_newer, box.ga))
    assert out.count("up to date:") == 2 and (box.gitea_dir / g_newer).stat().st_ino == inode, out
    assert (box.gitea_dir / g_newer).stat().st_mode & 0o777 == 0o600
    (box.gitea_dir / g_newer).write_bytes(b"damaged")
    out = box.run(log=ok_line(e_newer, box.a), gitea_log="")
    assert "no 'backup OK' log line found" in out and (box.gitea_dir / g_newer).read_bytes() == box.ga, out

    # --only etcd / --only gitea isolation and --dir conflict with --only gitea.
    e_only, g_only = name(0.1), gitea_name(0.1)
    box.filer.objects = {e_only: box.b}
    box.filer.gitea_objects = {g_only: box.gb}
    box.run("--only", "etcd", log=ok_line(e_only, box.b))
    assert (box.dir / e_only).is_file() and not (box.gitea_dir / g_only).exists()
    e_only2 = name(0.05)
    box.filer.objects = {e_only2: box.a}
    box.run("--only", "gitea", gitea_log=gitea_ok_line(g_only, box.gb))
    assert (box.gitea_dir / g_only).is_file() and not (box.dir / e_only2).exists()
    out = box.run("--only", "gitea", "--dir", str(box.tmp / "bad"), rc=2)
    assert "--dir" in out and not box.calls("kubectl")

    # Retention and foreign files for gitea + ignoring future names.
    for existing in list(box.gitea_dir.glob("gitea-*.tar.gz.cms")):
        existing.unlink()
    future = gitea_name(-720)
    old_gitea = [gitea_name(h) for h in (10, 8, 6, 4)]
    for item in old_gitea:
        box.put(box.gitea_dir, item, box.ga)
    for foreign in FOREIGN:
        box.put(box.gitea_dir, foreign, b"foreign")
    g_latest = gitea_name(0.02)
    box.filer.gitea_objects = {future: box.ga, g_latest: box.gb}
    box.run("--only", "gitea", "--keep", "3", gitea_log=gitea_ok_line(g_latest, box.gb))
    assert box.files(box.gitea_dir) == {*old_gitea[2:], g_latest, *FOREIGN}, box.files(box.gitea_dir)


def sc_gitea_missing(box: Box) -> None:
    """Missing/empty gitea-backup bucket skips unless a local copy or CronJob exists."""
    e_ok, g_ok = name(1), gitea_name(1)

    for objects in (None, {}):
        box.filer.mode, box.filer.objects = "ok", {e_ok: box.a}
        box.filer.gitea_mode, box.filer.gitea_objects = None, objects
        out = box.run(log=ok_line(e_ok, box.a))
        assert "gitea:" in out and "skipping" in out and (box.dir / e_ok).is_file(), out
        assert not box.gitea_dir.exists() and not box.calls("osascript")

    e_ok2 = name(0.8)
    for objects in (None, {}):
        box.filer.objects = {e_ok2: box.b}
        box.filer.gitea_objects = objects
        out = box.run(rc=1, log=ok_line(e_ok2, box.b), STUB_GITEA_CJ="1")
        assert "CronJob devtools/gitea-backup exists" in out and (box.dir / e_ok2).is_file(), out
        assert len(box.calls("osascript")) == 1
    assert "cannot check CronJob" in box.run(rc=1, log=ok_line(e_ok2, box.b), STUB_GITEA_CJ_FAIL="1")

    box.put(box.gitea_dir, g_ok, box.ga)
    for objects in (None, {}):
        box.filer.objects = {e_ok2: box.b}
        box.filer.gitea_objects = objects
        out = box.run(rc=1, log=ok_line(e_ok2, box.b))
        assert "a local copy exists" in out, out


def sc_gitea_partial(box: Box) -> None:
    """One kind failing (or stale) does not stop the other, and exit code is the worst outcome."""
    e_3, g_3 = name(0.5), gitea_name(0.5)
    box.filer.mode, box.filer.objects = "bad_etag", {e_3: box.a}
    box.filer.gitea_mode, box.filer.gitea_objects = "ok", {g_3: box.gb}
    out = box.run(rc=1, gitea_log=gitea_ok_line(g_3, box.gb))
    assert "does not match the filer ETag" in out and (box.gitea_dir / g_3).is_file() and (box.gitea_dir / g_3).read_bytes() == box.gb, out

    e_4, g_4 = name(0.4), gitea_name(0.4)
    box.filer.mode, box.filer.objects = "ok", {e_4: box.b}
    box.filer.gitea_mode, box.filer.gitea_objects = "bad_etag", {g_4: box.ga}
    out = box.run(rc=1, log=ok_line(e_4, box.b))
    assert "does not match the filer ETag" in out and (box.dir / e_4).is_file() and (box.dir / e_4).read_bytes() == box.b, out

    e_stale, g_fresh = name(72), gitea_name(0.2)
    for p in list(box.dir.iterdir()):
        p.unlink()
    box.filer.mode, box.filer.objects = "ok", {e_stale: box.a}
    box.filer.gitea_mode, box.filer.gitea_objects = "ok", {g_fresh: box.gb}
    out = box.run(rc=1, log=ok_line(e_stale, box.a), gitea_log=gitea_ok_line(g_fresh, box.gb))
    assert "STALE: etcd:" in out and (box.gitea_dir / g_fresh).is_file() and (box.gitea_dir / g_fresh).read_bytes() == box.gb, out


def sc_gitea_checksum(box: Box) -> None:
    """Wrong checksum / ETag / CMS / truncated / >1000 objects for gitea never corrupts existing copy."""
    e_ok, g_good, g_bad = name(0.4), gitea_name(0.1), gitea_name(0.01)
    pulled = box.put(box.gitea_dir, g_good, box.gb)
    bad_head, bad_tail = b"\x31" + box.ga[1:], box.ga[:-1] + b"\x01"
    cases = [
        ("does not match 'backup OK' log", "ok", {g_bad: box.ga}, gitea_ok_line(g_bad, box.ga, "a" * 64)),
        ("differs from the cluster", "ok", {g_good: box.gb}, gitea_ok_line(g_good, box.gb, "b" * 64)),
        ("differs from the cluster", "ok", {g_good: box.ga}, ""),
        ("does not match the filer ETag", "bad_etag", {g_bad: box.ga}, ""),
        ("no usable Content-Length/MD5 ETag", "multipart", {g_bad: box.ga}, ""),
        ("not a complete CMS", "ok", {g_bad: bad_head}, gitea_ok_line(g_bad, bad_head)),
        ("not a complete CMS", "ok", {g_bad: bad_tail}, gitea_ok_line(g_bad, bad_tail)),
        ("Content-Length is", "short", {g_bad: box.ga}, ""),
        ("HTTP Error 500", "get_500", {g_bad: box.ga}, ""),
        ("HTTP Error 500", "list_500", {g_bad: box.ga}, ""),
        ("more than 1000 objects", "more", {g_bad: box.ga}, ""),
    ]
    for message, mode, objects, glog in cases:
        box.filer.mode, box.filer.objects = "ok", {e_ok: box.b}
        box.filer.gitea_mode, box.filer.gitea_objects = mode, objects
        out = box.run(rc=1, log=ok_line(e_ok, box.b), gitea_log=glog)
        assert message in out and "Traceback" not in out, f"{mode}: expected '{message}': {out}"
        assert box.files(box.gitea_dir) == {g_good} and pulled.read_bytes() == box.gb


def sc_gitea_status(box: Box) -> None:
    """--status and pull staleness notifications per kind, naming the kind."""
    # Both fresh -> rc=0, both OK shown, no notifications.
    box.put(box.dir, name(10), box.a)
    box.put(box.gitea_dir, gitea_name(20), box.ga)
    out = box.run("--status", context=False)
    assert "OK: etcd:" in out and "OK: gitea:" in out and not box.calls("osascript"), out

    # Only gitea stale -> rc=1, 1 notification naming Gitea.
    for p in list(box.gitea_dir.iterdir()):
        p.unlink()
    box.put(box.gitea_dir, gitea_name(49), box.ga)
    out = box.run("--status", rc=1, context=False)
    assert "OK: etcd:" in out and "STALE: gitea:" in out, out
    calls = box.calls("osascript")
    assert len(calls) == 1 and "Narwhal Gitea backup" in calls[0] and "gitea:" in calls[0], calls
    assert box.run("--status", "--only", "etcd", rc=0, context=False).startswith("OK: etcd:")
    assert box.run("--status", "--only", "gitea", rc=1, context=False).startswith("STALE: gitea:")

    # Pull with etcd fresh and gitea stale -> rc=1, pulls both, notifies only Gitea.
    e_fresh, g_stale = name(1), gitea_name(72)
    box.filer.objects = {e_fresh: box.b}
    box.filer.gitea_objects = {g_stale: box.gb}
    out = box.run(rc=1, log=ok_line(e_fresh, box.b), gitea_log=gitea_ok_line(g_stale, box.gb))
    assert "pulled:" in out and "STALE: gitea:" in out, out
    calls = box.calls("osascript")
    assert len(calls) == 1 and "Narwhal Gitea backup" in calls[0], calls

    # Both stale in --status -> rc=1, two notifications (one per kind, each naming its kind).
    for p in list(box.dir.iterdir()):
        p.unlink()
    box.put(box.dir, name(49), box.a)
    out = box.run("--status", rc=1, context=False)
    assert "STALE: etcd:" in out and "STALE: gitea:" in out, out
    calls = box.calls("osascript")
    assert len(calls) == 2
    assert any("Narwhal etcd snapshot backup" in c and "etcd:" in c for c in calls), calls
    assert any("Narwhal Gitea backup" in c and "gitea:" in c for c in calls), calls


SCENARIOS = {f.__name__[3:]: f for f in (
    sc_context, sc_copy, sc_failures, sc_status, sc_retention, sc_agent,
    sc_gitea_copy, sc_gitea_missing, sc_gitea_partial, sc_gitea_checksum, sc_gitea_status,
)}


def static_check(root: Path) -> None:
    code = (root / SCRIPT).read_text(encoding="utf-8")
    for secret in ("PRIVATE KEY", "-inkey", "etcd-backup-s3-credentials",
                   "gitea-backup-s3-credentials", "ACCESS_SECRET_KEY"):
        assert secret not in code, f"the script must not touch key or credential material: {secret}"
    doc = code.splitlines()[:16]
    assert any("etcd" in l and "Gitea" in l for l in doc), "docstring must state it copies both"
    runbook = (root / RUNBOOK).read_text(encoding="utf-8")
    for required in (
        SCRIPT, "--install-agent", "--uninstall-agent", "--status", "--context", "--only",
        "~/narwhal-backups/gitea", "gitea-backup", "개인키를 쓰지 않습니다",
        "5.4절", "Mac 자체가 보호 대상", "/etc/kubernetes/enc", "/etc/kubernetes/pki",
        "snapshot 옆에 두지 마십시오", "Mac과 클러스터를 동시에 잃는",
    ):
        assert required in runbook, f"{RUNBOOK} missing required guidance: {required}"
    gitea_rb = (root / GITEA_RUNBOOK).read_text(encoding="utf-8")
    for required in (
        SCRIPT, "~/narwhal-backups/gitea", "--only gitea",
        "etcd-snapshot-backup.md#6-운영자-mac으로-일일-복사-pull-etcd-snapshotpy",
    ):
        assert required in gitea_rb, f"{GITEA_RUNBOOK} missing required guidance: {required}"


def scenario(root: Path, which: str) -> None:
    with tempfile.TemporaryDirectory(prefix="narwhal-r519-") as tmp:
        filer = Filer()
        try:
            SCENARIOS[which](Box(root, Path(tmp).resolve(), filer))
        finally:
            filer.shutdown()
            filer.server_close()


# (what breaks, old text in the script, new text, scenario that must fail)
MUTATIONS = (
    ("context not required", "    if not args.context:\n", "    if False:\n", "context"),
    ("unreachable counts as success", "                   3)\n", "                   0)\n",
     "status"),
    ("permission hint lost", 'if "no route to host" in probe.stderr', "if False", "status"),
    ("agent exits before macOS can ask", "PROMPT_TRIES, PROMPT_WAIT = 12,",
     "PROMPT_TRIES, PROMPT_WAIT = 1,", "status"),
    ("every failure waits", ' or "no route to host" not in probe.stderr', "", "status"),
    ("local port fixed", '":8888")', '"8888:8888")', "copy"),
    ("directory mode left open", "kind_dir.chmod(0o700)", "kind_dir.chmod(0o755)", "copy"),
    ("port-forward left running", "        proc.kill()\n        proc.wait()\n\n    codes = []",
     "        pass\n\n    codes = []", "copy"),
    ("size check skipped", "if size != want_size:", "if False:", "failures"),
    ("ETag check skipped", "if md5 != want_md5:", "if False:", "failures"),
    ("SHA-256 check skipped", "            if expected_sha not in (None, sha):\n",
     "            if False:\n", "failures"),
    ("CMS check skipped", "if not kind.cms_check(Path(temp)):", "if False:", "failures"),
    ("CMS trailer not checked", "return f.read() == CMS_TAIL", "return True", "failures"),
    ("good file overwritten", "            if (size, md5) != (want_size, want_md5) or",
     "            if False and", "failures"),
    ("temporary file left behind", "Path(temp).unlink(missing_ok=True)", "pass", "failures"),
    ("more pages ignored", 'if listing.get("ShouldDisplayLoadMore"):', "if False:", "failures"),
    ("foreign files expired", "if backup_time(p.name, kind) and p.is_file()", "if p.is_file()",
     "retention"),
    ("retention without a new file", "if new:  #", "if True:  #", "retention"),
    ("default keep changed", "default=14,", "default=7,", "retention"),
    ("default age limit changed", "default=48,", "default=72,", "status"),
    ("damaged file counts as good", "        if not kind.cms_check(path):\n", "        if False:\n", "status"),
    ("stale --status exits 0", "codes.append(1 if stale else 0)", "codes.append(0)", "status"),
    ("stale pull exits 0", "        elif stale:\n", "        elif False:\n", "status"),
    ("future name accepted", "return parsed if parsed <= limit else None", "return parsed", "status"),
    ("moved agent refused", 'old["Label"] == LABEL  #', 'old["Label"] == LABEL and script in old["ProgramArguments"]  #', "agent"),
    ("no notification", 'if stale and shutil.which("osascript"):', "if False:", "status"),
    ("foreign plist taken over", "if plist.is_symlink() or not ours:", "if False:", "agent"),
    ("no run at load", '"RunAtLoad": True', '"RunAtLoad": False', "agent"),
    ("kubectl not on the agent's PATH", "{os.path.dirname(found)}:", "", "agent"),
    ("bootstrap failure ignored", "if loaded.returncode:", "if False:", "agent"),
    ("gitea missing bucket ignored with CronJob", "return bool(res.stdout.strip())", "return False", "gitea_missing"),
    ("gitea missing bucket ignored with local copy", "has_local = bool(local_backups(kind_dir, kind))",
     "has_local = False", "gitea_missing"),
    ("gitea missing bucket fails without CronJob or local copy", "allow_absent=True,",
     "allow_absent=False,", "gitea_missing"),
    ("etcd missing object skipped", "allow_absent=False,", "allow_absent=True,", "failures"),
    ("CronJob query failure treated as absent", "    if res.returncode:\n", "    if False:\n", "gitea_missing"),
    ("first kind failure stops second kind",
     'outcomes.append((kind, kind_dir, ("error", code)))', "raise", "gitea_partial"),
    ("second kind failure masked by first success",
     "return max(codes, key=lambda c: rank.get(c, 2), default=0)", "return codes[0]", "gitea_partial"),
    ("gitea wrong log_prefix", 'log_prefix="backup OK",', 'log_prefix="snapshot OK",', "gitea_checksum"),
    ("gitea wrong namespace", 'namespace="devtools",', 'namespace="storage",', "gitea_copy"),
    ("gitea wrong bucket", 'bucket="gitea-backup",', 'bucket="etcd-backup",', "gitea_copy"),
    ("notification drops kind title", "safe_title = kind.notify_title.replace",
     'safe_title = "Narwhal backup".replace', "gitea_status"),
    ("--only gitea allows --dir", 'if args.dir is not None and args.only == "gitea":',
     "if False:", "gitea_copy"),
    ("default --dir drops gitea", "elif args.dir is not None and etcd_dir.resolve() != default_etcd.resolve():",
     "elif args.dir is not None:", "gitea_copy"),
)


def survives(mutation: tuple[str, str, str, str]) -> str:
    label, old, new, which = mutation
    text = (ROOT / SCRIPT).read_text(encoding="utf-8")
    assert text.count(old) == 1, f"mutation anchor not unique ({label}): {old!r}"
    with tempfile.TemporaryDirectory(prefix="narwhal-r519-mut-") as tmp:
        target = Path(tmp) / SCRIPT
        target.parent.mkdir(parents=True)
        target.write_text(text.replace(old, new), encoding="utf-8")
        try:
            scenario(Path(tmp), which)
        except AssertionError:
            return ""
    return label


def main() -> int:
    static_check(ROOT)
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda which: scenario(ROOT, which), SCENARIOS))
        if "--mutation-verify" not in sys.argv[1:]:
            print("PASS: R519 etcd and gitea backup pull")
            return 0
        survivors = [label for label in pool.map(survives, MUTATIONS) if label]
    assert not survivors, f"mutations survived: {survivors}"
    print(f"PASS: R519 etcd and gitea backup pull ({len(MUTATIONS)} mutations rejected)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
