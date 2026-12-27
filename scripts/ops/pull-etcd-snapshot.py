#!/usr/bin/env python3
"""Copy the newest encrypted etcd snapshot from the cluster to the operator's host (R519; #1178).

CronJob storage/etcd-snapshot keeps its snapshots in the cluster's own SeaweedFS, so losing the
cluster loses them too (owner decision 2026-12-27). This reads the CMS ciphertext through a port-forward
to the filer: it never needs the private key or an S3 credential.

Exit codes: 0 done / fresh, 1 failed or stale, 2 bad option or context, 3 cluster unreachable.
"""
import argparse
import datetime
import hashlib
import json
import os
import plistlib
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

LABEL = "io.narwhal.etcd-snapshot-pull"
NAME_RE = re.compile(r"etcd-(\d{8}T\d{6}Z)\.snap\.cms")
# CMS EnvelopedData in BER indefinite length, the same framing check as the CronJob.
CMS_HEAD = bytes.fromhex("308006092a864886f70d010703")
CMS_TAIL = b"\x00\x00"
PROMPT_TRIES, PROMPT_WAIT = 12, float(os.environ.get("ETCD_PULL_WAIT", "5"))  # seconds; tests
# No proxy: the only URL is the local end of the port-forward.
HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class Fail(Exception):
    def __init__(self, message, code=1):
        super().__init__(message)
        self.code = code


def snapshot_time(name):
    """UTC time of a valid snapshot name, else None (such a file is foreign and never touched). A name from the
    future (a node clock was ahead) is not valid: it would hide every later snapshot and look fresh."""
    match = NAME_RE.fullmatch(name)
    if not match:
        return None
    try:
        parsed = datetime.datetime.strptime(match.group(1), "%Y%m%dT%H%M%SZ")
    except ValueError:
        return None
    parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    limit = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)
    return parsed if parsed <= limit else None


def local_snapshots(directory):
    """Regular files with a valid snapshot name, newest first."""
    found = directory.iterdir() if directory.is_dir() else []
    return sorted((p for p in found if snapshot_time(p.name) and p.is_file() and not p.is_symlink()),
                  key=lambda p: p.name, reverse=True)


def is_cms(path):
    with open(path, "rb") as f:
        if f.read(len(CMS_HEAD)) != CMS_HEAD or f.seek(0, os.SEEK_END) <= 15:
            return False
        f.seek(-len(CMS_TAIL), os.SEEK_END)
        return f.read() == CMS_TAIL


def staleness(directory, max_age_hours):
    """(stale, one-line description) of the newest good local copy."""
    for path in local_snapshots(directory):
        if not is_cms(path):
            print(f"WARN: ignoring damaged local file {path.name}", file=sys.stderr)
            continue
        age = datetime.datetime.now(datetime.timezone.utc) - snapshot_time(path.name)
        hours = max(0.0, age.total_seconds() / 3600)
        return hours > max_age_hours, (
            f"newest good copy {path.name} is {hours:.1f}h old (limit {max_age_hours}h)")
    return True, f"no good snapshot copy in {directory} (limit {max_age_hours}h)"


def notify_if_stale(args):
    stale, text = staleness(args.dir, args.max_age_hours)
    if stale and shutil.which("osascript"):
        text = text.replace("\\", "\\\\").replace('"', '\\"')
        subprocess.run(["osascript", "-e", f'display notification "{text}" with title '
                        '"Narwhal etcd snapshot backup"'], capture_output=True, timeout=30)


def kubectl(args, *cmd):
    base = ["kubectl", "--context", args.context]
    if args.kubeconfig:
        base += ["--kubeconfig", args.kubeconfig]
    return base + list(cmd)


def run(command):
    return subprocess.run(command, capture_output=True, text=True, timeout=60)


def api_server(args):
    if not args.context:
        raise Fail("--context is required (see: kubectl config get-contexts)", 2)
    view = run(kubectl(args, "config", "view", "--minify", "-o",
                       "jsonpath={.clusters[0].cluster.server}"))
    if view.returncode or not view.stdout:
        raise Fail(f"context '{args.context}' not found in the kubeconfig", 2)
    return view.stdout


def start_port_forward(args):
    proc = subprocess.Popen(
        kubectl(args, "-n", "storage", "port-forward", "seaweedfs-filer-0", ":8888"),
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    # readline blocks, so a port-forward that never reports its port is killed after 30 s.
    timer = threading.Timer(30, proc.kill)
    timer.start()
    seen = []
    for line in proc.stdout:
        match = re.match(r"Forwarding from 127\.0\.0\.1:(\d+) ", line)
        if match:
            timer.cancel()
            return proc, f"http://127.0.0.1:{match.group(1)}/buckets/etcd-backup/"
        seen.append(line.strip())
    timer.cancel()
    proc.wait()
    raise Fail("port-forward to storage/seaweedfs-filer-0 failed: " + " ".join(seen))


def newest_remote(url):
    request = urllib.request.Request(url + "?limit=1000", headers={"Accept": "application/json"})
    with HTTP.open(request, timeout=60) as response:
        listing = json.load(response)
    if listing.get("ShouldDisplayLoadMore"):
        raise Fail("more than 1000 objects in etcd-backup: the CronJob retention is not working")
    names = [e["FullPath"].rsplit("/", 1)[-1] for e in listing.get("Entries") or []]
    names = [n for n in names if snapshot_time(n)]
    if not names:
        raise Fail("no etcd-<UTC>.snap.cms snapshot in etcd-backup")
    return max(names)


def logged_sha256(args, name):
    """SHA-256 from the upload container's 'snapshot OK' line, or None when no pod still has it."""
    logs = run(kubectl(args, "-n", "storage", "logs", "-l", "app.kubernetes.io/name=etcd-snapshot",
                       "-c", "upload", "--tail=-1", "--ignore-errors=true"))
    pattern = rf"snapshot OK: s3://etcd-backup/{re.escape(name)} .*sha256=([0-9a-f]{{64}})\b"
    found = re.findall(pattern, logs.stdout)
    return found[-1] if found else None


def digest(stream, sink=None):
    """(size, MD5, SHA-256) of a stream, 1 MiB at a time; optionally copies it to sink."""
    size, md5, sha = 0, hashlib.md5(), hashlib.sha256()
    for chunk in iter(lambda: stream.read(1 << 20), b""):
        size += len(chunk)
        md5.update(chunk)
        sha.update(chunk)
        if sink:
            sink.write(chunk)
    return size, md5.hexdigest(), sha.hexdigest()


def filer_meta(response):
    """(Content-Length, MD5 from the ETag). A single PUT, as the CronJob does, gives a plain MD5."""
    size = response.headers.get("Content-Length", "")
    etag = response.headers.get("ETag", "").strip('"').lower()
    if not size.isdigit() or not re.fullmatch(r"[0-9a-f]{32}", etag):
        raise Fail(f"filer sent no usable Content-Length/MD5 ETag (size='{size}', etag='{etag}')")
    return int(size), etag


def fetch(args, url, name, expected_sha):
    """Download and verify into args.dir; a good file there is never overwritten or removed."""
    dest = args.dir / name
    if dest.is_symlink() or (dest.exists() and not dest.is_file()):
        raise Fail(f"refusing non-regular existing file: {dest}")
    verified = ", log-verified" if expected_sha else ""
    with HTTP.open(url + name, timeout=60) as response:
        want_size, want_md5 = filer_meta(response)
        if dest.exists() and is_cms(dest):
            with open(dest, "rb") as f:
                size, md5, sha = digest(f)
            if (size, md5) != (want_size, want_md5) or expected_sha not in (None, sha):
                raise Fail(f"existing good snapshot {dest} differs from the cluster; not overwritten")
            dest.chmod(0o600)
            print(f"up to date: {dest} ({size} bytes, sha256={sha}{verified})")
            return False
        handle, temp = tempfile.mkstemp(prefix=f".{name}.", dir=args.dir)  # mode 0600
        try:
            with os.fdopen(handle, "wb") as out:
                size, md5, sha = digest(response, out)
                out.flush()
                os.fsync(out.fileno())
            if size != want_size:
                raise Fail(f"{name}: got {size} bytes, Content-Length is {want_size}")
            if md5 != want_md5:
                raise Fail(f"{name}: MD5 {md5} does not match the filer ETag {want_md5}")
            if expected_sha not in (None, sha):
                raise Fail(f"{name}: SHA-256 {sha} does not match 'snapshot OK' log {expected_sha}")
            if not is_cms(temp):
                raise Fail(f"{name}: not a complete CMS EnvelopedData file")
            os.replace(temp, dest)
        finally:
            Path(temp).unlink(missing_ok=True)
    if not expected_sha:
        print(f"NOTE: no 'snapshot OK' log line found for {name}; SHA-256 not compared")
    print(f"pulled: {dest} ({size} bytes, md5={md5}, sha256={sha}{verified})")
    return True


def pull(args):
    server = api_server(args)
    where = f"context: {args.context}, server: {server}"
    # macOS refuses a launchd agent without the Local Network permission with "no route to host", and shows its
    # question only if the process stays alive after that (Apple TN3179, FB16131937). So try for about a minute.
    for left in reversed(range(PROMPT_TRIES)):
        probe = run(kubectl(args, "--request-timeout=10s", "get", "--raw", "/readyz"))
        if not left or not probe.returncode or "no route to host" not in probe.stderr:
            break
        time.sleep(PROMPT_WAIT)
    if probe.returncode:
        if re.search("unauthorized|forbidden", probe.stderr, re.I):
            raise Fail(f"the cluster rejected the credentials ({where})")
        hint = ("; if the cluster is up, allow Local Network for this agent (runbook section 6)"
                if "no route to host" in probe.stderr else "")
        raise Fail(f"UNREACHABLE: cluster cannot be reached ({where}); local copies unchanged{hint}",
                   3)
    print(where)
    args.dir.mkdir(parents=True, exist_ok=True)
    args.dir.chmod(0o700)
    proc, url = start_port_forward(args)
    try:
        name = newest_remote(url)
        new = fetch(args, url, name, logged_sha256(args, name))
    finally:
        proc.kill()
        proc.wait()
    if new:  # retention runs only after a new verified file is in place
        for old in local_snapshots(args.dir)[args.keep:]:
            if old.name != name:
                old.unlink()
                print(f"expired: {old.name}")
    # The newest copy can be old although the pull worked: the CronJob stopped.
    stale, text = staleness(args.dir, args.max_age_hours)
    if stale:
        raise Fail(f"STALE: {text}")


def agent(args):
    """--install-agent / --uninstall-agent: a launchd agent that runs this file once a day."""
    plist = Path.home() / "Library/LaunchAgents" / f"{LABEL}.plist"
    script = str(Path(__file__).resolve())
    present = plist.exists() or plist.is_symlink()
    if present:
        try:
            old = plistlib.loads(plist.read_bytes())
            ours = old["Label"] == LABEL  # also after the script moved
        except Exception:  # unreadable or not a plist: not ours
            ours = False
        if plist.is_symlink() or not ours:
            raise Fail(f"refusing to touch foreign file: {plist}")
    domain = f"gui/{os.getuid()}"
    if args.uninstall_agent:
        run(["launchctl", "bootout", f"{domain}/{LABEL}"])  # by label: also when the plist is gone
        if present:
            plist.unlink()
        print(f"agent {LABEL} {'removed' if present else 'is not installed'}; local snapshots kept")
        return
    args.kubeconfig = os.path.abspath(
        args.kubeconfig or os.environ.get("KUBECONFIG") or os.path.expanduser("~/.kube/config"))
    if not os.path.isfile(args.kubeconfig):
        raise Fail(f"kubeconfig is not a file: {args.kubeconfig}", 2)
    server = api_server(args)
    found = shutil.which("kubectl")
    log = str(Path.home() / "Library/Logs" / f"{LABEL}.log")
    content = plistlib.dumps({
        "Label": LABEL,
        "ProgramArguments": [
            sys.executable, script, "--context", args.context, "--kubeconfig", args.kubeconfig,
            "--dir", str(args.dir), "--keep", str(args.keep),
            "--max-age-hours", str(args.max_age_hours)],
        "EnvironmentVariables": {"PATH": f"{os.path.dirname(found)}:/usr/bin:/bin:/usr/sbin:/sbin"},
        "RunAtLoad": True,
        "StartCalendarInterval": {"Hour": 12, "Minute": 30},
        "StandardOutPath": log,
        "StandardErrorPath": log,
    })
    plist.parent.mkdir(parents=True, exist_ok=True)
    Path(log).parent.mkdir(parents=True, exist_ok=True)
    run(["launchctl", "bootout", f"{domain}/{LABEL}"])
    plist.write_bytes(content)
    loaded = run(["launchctl", "bootstrap", domain, str(plist)])
    if loaded.returncode:
        raise Fail(f"launchctl bootstrap failed for {plist}: {loaded.stderr.strip()}")
    print(f"installed {plist} (context: {args.context}, server: {server}, dir: {args.dir}, log: {log})")


def positive(text):
    if not text.isdigit() or int(text) < 1:
        raise argparse.ArgumentTypeError(f"not a positive integer: {text}")
    return int(text)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--kubeconfig", help="kubeconfig file (default: what kubectl uses)")
    parser.add_argument("--context", help="kubectl context (required to pull and to install)")
    parser.add_argument("--dir", default="~/narwhal-backups/etcd", help="default: %(default)s")
    parser.add_argument("--keep", type=positive, default=14, help="copies kept (default: 14)")
    parser.add_argument("--max-age-hours", type=positive, default=48, help="stale after (default: 48)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--status", action="store_true", help="age of the newest good local copy")
    mode.add_argument("--install-agent", action="store_true", help="install the macOS launchd agent")
    mode.add_argument("--uninstall-agent", action="store_true", help="remove that agent")
    args = parser.parse_args()
    args.dir = Path(os.path.abspath(os.path.expanduser(args.dir)))
    for number in (signal.SIGTERM, signal.SIGHUP):  # so that finally blocks run
        signal.signal(number, lambda n, _: sys.exit(128 + n))
    try:
        if args.status:
            stale, text = staleness(args.dir, args.max_age_hours)
            print(("STALE: " if stale else "OK: ") + text)
            notify_if_stale(args)
            return 1 if stale else 0
        if args.install_agent or args.uninstall_agent:
            agent(args)
        else:
            pull(args)
        return 0
    except Exception as error:  # one line per outcome, also for network, disk and kubectl errors
        code = error.code if isinstance(error, Fail) else 1
        prefix = "" if code == 3 else "ERROR: "
        print(f"{prefix}{error}", file=sys.stderr)
        if not (args.install_agent or args.uninstall_agent) and code != 2:
            notify_if_stale(args)
        return code


if __name__ == "__main__":
    sys.stdout.reconfigure(line_buffering=True)
    sys.exit(main())
