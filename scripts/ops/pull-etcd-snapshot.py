#!/usr/bin/env python3
"""Copy the newest encrypted etcd snapshot and Gitea backup to the operator's host (R519; #1178, #1207).

CronJobs storage/etcd-snapshot and devtools/gitea-backup keep their encrypted backups in the
cluster's own SeaweedFS, so losing the cluster loses them too (owner decisions 2026-12-27 and
2026-12-28). This reads the CMS ciphertexts through a single port-forward to the filer: it never
needs the private key or an S3 credential.

File name and launchd label stay `pull-etcd-snapshot.py` / `io.narwhal.etcd-snapshot-pull` so
replacing the installed script gets both copies without reinstalling the agent.
`--dir` sets the etcd directory (default ~/narwhal-backups/etcd); a non-default `--dir` selects etcd
only (and is refused with `--only gitea`), while omitting it or passing the default keeps both etcd
and gitea enabled. If the cluster has no `gitea-backup` bucket or no `gitea-<UTC>.tar.gz.cms` object
yet, the script says so and counts it as a failure only when a local copy or CronJob
devtools/gitea-backup exists.

Exit codes: 0 done / fresh, 1 failed or stale, 2 bad option or context, 3 cluster unreachable.
"""
import argparse
from dataclasses import dataclass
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
import urllib.error
import urllib.request
from pathlib import Path

LABEL = "io.narwhal.etcd-snapshot-pull"
# CMS EnvelopedData in BER indefinite length, the same framing check as both CronJobs.
CMS_HEAD = bytes.fromhex("308006092a864886f70d010703")
CMS_TAIL = b"\x00\x00"
PROMPT_TRIES, PROMPT_WAIT = 12, float(os.environ.get("ETCD_PULL_WAIT", "5"))  # seconds; tests
# No proxy: the only URL is the local end of the port-forward.
HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class Fail(Exception):
    def __init__(self, message, code=1):
        super().__init__(message)
        self.code = code


def is_cms(path):
    with open(path, "rb") as f:
        if f.read(len(CMS_HEAD)) != CMS_HEAD or f.seek(0, os.SEEK_END) <= 15:
            return False
        f.seek(-len(CMS_TAIL), os.SEEK_END)
        return f.read() == CMS_TAIL


@dataclass(frozen=True)
class BackupKind:
    name: str
    bucket: str
    pattern: re.Pattern
    pattern_desc: str
    cms_check: object
    namespace: str
    label: str
    container: str
    log_prefix: str
    default_dir: str
    cronjob: tuple
    allow_absent: bool
    notify_title: str


KINDS = (
    BackupKind(
        name="etcd",
        bucket="etcd-backup",
        pattern=re.compile(r"etcd-(\d{8}T\d{6}Z)\.snap\.cms"),
        pattern_desc="etcd-<UTC>.snap.cms",
        cms_check=is_cms,
        namespace="storage",
        label="app.kubernetes.io/name=etcd-snapshot",
        container="upload",
        log_prefix="snapshot OK",
        default_dir="~/narwhal-backups/etcd",
        cronjob=("storage", "etcd-snapshot"),
        allow_absent=False,
        notify_title="Narwhal etcd snapshot backup",
    ),
    BackupKind(
        name="gitea",
        bucket="gitea-backup",
        pattern=re.compile(r"gitea-(\d{8}T\d{6}Z)\.tar\.gz\.cms"),
        pattern_desc="gitea-<UTC>.tar.gz.cms",
        cms_check=is_cms,
        namespace="devtools",
        label="app.kubernetes.io/name=gitea-backup",
        container="upload",
        log_prefix="backup OK",
        default_dir="~/narwhal-backups/gitea",
        cronjob=("devtools", "gitea-backup"),
        allow_absent=True,
        notify_title="Narwhal Gitea backup",
    ),
)


def expand_path(text):
    return Path(os.path.abspath(os.path.expanduser(text)))


def resolve_targets(args):
    by_name = {k.name: k for k in KINDS}
    default_etcd = expand_path(by_name["etcd"].default_dir)
    if args.dir is not None and args.only == "gitea":
        raise Fail("--dir sets the etcd directory and cannot be used with --only gitea", 2)
    etcd_dir = expand_path(args.dir) if args.dir is not None else default_etcd
    if args.only:
        chosen = [by_name[args.only]]
    elif args.dir is not None and etcd_dir.resolve() != default_etcd.resolve():
        chosen = [by_name["etcd"]]
    else:
        chosen = list(KINDS)
    return [(k, etcd_dir if k.name == "etcd" else expand_path(k.default_dir)) for k in chosen]


def backup_time(name, kind):
    """UTC time of a valid backup name, else None (such a file is foreign and never touched). A name from the
    future (a node clock was ahead) is not valid: it would hide every later backup and look fresh."""
    match = kind.pattern.fullmatch(name)
    if not match:
        return None
    try:
        parsed = datetime.datetime.strptime(match.group(1), "%Y%m%dT%H%M%SZ")
    except ValueError:
        return None
    parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    limit = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)
    return parsed if parsed <= limit else None


def local_backups(directory, kind):
    """Regular files with a valid backup name, newest first."""
    found = directory.iterdir() if directory.is_dir() else []
    return sorted((p for p in found if backup_time(p.name, kind) and p.is_file() and not p.is_symlink()),
                  key=lambda p: p.name, reverse=True)


def staleness(directory, max_age_hours, kind):
    """(stale, one-line description) of the newest good local copy."""
    for path in local_backups(directory, kind):
        if not kind.cms_check(path):
            print(f"WARN: ignoring damaged local file {path.name}", file=sys.stderr)
            continue
        age = datetime.datetime.now(datetime.timezone.utc) - backup_time(path.name, kind)
        hours = max(0.0, age.total_seconds() / 3600)
        return hours > max_age_hours, (
            f"{kind.name}: newest good copy {path.name} is {hours:.1f}h old (limit {max_age_hours}h)")
    noun = "snapshot" if kind.name == "etcd" else "backup"
    return True, f"{kind.name}: no good {noun} copy in {directory} (limit {max_age_hours}h)"


def notify_if_stale(kind, directory, max_age_hours):
    stale, text = staleness(directory, max_age_hours, kind)
    if stale and shutil.which("osascript"):
        safe_text = text.replace("\\", "\\\\").replace('"', '\\"')
        safe_title = kind.notify_title.replace("\\", "\\\\").replace('"', '\\"')
        subprocess.run(["osascript", "-e", f'display notification "{safe_text}" with title "{safe_title}"'],
                       capture_output=True, timeout=30)
    return stale, text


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
            return proc, f"http://127.0.0.1:{match.group(1)}/buckets/"
        seen.append(line.strip())
    timer.cancel()
    proc.wait()
    raise Fail("port-forward to storage/seaweedfs-filer-0 failed: " + " ".join(seen))


def has_cronjob(args, kind):
    ns, name = kind.cronjob
    res = run(kubectl(args, "-n", ns, "get", "cronjob", name, "--ignore-not-found", "-o", "name"))
    if res.returncode:
        detail = res.stderr.strip() or res.stdout.strip() or f"exit {res.returncode}"
        raise Fail(f"{kind.name}: cannot check CronJob {ns}/{name}: {detail}")
    return bool(res.stdout.strip())


def handle_absent_remote(args, kind, kind_dir, reason):
    if not kind.allow_absent:
        raise Fail(reason)
    ns, cj = kind.cronjob
    has_local = bool(local_backups(kind_dir, kind))
    cronjob_exists = has_cronjob(args, kind)
    if not has_local and not cronjob_exists:
        print(f"NOTE: {kind.name}: {reason}; neither a local copy nor CronJob {ns}/{cj} exists; skipping")
        return None
    why = "a local copy exists" if has_local else f"CronJob {ns}/{cj} exists"
    raise Fail(f"{kind.name}: {reason} ({why})")


def newest_remote(args, kind, kind_dir, bucket_url):
    request = urllib.request.Request(bucket_url + "?limit=1000", headers={"Accept": "application/json"})
    try:
        with HTTP.open(request, timeout=60) as response:
            listing = json.load(response)
    except urllib.error.HTTPError as error:
        if error.code == 404 and kind.allow_absent:
            return handle_absent_remote(args, kind, kind_dir, f"bucket {kind.bucket} does not exist (HTTP 404)")
        raise
    if listing.get("ShouldDisplayLoadMore"):
        raise Fail(f"{kind.name}: more than 1000 objects in {kind.bucket}: the CronJob retention is not working")
    names = [e["FullPath"].rsplit("/", 1)[-1] for e in listing.get("Entries") or []]
    names = [n for n in names if backup_time(n, kind)]
    if not names:
        return handle_absent_remote(args, kind, kind_dir, f"no {kind.pattern_desc} backup in {kind.bucket}")
    return max(names)


def logged_sha256(args, kind, name):
    """SHA-256 from the upload container's OK log line, or None when no pod still has it."""
    logs = run(kubectl(args, "-n", kind.namespace, "logs", "-l", kind.label,
                       "-c", kind.container, "--tail=-1", "--ignore-errors=true"))
    pattern = rf"{re.escape(kind.log_prefix)}: s3://{re.escape(kind.bucket)}/{re.escape(name)} .*sha256=([0-9a-f]{{64}})\b"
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


def fetch(kind_dir, url, name, expected_sha, kind):
    """Download and verify into kind_dir; a good file there is never overwritten or removed."""
    dest = kind_dir / name
    if dest.is_symlink() or (dest.exists() and not dest.is_file()):
        raise Fail(f"refusing non-regular existing file: {dest}")
    verified = ", log-verified" if expected_sha else ""
    with HTTP.open(url + name, timeout=60) as response:
        want_size, want_md5 = filer_meta(response)
        if dest.exists() and kind.cms_check(dest):
            with open(dest, "rb") as f:
                size, md5, sha = digest(f)
            if (size, md5) != (want_size, want_md5) or expected_sha not in (None, sha):
                raise Fail(f"existing good {kind.name} backup {dest} differs from the cluster; not overwritten")
            dest.chmod(0o600)
            print(f"up to date: {dest} ({size} bytes, sha256={sha}{verified})")
            return False
        handle, temp = tempfile.mkstemp(prefix=f".{name}.", dir=kind_dir)  # mode 0600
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
                raise Fail(f"{name}: SHA-256 {sha} does not match '{kind.log_prefix}' log {expected_sha}")
            if not kind.cms_check(Path(temp)):
                raise Fail(f"{name}: not a complete CMS EnvelopedData file")
            os.replace(temp, dest)
        finally:
            Path(temp).unlink(missing_ok=True)
    if not expected_sha:
        print(f"NOTE: no '{kind.log_prefix}' log line found for {name}; SHA-256 not compared")
    print(f"pulled: {dest} ({size} bytes, md5={md5}, sha256={sha}{verified})")
    return True


def worst_code(codes):
    rank = {0: 0, 3: 1, 1: 2, 2: 3}
    return max(codes, key=lambda c: rank.get(c, 2), default=0)


def pull_kind(args, kind, kind_dir, base_url):
    url = f"{base_url}{kind.bucket}/"
    name = newest_remote(args, kind, kind_dir, url)
    if name is None:
        return ("skipped", 0)
    kind_dir.mkdir(parents=True, exist_ok=True)
    kind_dir.chmod(0o700)
    new = fetch(kind_dir, url, name, logged_sha256(args, kind, name), kind)
    if new:  # retention runs only after a new verified file is in place
        for old in local_backups(kind_dir, kind)[args.keep:]:
            if old.name != name:
                old.unlink()
                print(f"expired: {old.name}")
    return ("pulled", 0)


def pull(args, targets):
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
    proc, base_url = start_port_forward(args)
    outcomes = []
    try:
        for kind, kind_dir in targets:
            try:
                outcomes.append((kind, kind_dir, pull_kind(args, kind, kind_dir, base_url)))
            except Exception as error:
                code = error.code if isinstance(error, Fail) else 1
                print(f"ERROR: {error}", file=sys.stderr)
                outcomes.append((kind, kind_dir, ("error", code)))
    finally:
        proc.kill()
        proc.wait()

    codes = []
    for kind, kind_dir, result in outcomes:
        status, payload = result
        if status == "skipped":
            codes.append(0)
            continue
        stale, text = notify_if_stale(kind, kind_dir, args.max_age_hours)
        if status == "error":
            codes.append(payload)
        elif stale:
            # The newest copy can be old although the pull worked: the CronJob stopped.
            print(f"ERROR: STALE: {text}", file=sys.stderr)
            codes.append(1)
        else:
            codes.append(0)
    return worst_code(codes)


def agent(args, targets):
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
        print(f"agent {LABEL} {'removed' if present else 'is not installed'}; local backups kept")
        return
    args.kubeconfig = os.path.abspath(
        args.kubeconfig or os.environ.get("KUBECONFIG") or os.path.expanduser("~/.kube/config"))
    if not os.path.isfile(args.kubeconfig):
        raise Fail(f"kubeconfig is not a file: {args.kubeconfig}", 2)
    server = api_server(args)
    found = shutil.which("kubectl")
    log = str(Path.home() / "Library/Logs" / f"{LABEL}.log")
    prog_args = [
        sys.executable, script, "--context", args.context, "--kubeconfig", args.kubeconfig,
    ]
    if args.only:
        prog_args += ["--only", args.only]
    for kind, kind_dir in targets:
        if kind.name == "etcd":
            prog_args += ["--dir", str(kind_dir)]
    prog_args += ["--keep", str(args.keep), "--max-age-hours", str(args.max_age_hours)]
    content = plistlib.dumps({
        "Label": LABEL,
        "ProgramArguments": prog_args,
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
    dirs = ", ".join(f"{k.name}={d}" for k, d in targets)
    print(f"installed {plist} (context: {args.context}, server: {server}, {dirs}, log: {log})")


def positive(text):
    if not text.isdigit() or int(text) < 1:
        raise argparse.ArgumentTypeError(f"not a positive integer: {text}")
    return int(text)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--kubeconfig", help="kubeconfig file (default: what kubectl uses)")
    parser.add_argument("--context", help="kubectl context (required to pull and to install)")
    parser.add_argument("--only", choices=[k.name for k in KINDS],
                        help="copy or check only this backup kind (default: both)")
    parser.add_argument("--dir",
                        help="etcd directory (default: ~/narwhal-backups/etcd; non-default selects etcd only)")
    parser.add_argument("--keep", type=positive, default=14, help="copies kept per kind (default: 14)")
    parser.add_argument("--max-age-hours", type=positive, default=48, help="stale after (default: 48)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--status", action="store_true", help="age of the newest good local copies")
    mode.add_argument("--install-agent", action="store_true", help="install the macOS launchd agent")
    mode.add_argument("--uninstall-agent", action="store_true", help="remove that agent")
    args = parser.parse_args()
    for number in (signal.SIGTERM, signal.SIGHUP):  # so that finally blocks run
        signal.signal(number, lambda n, _: sys.exit(128 + n))
    targets = []
    try:
        targets = resolve_targets(args)
        if args.status:
            codes = []
            for kind, kind_dir in targets:
                stale, text = notify_if_stale(kind, kind_dir, args.max_age_hours)
                print(("STALE: " if stale else "OK: ") + text)
                codes.append(1 if stale else 0)
            return worst_code(codes)
        if args.install_agent or args.uninstall_agent:
            agent(args, targets)
            return 0
        return pull(args, targets)
    except Exception as error:  # one line per outcome, also for network, disk and kubectl errors
        code = error.code if isinstance(error, Fail) else 1
        prefix = "" if code == 3 else "ERROR: "
        print(f"{prefix}{error}", file=sys.stderr)
        if not (args.install_agent or args.uninstall_agent) and code != 2:
            for kind, kind_dir in targets:
                notify_if_stale(kind, kind_dir, args.max_age_hours)
        return code


if __name__ == "__main__":
    sys.stdout.reconfigure(line_buffering=True)
    sys.exit(main())
