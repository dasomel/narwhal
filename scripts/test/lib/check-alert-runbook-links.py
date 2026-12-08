#!/usr/bin/env python3
"""R468 (#65, D-65-RUNBOOK-LINT, D-65-RATCHET): every narwhal Prometheus alert points at a real runbook section.

Usage: check-alert-runbook-links.py [--mutation-verify]

Rules for each alert in gitops/resources/prometheus-alerts.yaml (PrometheusRule narwhal-alerts):
  1. annotations.runbook_url exists;
  2. it is https://github.com/dasomel/narwhal/blob/main/<repo-relative path>.md#<anchor> (no other host or branch,
     no anchor-less link; the path is normalized, has no './', '//' or '..', and matches the on-disk case exactly);
  3. the file exists inside the repo and <anchor> (percent-decoded) equals the GitHub slug of one of its headings
     (lowercase, spaces to '-', only letters/digits/_/- kept, duplicates get -1, -2).
Heading detection (anchors): ATX '#' headings and single-line setext headings ('===' / '---' under one paragraph
line); a fence closes only with the same character and at least the opening length (CommonMark); lines inside
fences and inside <!-- ... --> comments (also multi-line) are not headings.
Known limits (all err toward rejecting a valid link, never toward accepting a broken one): emphasis markers
(_em_, *em*) and HTML entities (&amp;) inside a heading are not interpreted the way GitHub does, multi-line setext
headings and headings inside list items or block quotes are not recognized; use a plain heading for a linked section.
Ratchet (D-65-RATCHET): alerts that still lack a runbook are listed in BASELINE with a reason. An alert outside
BASELINE that breaks a rule fails (a new alert needs a runbook); a BASELINE alert that already satisfies the rules
fails as stale (remove it); len(BASELINE) above MAX_BASELINE fails. The list only shrinks: raising MAX_BASELINE or
adding an entry needs a code diff and review.
Coupling: R326 (check-cnpg-monitoring-alerts.py) pins the number of cloudnative-pg doc URLs inside
prometheus-alerts.yaml to exactly 3, so a runbook_url must not contain that URL and a description must not gain one.
Out of scope: kube-prometheus-stack upstream rules (their runbooks.prometheus-operator.dev URLs are not reachable
air-gapped) and the fact that github.com links do not open from inside an air-gapped cluster.
"""
import os
import posixpath
import re
import shutil
import sys
import tempfile
import unicodedata
from pathlib import Path
from urllib.parse import quote, unquote

import yaml

ROOT = Path(__file__).resolve().parents[3]
ALERTS = "gitops/resources/prometheus-alerts.yaml"
REG = "scripts/test/regression-check-kakao.sh"
PREFIX = "https://github.com/dasomel/narwhal/blob/main/"
URL_RE = re.compile(r"^" + re.escape(PREFIX) + r"([^#\s]+)#([^#\s]+)$")
MAX_BASELINE = 24
DOCS = "no runbook section yet; candidate: "
TS = DOCS + "docs/common/troubleshooting.md"
OPS_DOC = DOCS + "docs/vagrant/operations.md"
DR = DOCS + "docs/vagrant/disaster-recovery.md"
DB = DOCS + "docs/common/database.md"
BASELINE = {
    "KubeNodeNotReady": DR, "KubeAPIServerDown": DR,
    "EtcdHighCommitDuration": DOCS + "docs/common/etcd-operations.md",
    "CoreDNSDown": TS, "NodeDiskPressure": TS,
    "NodeMemoryPressure": DOCS + "docs/common/master-memory-pressure.md",
    "NodeHighCPU": "no runbook section yet; no existing doc covers CPU saturation, needs a new topic",
    "NodeHighDiskUsage": TS, "KeycloakDown": OPS_DOC, "ArgoCDDown": TS, "HarborDown": OPS_DOC,
    "GiteaDown": OPS_DOC, "ApisixDown": DOCS + "docs/common/apisix-etcd-recovery.md", "ArgoCDAppOutOfSync": TS,
    "CNPGClusterNotHealthy": DB, "CNPGMetricsUnavailable": DB, "CNPGWALArchivingFailing": DB,
    "CNPGReplicationLag": DB, "CNPGHighConnections": DB, "CertificateExpiringSoon": TS,
    "CertificateNotReady": TS, "CiliumAgentNotReady": TS, "ZtunnelNotReady": TS, "IstioCNINotReady": TS,
}


def slug(heading: str) -> str:
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading.strip().rstrip("#").strip()).lower()
    keep = []
    for ch in text:
        cat = unicodedata.category(ch)
        if ch == " ":
            keep.append("-")
        elif ch in "-_" or cat[0] in "LMN" or cat == "Pc":
            keep.append(ch)
    return "".join(keep)


def strip_comments(line: str, in_comment: bool):
    """Remove <!-- ... --> spans from one line; returns (visible text, still inside a comment)."""
    out = []
    while line:
        if in_comment:
            end = line.find("-->")
            if end < 0:
                return "".join(out), True
            line, in_comment = line[end + 3:], False
        else:
            start = line.find("<!--")
            if start < 0:
                out.append(line)
                break
            out.append(line[:start])
            line, in_comment = line[start + 4:], True
    return "".join(out), in_comment


def anchors(text: str) -> set:
    found, seen, fence, open_len = set(), {}, None, 0
    in_comment, para = False, []

    def add(heading):
        base = slug(heading)
        n = seen.get(base, 0)
        seen[base] = n + 1
        found.add(base if n == 0 else f"{base}-{n}")

    for raw in text.splitlines():
        if fence is not None:
            m = re.match(r"^ {0,3}(" + re.escape(fence) + r"{3,})[ \t]*$", raw)
            if m and len(m.group(1)) >= open_len:
                fence = None
            continue
        line, in_comment = strip_comments(raw, in_comment)
        if raw.strip() and not line.strip():
            continue
        m = re.match(r"^ {0,3}(`{3,}|~{3,})(.*)$", line)
        if m and not (m.group(1)[0] == "`" and "`" in m.group(2)):
            fence, open_len, para = m.group(1)[0], len(m.group(1)), []
            continue
        h = re.match(r"^ {0,3}#{1,6}(?:[ \t]+(.+?))?\s*$", line)
        if h:
            if h.group(1) is not None:
                add(h.group(1))
            para = []
            continue
        if len(para) == 1 and re.match(r"^ {0,3}(=+|-+)[ \t]*$", line):
            add(para[0])
            para = []
            continue
        if not line.strip() or re.match(r"^( {4,}|\t|\s*[-*+>|<]|\s*\d+[.)] |\s*(?:[-*_] *){3,}$)", line):
            para = []
        else:
            para.append(line.strip())
    return found


def alert_rules(root: Path) -> list:
    doc = yaml.safe_load((root / ALERTS).read_text())
    return [r for g in doc["spec"]["groups"] for r in g["rules"] if "alert" in r]


def link_error(root: Path, rule: dict):
    url = (rule.get("annotations") or {}).get("runbook_url")
    if not url:
        return "runbook_url missing"
    m = URL_RE.match(str(url))
    if not m:
        return f"runbook_url must be {PREFIX}<path>.md#<anchor>: {url}"
    rel, anchor = m.group(1), unquote(m.group(2))
    if not rel.endswith(".md") or posixpath.normpath(rel) != rel or rel.startswith("/"):
        return f"runbook path must be a normalized repo-relative .md path: {rel}"
    root_r = root.resolve()
    path = (root / rel).resolve()
    try:
        parts = path.relative_to(root_r).parts
    except ValueError:
        return f"runbook file is outside the repo: {rel}"
    here = root_r
    for part in parts:
        if not here.is_dir() or part not in os.listdir(here):
            return f"runbook file not found (path is case-sensitive): {rel}"
        here = here / part
    if not path.is_file():
        return f"runbook file not found: {rel}"
    if anchor not in anchors(path.read_text()):
        return f"anchor #{anchor} is not a heading of {rel}"
    return None


def check(root: Path, baseline: dict = None) -> list:
    baseline = BASELINE if baseline is None else baseline
    errors, names = [], []
    if len(baseline) > MAX_BASELINE:
        errors.append(f"BASELINE has {len(baseline)} entries, above MAX_BASELINE={MAX_BASELINE}: it only shrinks")
    for rule in alert_rules(root):
        name = rule["alert"]
        names.append(name)
        err = link_error(root, rule)
        if err and name not in baseline:
            errors.append(f"{name}: {err} (new alerts need a runbook; BASELINE only shrinks)")
        elif not err and name in baseline:
            errors.append(f"{name}: stale BASELINE entry, runbook link is valid now: remove it")
    for name in baseline:
        if name not in names:
            errors.append(f"{name}: BASELINE entry has no alert in {ALERTS}: remove it")
    if len(names) != len(set(names)):
        errors.append("duplicate alert names")
    reg = (root / REG).read_text()
    if "check R468 " not in reg or "check-alert-runbook-links.py --mutation-verify" not in reg:
        errors.append(f"{REG} must register R468 with check-alert-runbook-links.py --mutation-verify")
    return errors


def selftest() -> list:
    """slug() and anchors() against GitHub/CommonMark rules, expected values from the rules and the shipped URLs."""
    errs = []
    cases = {
        "12. VM 디스크 증가와 회수 (D-VM-DISK-GUARD)": "12-vm-디스크-증가와-회수-d-vm-disk-guard",
        "보안 DB 자동 갱신 (D-SECDB-AUTO)": "보안-db-자동-갱신-d-secdb-auto",
        "4. 정기 점검": "4-정기-점검",
        "Velero backup alerts": "velero-backup-alerts",
        "A_b, c: `d` [x](http://y) ##": "a_b-c-d-x",
    }
    for src, want in cases.items():
        if slug(src) != want:
            errs.append(f"slug({src!r}) = {slug(src)!r}, want {want!r}")
    anchor_cases = {
        "dup and fences": ("# T\n## Dup\n## Dup\n```\n# not heading\n```\n~~~\n## nope\n~~~\n## Dup\n",
                           {"t", "dup", "dup-1", "dup-2"}),
        "longer fence needs longer close": ("````\n```\n# in\n```\n# still in\n````\n# out\n", {"out"}),
        "close must use the same char": ("```\n~~~\n# in\n```\n# out\n", {"out"}),
        "tilde fence not closed by backticks": ("~~~\n# in\n```\n# still in\n~~~\n# out\n", {"out"}),
        "unclosed fence hides the rest": ("# a\n```\n# b\n", {"a"}),
        "close fence with info string is not a close": ("```\n```js\n# in\n```\n# out\n", {"out"}),
        "4-space indent is not a fence": ("    ```\n# real\n", {"real"}),
        "multi-line html comment": ("<!--\n# hidden\n-->\n# shown\n", {"shown"}),
        "single-line html comment": ("<!-- # hidden -->\n# shown\n", {"shown"}),
        "comment opens mid-line": ("text <!-- a\n# hidden\nb --> c\n# shown\n", {"shown"}),
        "fence inside comment is ignored": ("<!--\n```\n-->\n# shown\n", {"shown"}),
        "setext": ("Title\n=====\n\nSub\n---\n", {"title", "sub"}),
        "setext duplicates atx": ("Dup\n---\n# Dup\n", {"dup", "dup-1"}),
        "multi-line paragraph is not setext": ("a\nb\n---\n", set()),
        "thematic break is not a heading": ("---\n\ntext\n\n---\n", set()),
        "list item is not setext": ("- item\n---\n", set()),
        "heading without space is text": ("#nospace\n", set()),
    }
    for name, (src, want) in anchor_cases.items():
        got = anchors(src)
        if got != want:
            errs.append(f"anchors[{name}] = {sorted(got)}, want {sorted(want)}")
    return errs


def mutate(root: Path, rel: str, fn):
    p = root / rel
    p.write_text(fn(p.read_text()))


def edit_alert(name, fn):
    def run(text):
        m = re.search(r"- alert: " + name + r"\n.*?(?=\n        - alert: |\n\n    # -{10}|\Z)", text, re.S)
        assert m, name
        return text[:m.start()] + fn(m.group(0)) + text[m.end():]
    return run


def sub_url(name, new):
    return edit_alert(name, lambda b: re.sub(r"runbook_url: \S+", "runbook_url: " + new, b))


def drop_url(name):
    return edit_alert(name, lambda b: re.sub(r"\n *runbook_url: \S+", "", b))


def sub_url_add(name, url):
    return edit_alert(name, lambda b: re.sub(r"(\n *)(summary: )", r"\1runbook_url: " + url + r"\1\2", b, count=1))


OPS = "docs/vagrant/operations.md"
OBS = "docs/common/unified-observability-contract.md"
STORE = "docs/common/storage-protection-policy.md"
VELERO = PREFIX + STORE + "#velero-backup-alerts"
MESH_ANCHOR = "14-호스트-슬립과-메시-인증서-d-mesh-cert-ttl"
MESH = PREFIX + OPS + "#" + MESH_ANCHOR
NEW_ALERT = """
        - alert: ZzNewAlert
          expr: vector(1)
          labels:
            severity: warning
          annotations:
            summary: x
"""
ADD_NEW = lambda t: t.replace("        - alert: VeleroBackupFailed", NEW_ALERT.lstrip("\n") + "\n        - alert: VeleroBackupFailed", 1)
# (name, file to mutate, mutation, extra BASELINE entries, expect_ok). Every mutation starts from a tree that passes.
MUTATIONS = [
    ("runbook_url deleted", ALERTS, drop_url("VeleroBackupFailed")),
    ("fixed alert loses its url (observability)", ALERTS, drop_url("AuditLogBodyDropped")),
    ("fixed alert loses its url (mesh)", ALERTS, drop_url("IstioWaypointCertExpiringSoon")),
    ("fixed alert loses its url (cnpg)", ALERTS, drop_url("CNPGInstanceNotReady")),
    ("external host", ALERTS, sub_url("VeleroBackupFailed", VELERO.replace("github.com", "example.com"))),
    ("http scheme", ALERTS, sub_url("VeleroBackupFailed", VELERO.replace("https", "http"))),
    ("other repo", ALERTS, sub_url("VeleroBackupFailed", VELERO.replace("dasomel/narwhal", "dasomel/other"))),
    ("non-main branch", ALERTS, sub_url("VeleroBackupFailed", VELERO.replace("blob/main", "blob/" + "0123456789abcdef" * 2 + "01234567"))),
    ("missing file", ALERTS, sub_url("VeleroBackupFailed", PREFIX + "docs/common/nope.md#velero-backup-alerts")),
    ("non-md target", ALERTS, sub_url("VeleroBackupFailed", PREFIX + STORE[:-3] + ".txt#velero-backup-alerts")),
    ("path escapes repo to an existing file", ALERTS, sub_url("VeleroBackupFailed", PREFIX + "../outside.md#x")),
    ("path with dot-dot segment", ALERTS, sub_url("VeleroBackupFailed", PREFIX + "docs/vagrant/../common/storage-protection-policy.md#velero-backup-alerts")),
    ("path with ./ prefix", ALERTS, sub_url("VeleroBackupFailed", PREFIX + "./" + STORE + "#velero-backup-alerts")),
    ("path with double slash", ALERTS, sub_url("VeleroBackupFailed", PREFIX + STORE.replace("common/", "common//") + "#velero-backup-alerts")),
    ("path case variant (file)", ALERTS, sub_url("IstioWaypointCertExpiringSoon", MESH.replace("operations.md", "OPERATIONS.md"))),
    ("path case variant (directory)", ALERTS, sub_url("VeleroBackupFailed", VELERO.replace("docs/common", "Docs/common"))),
    ("missing anchor", ALERTS, sub_url("VeleroBackupFailed", VELERO + "-gone")),
    ("anchor removed", ALERTS, sub_url("VeleroBackupFailed", VELERO.split("#")[0])),
    ("empty anchor", ALERTS, sub_url("VeleroBackupFailed", VELERO.split("#")[0] + "#")),
    ("anchor case variant", ALERTS, sub_url("VeleroBackupFailed", VELERO.replace("velero-backup", "Velero-Backup"))),
    ("anchor punctuation variant", ALERTS, sub_url("IstioWaypointCertExpiringSoon", MESH.replace("-d-mesh", "-(d-mesh"))),
    ("duplicate heading -1 anchor", ALERTS, sub_url("VeleroBackupFailed", VELERO + "-1")),
    ("undecodable percent anchor", ALERTS, sub_url("VeleroBackupFailed", VELERO + "%FF")),
    ("percent-encoded wrong anchor", ALERTS, sub_url("VeleroBackupFailed", VELERO + "%2dgone")),
    ("heading renamed in target doc", STORE, lambda t: t.replace("## Velero backup alerts", "## Velero alert list", 1)),
    ("obs heading renamed", OBS, lambda t: t.replace("### AuditLogBodyDropped 대응", "### body drop", 1)),
    ("anchor only inside code fence", OPS,
     lambda t: t.replace("## 14. 호스트 슬립과 메시 인증서 (D-MESH-CERT-TTL)",
                         "```\n## 14. 호스트 슬립과 메시 인증서 (D-MESH-CERT-TTL)\n```", 1)),
    ("anchor only inside html comment", OPS,
     lambda t: t.replace("## 14. 호스트 슬립과 메시 인증서 (D-MESH-CERT-TTL)",
                         "<!--\n## 14. 호스트 슬립과 메시 인증서 (D-MESH-CERT-TTL)\n-->", 1)),
    ("new alert without runbook", ALERTS, ADD_NEW),
    ("duplicate alert name", ALERTS,
     edit_alert("CNPGInstanceNotReady", lambda b: b.replace("alert: CNPGInstanceNotReady", "alert: VeleroBackupFailed", 1))),
    ("stale baseline", ALERTS, sub_url_add("CoreDNSDown", VELERO)),
    ("baseline entry without alert", ALERTS, edit_alert("CoreDNSDown", lambda b: "")),
    ("baseline grows past MAX_BASELINE", ALERTS, ADD_NEW, {"ZzNewAlert": "x"}),
    ("not registered", REG, lambda t: t.replace("check-alert-runbook-links.py --mutation-verify", "check-alert-runbook-links.py", 1)),
    # Valid variants the check must keep accepting (guards against an over-strict or always-failing check).
    ("accepts percent-encoded anchor (ascii)", ALERTS, sub_url("VeleroBackupFailed", VELERO.replace("velero-backup", "velero%2dbackup")), None, True),
    ("accepts percent-encoded anchor (korean)", ALERTS,
     sub_url("IstioWaypointCertExpiringSoon", MESH.replace(MESH_ANCHOR, quote(MESH_ANCHOR))), None, True),
]


def mutation_verify() -> int:
    errs = selftest() + check(ROOT)
    if errs:
        print("FAIL: selftest or the real tree\n  " + "\n  ".join(errs), file=sys.stderr)
        return 1
    linked = {m.group(1) for r in alert_rules(ROOT)
              if (m := URL_RE.match(str((r.get("annotations") or {}).get("runbook_url", ""))))}
    for name, rel, fn, *rest in MUTATIONS:
        extra, expect_ok = (rest[0] if rest else None), (len(rest) > 1 and rest[1])
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp) / "repo"
            for f in {ALERTS, REG, rel, *linked}:
                (tmp_root / f).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(ROOT / f, tmp_root / f)
            (Path(tmp) / "outside.md").write_text("# x\n")  # an existing file one level above the repo root
            shutil.copy(ROOT / STORE, tmp_root / (STORE[:-3] + ".txt"))  # a non-.md file with real headings
            if check(tmp_root):
                print(f"FAIL: unmutated copy is not clean before {name}: {check(tmp_root)}", file=sys.stderr)
                return 1
            before = (tmp_root / rel).read_text()
            mutate(tmp_root, rel, fn)
            if (tmp_root / rel).read_text() == before:
                print(f"FAIL: mutation target not found for {name}", file=sys.stderr)
                return 1
            got = check(tmp_root, {**BASELINE, **(extra or {})})
            if expect_ok and got:
                print(f"FAIL: valid variant rejected: {name}: {got}", file=sys.stderr)
                return 1
            if not expect_ok and not got:
                print(f"FAIL: mutation not rejected: {name}", file=sys.stderr)
                return 1
    print(f"PASS: R468 every alert links to an existing runbook heading or is in the shrinking BASELINE "
          f"({len(MUTATIONS)} mutations: rejected or kept accepted as expected)")
    return 0


def main() -> int:
    if "--mutation-verify" in sys.argv:
        return mutation_verify()
    errors = selftest() + check(ROOT)
    if errors:
        print("FAIL: R468 alert runbook links", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1
    n = len(alert_rules(ROOT))
    print(f"PASS: R468 {n - len(BASELINE)}/{n} alerts link to an existing runbook heading, "
          f"{len(BASELINE)} in BASELINE")
    return 0


if __name__ == "__main__":
    sys.exit(main())
