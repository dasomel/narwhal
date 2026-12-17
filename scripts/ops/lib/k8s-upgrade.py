#!/usr/bin/env python3
"""Pure logic for scripts/ops/upgrade-k8s.sh (stdlib only; YAML via yq v4).

Fixed decisions enforced here:
- D-K8SUP-ONE-MINOR: target must be same-minor patch (> current) or exact current minor +1.
  Reason: kubeadm skew policy forbids minor skips and downgrades.
  Cost: multi-minor jumps require sequential runs. Escape hatch: none (fail closed).
- D-K8SUP-DEPRECATED: deprecated-API gate reads apiserver_requested_deprecated_apis from /metrics.
  Reason: offline/air-gap safe without third-party scanners.
  Cost: covers APIs requested since apiserver start. Escape hatch: inspect /metrics directly.
- D-K8SUP-COOLING: 7-day release cooling gate using offline-safe --release-date or matrix releaseDates.
  Reason: avoid Day-0 regressions during the first 7 days after a Kubernetes release.
  Cost: fails closed when release date is unknown or < 7 days old. Escape hatch: --skip-cooling [reason].
- D-K8SUP-COOLING-OWNER: the cooling gate honours the owner's "no cooling window for OSS upgrades" decision
  (2026-12-13/17) only through a per-exact-version entry in compatibility-matrix.json `coolingExceptions`
  ({"vX.Y.Z": {"decidedOn": "YYYY-MM-DD", "reason": "<non-empty>"}}), the same shape as COOLING_EXCEPTIONS in
  scripts/ci/check-ci-tool-cooling.py. Reason: --release-date hacks and blanket --skip-cooling are unauditable.
  Cost: the exception is a PASS that is logged loudly in the gate reason and the report; it covers one exact
  version, never a minor or a range, and an empty reason fails closed. Escape hatch: delete the entry once the
  version is >= 7 days old (it then passes the normal window anyway).
- D-K8SUP-KUBE-BENCH: post-upgrade CIS check via cis-benchmark-recorder.sh when --with-kube-bench is given.
  Reason: verify upgrade preserved node CIS compliance without slowing default runs.
  Cost: requires cis-bench-* CronJobs in security-system. Escape hatch: SKIP unless --with-kube-bench.
- D-K8SUP-REPORT: ConfigMap narwhal-k8s-upgrade-report in kube-system (<= 512 KiB) via k8s-upgrade-state.py.
"""
from __future__ import annotations

from datetime import date, datetime, timezone
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys

_STATE_SPEC = importlib.util.spec_from_file_location(
    "k8s_upgrade_state", Path(__file__).resolve().with_name("k8s-upgrade-state.py")
)
assert _STATE_SPEC and _STATE_SPEC.loader
_STATE_MOD = importlib.util.module_from_spec(_STATE_SPEC)
_STATE_SPEC.loader.exec_module(_STATE_MOD)

REPORT_MAX_BYTES = _STATE_MOD.REPORT_MAX_BYTES
build_report = _STATE_MOD.build_report
cluster_key_for_url = _STATE_MOD.cluster_key_for_url
state_cmd = _STATE_MOD.state_cmd

COOLING_DAYS = 7
SEMVER_RE = re.compile(r"^v([0-9]+)\.([0-9]+)\.([0-9]+)$")
MINOR_RE = re.compile(r"^v?([0-9]+)\.([0-9]+)(?:\.([0-9]+))?$")
METRIC_RE = re.compile(
    r"^apiserver_requested_deprecated_apis\{([^}]*)\}\s+([+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?)\s*$"
)
LABEL_RE = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"')

OIDC_REQUIRED_FIXED = {
    "oidc-client-id": "kubernetes",
    "oidc-username-claim": "preferred_username",
    "oidc-groups-claim": "groups",
    "oidc-username-prefix": "oidc:",
    "oidc-groups-prefix": "oidc:",
    "oidc-ca-file": "/etc/kubernetes/pki/oidc-ca.crt",
}
OIDC_ALL_KEYS = frozenset(OIDC_REQUIRED_FIXED) | {"oidc-issuer-url"}

# Managed flags from scripts/ops/lib/control-plane-flags.py and scripts/ops/lib/apiserver-admission.py.
MANAGED_HARDENING_FLAGS = {
    "kube-controller-manager": {
        "section": "controllerManager",
        "flags": ("terminated-pod-gc-threshold",),
    },
    "kube-apiserver": {
        "section": "apiServer",
        "flags": ("enable-admission-plugins", "admission-control-config-file"),
    },
}


def parse_semver(raw: str) -> tuple[int, int, int] | None:
    m = SEMVER_RE.fullmatch((raw or "").strip())
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def parse_minor_tuple(raw: str) -> tuple[int, int] | None:
    m = MINOR_RE.fullmatch((raw or "").strip())
    return (int(m.group(1)), int(m.group(2))) if m else None


def load_yaml_file(path: Path) -> object:
    out = subprocess.check_output(["yq", "-o=json", ".", str(path)], stderr=subprocess.PIPE, text=True)
    return json.loads(out) if out.strip() else None


def check_version_rule(current: str, target: str) -> dict:
    # D-K8SUP-ONE-MINOR: same-minor patch upgrade or exact +1 minor only.
    cur = parse_semver(current)
    tgt = parse_semver(target)
    if cur is None:
        return {"result": "FAIL", "reason": f"invalid current version: {current!r}"}
    if tgt is None:
        return {"result": "FAIL", "reason": f"invalid target version (want vX.Y.Z): {target!r}"}
    if tgt[0] != cur[0]:
        return {"result": "FAIL", "reason": f"major version jump refused: {current} -> {target} (D-K8SUP-ONE-MINOR)"}
    if tgt[1] == cur[1]:
        if tgt[2] > cur[2]:
            return {"result": "PASS", "reason": f"same-minor patch upgrade {current} -> {target}"}
        return {"result": "FAIL", "reason": f"target {target} must be newer than current {current} (D-K8SUP-ONE-MINOR)"}
    if tgt[1] == cur[1] + 1:
        return {"result": "PASS", "reason": f"next-minor upgrade {current} -> {target}"}
    return {"result": "FAIL", "reason": f"minor skew refused: {current} -> {target} (only same-minor patch or +1 minor allowed, D-K8SUP-ONE-MINOR)"}


def node_role(node: dict) -> str:
    labels = node.get("metadata", {}).get("labels") or {}
    if "node-role.kubernetes.io/control-plane" in labels or "node-role.kubernetes.io/master" in labels:
        return "control-plane"
    return "worker"


def node_is_ready(node: dict) -> bool:
    for cond in node.get("status", {}).get("conditions") or []:
        if cond.get("type") == "Ready" and cond.get("status") == "True":
            return True
    return False


def node_is_schedulable(node: dict) -> bool:
    spec = node.get("spec") or {}
    if spec.get("unschedulable", False):
        return False
    for taint in spec.get("taints") or []:
        if isinstance(taint, dict) and taint.get("effect") in ("NoSchedule", "NoExecute"):
            return False
    return True


def extract_image_tag(image: str) -> str:
    ref = (image or "").strip()
    if not ref:
        return ""
    no_digest = ref.split("@", 1)[0]
    last_seg = no_digest.rsplit("/", 1)[-1]
    if ":" not in last_seg:
        return ""
    return last_seg.rsplit(":", 1)[1]


def check_apiserver_image(manifest_path: Path, target: str) -> dict:
    try:
        doc = load_yaml_file(manifest_path)
    except (subprocess.CalledProcessError, json.JSONDecodeError) as exc:
        return {"result": "FAIL", "reason": f"cannot parse apiserver manifest: {exc}", "tag": ""}
    containers = (doc or {}).get("spec", {}).get("containers") if isinstance(doc, dict) else None
    if not isinstance(containers, list) or not containers:
        return {"result": "FAIL", "reason": "apiserver manifest missing spec.containers", "tag": ""}
    c = next((x for x in containers if isinstance(x, dict) and x.get("name") == "kube-apiserver"), containers[0])
    img = str((c or {}).get("image") or "")
    tag = extract_image_tag(img)
    if not tag or tag != target:
        return {
            "result": "FAIL",
            "reason": f"kube-apiserver image tag {tag or '<none>'!r} (image={img!r}) != target {target!r}",
            "tag": tag,
        }
    return {"result": "PASS", "reason": f"kube-apiserver image tag is {tag}", "tag": tag}


def can_drain_node(nodes_path: Path, target_node: str) -> dict:
    data = json.loads(nodes_path.read_text(encoding="utf-8"))
    items = data.get("items") or []
    other_sched = [
        (n.get("metadata") or {}).get("name", "")
        for n in items
        if (n.get("metadata") or {}).get("name", "") != target_node and node_is_schedulable(n)
    ]
    if not other_sched:
        return {
            "result": "SKIP",
            "canDrain": False,
            "otherSchedulable": 0,
            "reason": f"draining {target_node} would leave 0 schedulable nodes (excluding cordoned and NoSchedule/NoExecute tainted nodes)",
        }
    return {
        "result": "PASS",
        "canDrain": True,
        "otherSchedulable": len(other_sched),
        "reason": f"{len(other_sched)} other schedulable node(s) available for workloads evicted from {target_node}",
    }


def check_kubelet_skew(nodes_path: Path, current: str, target: str, cli_nodes_csv: str) -> dict:
    cur = parse_semver(current)
    tgt = parse_semver(target)
    if cur is None or tgt is None:
        return {
            "result": "FAIL",
            "reason": f"unparseable version(s): current={current!r} target={target!r}",
            "controlPlaneCount": 0,
            "schedulableCount": 0,
            "controlPlanes": [],
            "workers": [],
            "nodes": [],
        }
    data = json.loads(nodes_path.read_text(encoding="utf-8"))
    items = data.get("items") or []
    by_name = {n.get("metadata", {}).get("name", ""): n for n in items}
    cli_nodes = [n for n in cli_nodes_csv.split(",") if n]
    cli_set = set(cli_nodes)
    cp_all = [n["metadata"]["name"] for n in items if node_role(n) == "control-plane"]
    schedulable_count = sum(1 for n in items if node_is_schedulable(n))
    cp_cli = [n for n in cli_nodes if n in by_name and node_role(by_name[n]) == "control-plane"]
    wk_cli = [n for n in cli_nodes if n in by_name and node_role(by_name[n]) != "control-plane"]
    problems = []
    node_summaries = []
    for name in cli_nodes:
        if name not in by_name:
            problems.append(f"CLI node {name!r} not found in cluster")
    missing_from_cli = sorted(name for name in by_name if name and name not in cli_set)
    if missing_from_cli:
        problems.append(f"CLI node list missing cluster node(s): {', '.join(missing_from_cli)}")
    for n in items:
        name = n.get("metadata", {}).get("name", "<unknown>")
        role = node_role(n)
        kv_raw = (n.get("status", {}).get("nodeInfo") or {}).get("kubeletVersion", "")
        kv = parse_semver(kv_raw)
        ok = True
        if kv is None:
            problems.append(f"{name}: invalid kubeletVersion {kv_raw!r}")
            ok = False
        else:
            if kv > cur:
                problems.append(f"{name}: kubelet {kv_raw} > apiserver {current}")
                ok = False
            elif kv[0] != cur[0] or (cur[1] - kv[1]) > 3 or (tgt[1] - kv[1]) > 3:
                problems.append(f"{name}: kubelet {kv_raw} exceeds skew policy for current {current} / target {target}")
                ok = False
        node_summaries.append({
            "name": name,
            "role": role,
            "kubeletVersion": kv_raw,
            "step": "preflight",
            "result": "PASS" if ok else "FAIL",
        })
    if not items:
        problems.append("cluster returned 0 nodes")
    return {
        "result": "FAIL" if problems else "PASS",
        "reason": "; ".join(problems) if problems else f"all {len(items)} node kubelets <= {current} and within skew for {target}",
        "controlPlaneCount": len(cp_all),
        "schedulableCount": schedulable_count,
        "controlPlanes": cp_cli,
        "workers": wk_cli,
        "nodes": node_summaries,
    }


def check_compat_matrix(matrix_path: Path, target: str) -> dict:
    tgt = parse_semver(target)
    if tgt is None:
        return {"result": "FAIL", "reason": f"invalid target version {target!r}"}
    target_minor = f"{tgt[0]}.{tgt[1]}"
    if not matrix_path.is_file():
        return {"result": "FAIL", "reason": f"compatibility matrix not found: {matrix_path}"}
    data = json.loads(matrix_path.read_text(encoding="utf-8"))
    rows = data.get("supportedRows")
    pinned = data.get("pinned") or {}
    if not isinstance(rows, dict) or not rows:
        return {"result": "SKIP", "reason": "compatibility-matrix.json has no supportedRows constraining Kubernetes"}
    if target_minor not in rows:
        return {
            "result": "FAIL",
            "reason": f"target minor {target_minor} not listed in compatibility-matrix.json supportedRows ({', '.join(sorted(rows))})",
        }
    row = rows[target_minor]
    if not isinstance(row, dict) or not row:
        return {"result": "SKIP", "reason": f"compatibility-matrix.json row {target_minor} states no component constraints"}
    failures, notes = [], []
    for comp, bounds in sorted(row.items()):
        if not isinstance(bounds, dict) or ("min" not in bounds and "max" not in bounds):
            notes.append(f"{comp}: no bounds stated (skipped)")
            continue
        pin_raw = pinned.get(comp)
        if not pin_raw:
            notes.append(f"{comp}: no pinned version (skipped)")
            continue
        pin_mm = parse_minor_tuple(str(pin_raw))
        if pin_mm is None:
            failures.append(f"{comp}: unparseable pinned version {pin_raw!r}")
            continue
        if "min" in bounds:
            min_mm = parse_minor_tuple(str(bounds["min"]))
            if min_mm is None or pin_mm < min_mm:
                failures.append(f"{comp} pinned {pin_raw} < min {bounds['min']} for K8s {target_minor}")
        if "max" in bounds:
            max_mm = parse_minor_tuple(str(bounds["max"]))
            if max_mm is None or pin_mm > max_mm:
                failures.append(f"{comp} pinned {pin_raw} > max {bounds['max']} for K8s {target_minor}")
    if failures:
        return {"result": "FAIL", "reason": "; ".join(failures)}
    suffix = f" ({'; '.join(notes)})" if notes else ""
    return {"result": "PASS", "reason": f"K8s {target_minor} supported by compatibility-matrix.json ({len(row)} component rows checked){suffix}"}


def check_cooling(
    target: str,
    release_date_str: str,
    matrix_path: Path,
    skip_cooling: bool,
    skip_reason: str = "",
    today: date | None = None,
) -> dict:
    # D-K8SUP-COOLING: 7-day release cooling window (offline-safe).
    tgt = parse_semver(target)
    if tgt is None:
        return {"result": "FAIL", "reason": f"invalid target version {target!r}"}
    target_no_v = target.lstrip("v")
    date_source = ""
    raw_date = (release_date_str or "").strip()
    mdata: dict = {}
    if matrix_path.is_file():
        try:
            loaded = json.loads(matrix_path.read_text(encoding="utf-8"))
            mdata = loaded if isinstance(loaded, dict) else {}
        except (OSError, json.JSONDecodeError):
            mdata = {}
    if raw_date:
        date_source = "--release-date"
    else:
        rel_map = mdata.get("releaseDates") or mdata.get("kubernetesReleaseDates") or {}
        if isinstance(rel_map, dict):
            cand = rel_map.get(target) or rel_map.get(target_no_v) or ""
            if isinstance(cand, str) and cand.strip():
                raw_date = cand.strip()
                date_source = "compatibility-matrix.json"

    if skip_cooling:
        note = (skip_reason or "").strip() or "operator override"
        extra = f", releaseDate={raw_date}" if raw_date else ", releaseDate=unknown"
        return {
            "result": "SKIP",
            "reason": f"7-day cooling window skipped via --skip-cooling ({note}{extra})",
        }

    if not raw_date:
        return {
            "result": "FAIL",
            "reason": f"release date unknown for {target} (D-K8SUP-COOLING; pass --release-date YYYY-MM-DD or --skip-cooling [reason])",
        }
    try:
        rel_date = date.fromisoformat(raw_date)
    except ValueError:
        return {"result": "FAIL", "reason": f"invalid release date {raw_date!r} (expected YYYY-MM-DD)"}

    now_date = today or datetime.now(timezone.utc).date()
    age_days = (now_date - rel_date).days
    if age_days < 0:
        return {
            "result": "FAIL",
            "reason": f"{target} release date {raw_date} ({date_source}) is in the future relative to {now_date.isoformat()}",
        }
    if age_days < COOLING_DAYS:
        # D-K8SUP-COOLING-OWNER: exact-version owner exception from the matrix, never a prefix/range match.
        exceptions = mdata.get("coolingExceptions")
        exc = exceptions.get(target) if isinstance(exceptions, dict) else None
        if exc is not None:
            exc_reason = str(exc.get("reason") or "").strip() if isinstance(exc, dict) else ""
            decided_on = str(exc.get("decidedOn") or "").strip() if isinstance(exc, dict) else ""
            if not exc_reason or not decided_on:
                return {
                    "result": "FAIL",
                    "reason": f"coolingExceptions entry for {target} needs a non-empty reason and decidedOn (D-K8SUP-COOLING-OWNER)",
                }
            try:
                decided_date = date.fromisoformat(decided_on) if re.fullmatch(r"\d{4}-\d{2}-\d{2}", decided_on) else None
            except ValueError:
                decided_date = None
            if decided_date is None or decided_date > now_date:
                return {
                    "result": "FAIL",
                    "reason": f"coolingExceptions entry for {target} has decidedOn {decided_on!r}: expected a real YYYY-MM-DD date not in the future (D-K8SUP-COOLING-OWNER)",
                }
            return {
                "result": "PASS",
                "reason": f"COOLING EXCEPTION (D-K8SUP-COOLING-OWNER, decided {decided_on}): {target} released {raw_date} ({date_source}) is {age_days} day(s) old (< {COOLING_DAYS}-day cooling window) but compatibility-matrix.json coolingExceptions allows exactly this version: {exc_reason}",
            }
        return {
            "result": "FAIL",
            "reason": f"{target} released {raw_date} ({date_source}) is {age_days} day(s) old (< {COOLING_DAYS}-day cooling window, D-K8SUP-COOLING; pass --skip-cooling [reason] to override)",
        }
    return {
        "result": "PASS",
        "reason": f"{target} released {raw_date} ({date_source}) is {age_days} day(s) old (>= {COOLING_DAYS}-day cooling window)",
    }


def parse_deprecated_metrics(metrics_path: Path, target: str) -> dict:
    # D-K8SUP-DEPRECATED: parse apiserver_requested_deprecated_apis from /metrics.
    tgt = parse_semver(target)
    if tgt is None:
        return {"result": "FAIL", "reason": f"invalid target version {target!r}", "findings": []}
    tgt_mm = (tgt[0], tgt[1])
    findings = []
    for raw_line in metrics_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or not line.startswith("apiserver_requested_deprecated_apis{"):
            continue
        m = METRIC_RE.match(line)
        if not m:
            continue
        labels = {k: v.replace('\\"', '"').replace("\\\\", "\\") for k, v in LABEL_RE.findall(m.group(1))}
        try:
            val = float(m.group(2))
        except ValueError:
            continue
        if val <= 0:
            continue
        rem = parse_minor_tuple(labels.get("removed_release", ""))
        if rem is not None and rem <= tgt_mm:
            grp = labels.get("group", "")
            ver = labels.get("version", "")
            res = labels.get("resource", "")
            sub = labels.get("subresource", "")
            ref = f"{grp + '/' if grp else ''}{ver}/{res}{('/' + sub) if sub else ''}"
            findings.append(f"{ref} (removed_release={labels.get('removed_release')}, count={int(val) if val.is_integer() else val})")
    if findings:
        return {
            "result": "FAIL",
            "reason": f"deprecated APIs removed in <= {tgt[0]}.{tgt[1]} requested: {', '.join(sorted(findings))}",
            "findings": sorted(findings),
        }
    return {"result": "PASS", "reason": f"no deprecated APIs removed in <= {tgt[0]}.{tgt[1]} observed on /metrics", "findings": []}


def extract_extra_args(doc: object, section: str) -> tuple[dict[str, list[str]] | None, str | None]:
    if not isinstance(doc, dict) or doc.get("kind") != "ClusterConfiguration":
        return None, "kubeadm-config is not a ClusterConfiguration"
    api_ver = doc.get("apiVersion", "")
    sec = doc.get(section) or {}
    if not isinstance(sec, dict):
        return None, f"ClusterConfiguration.{section} is not a mapping"
    raw = sec.get("extraArgs")
    out: dict[str, list[str]] = {}
    if raw is None:
        return out, None
    if api_ver == "kubeadm.k8s.io/v1beta4":
        if not isinstance(raw, list):
            return None, f"v1beta4 {section}.extraArgs must be a list"
        for item in raw:
            if not isinstance(item, dict) or "name" not in item:
                return None, f"invalid v1beta4 {section}.extraArgs item"
            out.setdefault(str(item["name"]), []).append(str(item.get("value", "")))
        return out, None
    if api_ver == "kubeadm.k8s.io/v1beta3":
        if not isinstance(raw, dict):
            return None, f"v1beta3 {section}.extraArgs must be a map"
        for k, v in raw.items():
            out.setdefault(str(k), []).append(str(v))
        return out, None
    return None, f"unsupported ClusterConfiguration apiVersion {api_ver!r}"


def check_oidc_cluster_config(cc_path: Path, target: str = "") -> dict:
    try:
        doc = load_yaml_file(cc_path)
    except (subprocess.CalledProcessError, json.JSONDecodeError) as exc:
        return {"result": "FAIL", "reason": f"cannot parse kubeadm-config ClusterConfiguration: {exc}"}
    if target:
        tgt_ver = parse_semver(target)
        if tgt_ver is not None and tgt_ver >= (1, 37, 0) and isinstance(doc, dict) and doc.get("apiVersion") == "kubeadm.k8s.io/v1beta3":
            return {"result": "FAIL", "reason": "kubeadm.k8s.io/v1beta3 was removed in Kubernetes v1.37; run 'kubeadm config migrate' before upgrading to v1.37+"}
    args, err = extract_extra_args(doc, "apiServer")
    if err or args is None:
        return {"result": "FAIL", "reason": err or "invalid ClusterConfiguration"}
    oidc_keys = {k: v for k, v in args.items() if k.startswith("oidc-")}
    problems = []
    if set(oidc_keys) != set(OIDC_ALL_KEYS):
        missing = sorted(set(OIDC_ALL_KEYS) - set(oidc_keys))
        extra = sorted(set(oidc_keys) - set(OIDC_ALL_KEYS))
        if missing:
            problems.append(f"missing oidc extraArgs: {', '.join(missing)}")
        if extra:
            problems.append(f"unexpected oidc extraArgs: {', '.join(extra)}")
    for k, vals in sorted(oidc_keys.items()):
        if len(vals) != 1:
            problems.append(f"duplicate oidc extraArg {k} ({len(vals)} entries)")
            continue
        val = vals[0]
        if k == "oidc-issuer-url":
            if not val.startswith("https://"):
                problems.append(f"oidc-issuer-url must start with https:// (got {val!r})")
        elif k in OIDC_REQUIRED_FIXED and val != OIDC_REQUIRED_FIXED[k]:
            problems.append(f"{k}={val!r} (expected {OIDC_REQUIRED_FIXED[k]!r})")
    if problems:
        return {"result": "FAIL", "reason": "; ".join(problems)}
    return {"result": "PASS", "reason": f"kubeadm-config carries exact 7 oidc-* extraArgs ({doc.get('apiVersion')})"}


def parse_command_flags(cmd: list[str]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    i = 0
    while i < len(cmd):
        tok = str(cmd[i])
        if tok.startswith("--"):
            body = tok[2:]
            if "=" in body:
                k, v = body.split("=", 1)
                out.setdefault(k, []).append(v)
            elif i + 1 < len(cmd) and not str(cmd[i + 1]).startswith("--"):
                out.setdefault(body, []).append(str(cmd[i + 1]))
                i += 1
            else:
                out.setdefault(body, []).append("")
        i += 1
    return out


def check_oidc_manifest(manifest_path: Path) -> dict:
    try:
        doc = load_yaml_file(manifest_path)
    except (subprocess.CalledProcessError, json.JSONDecodeError) as exc:
        return {"result": "FAIL", "reason": f"cannot parse apiserver manifest: {exc}", "count": 0}
    containers = (doc or {}).get("spec", {}).get("containers") if isinstance(doc, dict) else None
    if not isinstance(containers, list) or not containers:
        return {"result": "FAIL", "reason": "apiserver manifest missing spec.containers", "count": 0}
    cmd = containers[0].get("command") or []
    oidc_raw = [str(a) for a in cmd if str(a).startswith("--oidc-")]
    flags = parse_command_flags([str(a) for a in cmd])
    oidc_keys = {k: v for k, v in flags.items() if k.startswith("oidc-")}
    problems = []
    if len(oidc_raw) != 7 or set(oidc_keys) != set(OIDC_ALL_KEYS):
        problems.append(f"expected 7 --oidc-* flags, found {len(oidc_raw)} ({', '.join(sorted(oidc_keys))})")
    for k, vals in sorted(oidc_keys.items()):
        if len(vals) != 1:
            problems.append(f"duplicate --{k}")
        elif k == "oidc-issuer-url" and not vals[0].startswith("https://"):
            problems.append(f"--oidc-issuer-url invalid: {vals[0]!r}")
        elif k in OIDC_REQUIRED_FIXED and vals[0] != OIDC_REQUIRED_FIXED[k]:
            problems.append(f"--{k}={vals[0]!r} (expected {OIDC_REQUIRED_FIXED[k]!r})")
    if problems:
        return {"result": "FAIL", "reason": "; ".join(problems), "count": len(oidc_raw)}
    return {"result": "PASS", "reason": "kube-apiserver manifest carries exact 7 --oidc-* flags", "count": len(oidc_raw)}


def collect_patch_flags(patches_dir: Path, component: str) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    if not patches_dir.is_dir():
        return found
    for p in sorted(patches_dir.iterdir()):
        if not p.is_file() or p.name.endswith(".absent") or not p.name.startswith(component):
            continue
        try:
            doc = load_yaml_file(p)
        except (subprocess.CalledProcessError, json.JSONDecodeError):
            continue
        if isinstance(doc, dict):
            for c in (doc.get("spec") or {}).get("containers") or []:
                if isinstance(c, dict) and isinstance(c.get("command"), list):
                    for k, vs in parse_command_flags([str(x) for x in c["command"]]).items():
                        found.setdefault(k, []).extend(vs)
        elif isinstance(doc, list):
            for op in doc:
                if isinstance(op, dict) and isinstance(op.get("value"), str) and op["value"].startswith("--"):
                    for k, vs in parse_command_flags([op["value"]]).items():
                        found.setdefault(k, []).extend(vs)
    return found


def flag_persisted(flag: str, live_val: str, persisted_vals: list[str]) -> bool:
    if not persisted_vals:
        return False
    if flag == "enable-admission-plugins":
        live_plugins = {x.strip() for x in live_val.split(",") if x.strip()}
        return any(live_plugins.issubset({x.strip() for x in pv.split(",") if x.strip()}) for pv in persisted_vals)
    return live_val in persisted_vals


def check_hardening_persistence(cc_path: Path, nodes_dir: Path) -> dict:
    # /etc/kubernetes/patches is accepted because k8s-upgrade-node.sh explicitly passes
    # `--patches /etc/kubernetes/patches` to kubeadm upgrade apply|node (InitConfiguration
    # patches.directory and join --patches are not stored in kubeadm-config ClusterConfiguration).
    try:
        cc_doc = load_yaml_file(cc_path)
    except (subprocess.CalledProcessError, json.JSONDecodeError) as exc:
        return {"result": "FAIL", "reason": f"cannot parse kubeadm-config: {exc}", "unpersisted": []}
    cc_args_by_comp = {}
    for comp, spec in MANAGED_HARDENING_FLAGS.items():
        args, err = extract_extra_args(cc_doc, spec["section"])
        if err or args is None:
            return {"result": "FAIL", "reason": err or f"cannot read {spec['section']}.extraArgs", "unpersisted": []}
        cc_args_by_comp[comp] = args
    unpersisted = []
    for node_dir in sorted(p for p in nodes_dir.iterdir() if p.is_dir()):
        node = node_dir.name
        for comp, spec in MANAGED_HARDENING_FLAGS.items():
            mpath = node_dir / "manifests" / f"{comp}.yaml"
            if not mpath.is_file():
                continue
            try:
                mdoc = load_yaml_file(mpath)
            except (subprocess.CalledProcessError, json.JSONDecodeError) as exc:
                unpersisted.append(f"{node}:{comp}:unparseable-manifest({exc})")
                continue
            containers = (mdoc or {}).get("spec", {}).get("containers") if isinstance(mdoc, dict) else None
            if not isinstance(containers, list) or not containers:
                continue
            live_flags = parse_command_flags([str(x) for x in (containers[0].get("command") or [])])
            patch_flags = collect_patch_flags(node_dir / "patches", comp)
            for flag in spec["flags"]:
                for live_val in live_flags.get(flag, []):
                    if flag == "enable-admission-plugins" and "EventRateLimit" not in live_val.split(","):
                        continue
                    in_cc = flag_persisted(flag, live_val, cc_args_by_comp[comp].get(flag, []))
                    in_patch = flag_persisted(flag, live_val, patch_flags.get(flag, []))
                    if not in_cc and not in_patch:
                        unpersisted.append(f"{node}:{comp}:--{flag}={live_val}")
    if unpersisted:
        return {
            "result": "FAIL",
            "reason": f"live hardening flags absent from both kubeadm-config extraArgs and /etc/kubernetes/patches (kubeadm upgrade would drop them): {', '.join(unpersisted)}",
            "unpersisted": unpersisted,
        }
    return {"result": "PASS", "reason": "all live managed hardening flags are persisted in kubeadm-config or /etc/kubernetes/patches", "unpersisted": []}


def check_velero_backups(backups_path: Path) -> dict:
    data = json.loads(backups_path.read_text(encoding="utf-8"))
    stuck = []
    for item in data.get("items") or []:
        phase = (item.get("status") or {}).get("phase", "")
        if phase == "InProgress":
            meta = item.get("metadata") or {}
            stuck.append(f"{meta.get('namespace', 'default')}/{meta.get('name', '<unknown>')}")
    if stuck:
        return {"result": "FAIL", "reason": f"Velero backup(s) stuck InProgress: {', '.join(sorted(stuck))}"}
    return {"result": "PASS", "reason": f"no Velero backups InProgress ({len(data.get('items') or [])} checked)"}


def check_mirror_pods(pods_path: Path, expected_cp: int, expected_ver: str = "") -> dict:
    data = json.loads(pods_path.read_text(encoding="utf-8"))
    items = data.get("items") or []
    ready = [p["metadata"]["name"] for p in items if node_is_ready(p)]
    if len(items) != expected_cp or len(ready) != expected_cp:
        return {
            "result": "FAIL",
            "reason": f"expected {expected_cp} Ready kube-apiserver mirror pod(s), found {len(ready)} Ready / {len(items)} total",
        }
    if expected_ver:
        mismatches = []
        for p in items:
            pname = (p.get("metadata") or {}).get("name", "<unknown>")
            containers = ((p.get("spec") or {}).get("containers")) or []
            c = next((x for x in containers if isinstance(x, dict) and x.get("name") == "kube-apiserver"), containers[0] if containers else None)
            img = str((c or {}).get("image") or "") if isinstance(c, dict) else ""
            tag = extract_image_tag(img)
            if not tag or tag != expected_ver:
                mismatches.append(f"{pname}(image={img or '<missing>'},tag={tag or '<none>'})")
        if mismatches:
            return {
                "result": "FAIL",
                "reason": f"kube-apiserver mirror pod image tag != {expected_ver}: {', '.join(sorted(mismatches))}",
            }
        return {"result": "PASS", "reason": f"{len(ready)}/{expected_cp} kube-apiserver mirror pods Ready at {expected_ver}"}
    return {"result": "PASS", "reason": f"{len(ready)}/{expected_cp} kube-apiserver mirror pods Ready"}


def check_all_node_versions(nodes_path: Path, expected_ver: str) -> dict:
    data = json.loads(nodes_path.read_text(encoding="utf-8"))
    items = data.get("items") or []
    bad, summary = [], []
    for n in items:
        name = n.get("metadata", {}).get("name", "<unknown>")
        kv = (n.get("status", {}).get("nodeInfo") or {}).get("kubeletVersion", "")
        rdy = node_is_ready(n)
        ok = rdy and kv == expected_ver
        if not ok:
            bad.append(f"{name}(version={kv},ready={rdy})")
        summary.append({"name": name, "role": node_role(n), "kubeletVersion": kv, "step": "verify", "result": "PASS" if ok else "FAIL"})
    if not items:
        return {"result": "FAIL", "reason": "cluster returned 0 nodes", "nodes": []}
    if bad:
        return {"result": "FAIL", "reason": f"nodes not at {expected_ver} Ready: {', '.join(bad)}", "nodes": summary}
    return {"result": "PASS", "reason": f"all {len(items)} nodes Ready at {expected_ver}", "nodes": summary}


def compare_kube_bench_records(before_path: Path | None, after_path: Path, expected_k8s_ver: str = "") -> dict:
    # D-K8SUP-KUBE-BENCH: parse cis-benchmark-recorder.sh record.json and fail on new FAIL controls.
    after = json.loads(after_path.read_text(encoding="utf-8"))
    if after.get("status") != "complete":
        return {"result": "FAIL", "reason": f"post-upgrade kube-bench status={after.get('status')!r}: {after.get('reason', '')}"}
    if expected_k8s_ver and after.get("kubernetesVersion") and after.get("kubernetesVersion") != expected_k8s_ver:
        return {
            "result": "FAIL",
            "reason": f"kube-bench recorded kubernetesVersion {after.get('kubernetesVersion')!r} != {expected_k8s_ver!r}",
        }
    after_fails = {str(r.get("controlId", "")) for r in (after.get("results") or []) if r.get("status") == "FAIL"}
    after_totals = after.get("totals") or {}
    if before_path is None or not before_path.is_file() or not before_path.read_text(encoding="utf-8").strip():
        return {
            "result": "PASS",
            "reason": f"kube-bench complete (pass={after_totals.get('pass', 0)}, fail={after_totals.get('fail', len(after_fails))}; no prior baseline)",
        }
    before = json.loads(before_path.read_text(encoding="utf-8"))
    if before.get("status") != "complete":
        return {
            "result": "PASS",
            "reason": f"kube-bench complete (pass={after_totals.get('pass', 0)}, fail={after_totals.get('fail', len(after_fails))}; prior baseline had status={before.get('status')!r})",
        }
    before_fails = {str(r.get("controlId", "")) for r in (before.get("results") or []) if r.get("status") == "FAIL"}
    regressions = sorted(c for c in (after_fails - before_fails) if c)
    before_fail_cnt = int((before.get("totals") or {}).get("fail", len(before_fails)))
    after_fail_cnt = int(after_totals.get("fail", len(after_fails)))
    if regressions or after_fail_cnt > before_fail_cnt:
        detail = f"new failing controls: {', '.join(regressions)}" if regressions else f"fail count {before_fail_cnt} -> {after_fail_cnt}"
        return {"result": "FAIL", "reason": f"kube-bench regression on {after.get('node', '?')}: {detail}"}
    return {
        "result": "PASS",
        "reason": f"kube-bench {after.get('node', '?')} no regressions (fail={after_fail_cnt} <= baseline {before_fail_cnt})",
    }


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("usage: k8s-upgrade.py <subcommand> ...", file=sys.stderr)
        return 2
    cmd = argv[1]
    try:
        if cmd == "version-rule":
            print(json.dumps(check_version_rule(argv[2], argv[3])))
        elif cmd == "kubelet-skew":
            print(json.dumps(check_kubelet_skew(Path(argv[2]), argv[3], argv[4], argv[5])))
        elif cmd == "compat-matrix":
            print(json.dumps(check_compat_matrix(Path(argv[2]), argv[3])))
        elif cmd == "cooling":
            rel_date = argv[3]
            mpath = Path(argv[4])
            skip_flag = argv[5] == "1"
            skip_reason = argv[6] if len(argv) > 6 else ""
            print(json.dumps(check_cooling(argv[2], rel_date, mpath, skip_flag, skip_reason)))
        elif cmd == "deprecated-apis":
            print(json.dumps(parse_deprecated_metrics(Path(argv[2]), argv[3])))
        elif cmd == "oidc-config":
            print(json.dumps(check_oidc_cluster_config(Path(argv[2]), argv[3] if len(argv) > 3 else "")))
        elif cmd == "oidc-manifest":
            print(json.dumps(check_oidc_manifest(Path(argv[2]))))
        elif cmd == "hardening-persistence":
            print(json.dumps(check_hardening_persistence(Path(argv[2]), Path(argv[3]))))
        elif cmd == "velero-backups":
            print(json.dumps(check_velero_backups(Path(argv[2]))))
        elif cmd == "node-ready":
            node = json.loads(Path(argv[2]).read_text(encoding="utf-8"))
            exp = argv[3] if len(argv) > 3 else ""
            kv = (node.get("status", {}).get("nodeInfo") or {}).get("kubeletVersion", "")
            return 0 if node_is_ready(node) and (not exp or kv == exp) else 1
        elif cmd == "semver-ge":
            va = parse_semver(argv[2])
            vb = parse_semver(argv[3])
            return 0 if (va is not None and vb is not None and va >= vb) else 1
        elif cmd == "apiserver-image":
            print(json.dumps(check_apiserver_image(Path(argv[2]), argv[3])))
        elif cmd == "can-drain":
            print(json.dumps(can_drain_node(Path(argv[2]), argv[3])))
        elif cmd == "mirror-pods":
            exp_ver = argv[4] if len(argv) > 4 else ""
            print(json.dumps(check_mirror_pods(Path(argv[2]), int(argv[3]), exp_ver)))
        elif cmd == "all-node-versions":
            print(json.dumps(check_all_node_versions(Path(argv[2]), argv[3])))
        elif cmd == "kube-bench-compare":
            before = Path(argv[2]) if argv[2] else None
            after = Path(argv[3])
            exp_ver = argv[4] if len(argv) > 4 else ""
            print(json.dumps(compare_kube_bench_records(before, after, exp_ver)))
        elif cmd == "build-report":
            rv = argv[6] if len(argv) > 6 else ""
            existing = Path(argv[7]) if len(argv) > 7 and argv[7] else None
            build_report(Path(argv[2]), Path(argv[3]), Path(argv[4]), Path(argv[5]), rv, existing)
        elif cmd == "state":
            if argv[2] == "cluster-key":
                print(cluster_key_for_url(argv[3] if len(argv) > 3 else ""))
            else:
                state_cmd(argv[2], Path(argv[3]), argv[4:])
        elif cmd == "kubeadm-config-patch":
            cc_text = Path(argv[2]).read_text(encoding="utf-8")
            rv = argv[3]
            payload = {"metadata": {"resourceVersion": rv}, "data": {"ClusterConfiguration": cc_text}}
            Path(argv[4]).write_text(json.dumps(payload, separators=(",", ":"), ensure_ascii=False), encoding="utf-8")
        else:
            print(f"unknown subcommand: {cmd}", file=sys.stderr)
            return 2
        return 0
    except (AssertionError, KeyError, ValueError, OSError, json.JSONDecodeError, subprocess.SubprocessError) as exc:
        print(f"k8s-upgrade.py error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
