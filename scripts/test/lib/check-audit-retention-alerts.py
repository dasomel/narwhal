#!/usr/bin/env python3
"""R458: audit evidence retention in Loki and audit pipeline alerts (narwhal#357, D-357-LOKI-RETENTION, D-357-AUDIT-ALERTS).

Usage: check-audit-retention-alerts.py [--mutation-verify]

Pins, in both the GitOps loki Application and the 08-2-monitoring.sh bootstrap values:
  - compactor retention is on with a delete_request_store matching the storage backend (s3 in GitOps,
    filesystem in bootstrap) and the 24h TSDB index period retention needs;
  - the GitOps compactor stores delete markers in the bucket (deletion_marker_object_store_prefix __markers__/,
    its working directory is an emptyDir; the bootstrap PVC keeps them on disk and needs no prefix);
  - the global retention_period is 720h (30d) and exactly one retention_stream keeps
    {job="kube-apiserver-audit"} for 2160h (90d), longer than the global period, in both files;
and the alert path:
  - D-1155-DISCARD-ALERT: PodMonitor loki (k8s-monitoring extraObjects, identical in GitOps and bootstrap) keeps only
    loki_discarded_samples_total, and AuditLogLineDiscarded (warning) watches the audit stream's
    retention_hours (the stream's 90d period, Loki's metric has no stream label);
  - PrometheusRule group audit-evidence carries AuditLogBodyDropped (warning) and AuditLogIngestStalled
    (critical, for 5m) with the exact expressions measured against live alloy-logs metrics;
  - D-1152-SHIP-ALERT: LogShippingDropped (warning) watches what Alloy's loki.write gave up on, a 401 included;
  - D-1160-LOSS: AuditLogLinesLost (apiserver events minus lines read, both 30s alignments, 10m or 20m, for 2m),
    AuditLogWriteFailed and AuditLogLossUnobservable with their exact expressions; D-1160-SCRAPE-GUARD (no LinesLost
    without a read sample in 2m) is checked by replaying a kind trial, not on a cluster;
  - the PodMonitor alloy-logs (k8s-monitoring extraObjects) is identical in GitOps and bootstrap, selects
    the alloy-logs pod, scrapes http-metrics and keeps only the two audit-component series and Alloy's write drops;
  - promtool behaviour cases run when promtool is installed (CI has none, the pins above cover it).
"""
import copy
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from hang_timeout import HANG_TIMEOUT

LOKI = "gitops/charts/narwhal-apps/templates/loki.yaml"
K8SMON = "gitops/charts/narwhal-apps/templates/k8s-monitoring.yaml"
MON_SH = "scripts/cluster/08-2-monitoring.sh"
ALERTS = "gitops/resources/prometheus-alerts.yaml"
REG = "scripts/test/regression-check-kakao.sh"
FILES = {"loki": LOKI, "k8smon": K8SMON, "sh": MON_SH, "alerts": ALERTS, "reg": REG}

AUDIT_SELECTOR = '{job="kube-apiserver-audit"}'
GLOBAL_PERIOD = "720h"
AUDIT_PERIOD = "2160h"
MARKER_PREFIX = "__markers__/"  # D-357-LOKI-MARKERS: GitOps only; bootstrap markers sit on the persistent PVC
PROC = 'component_id="loki.process.kube_apiserver_audit"'
SRC = 'component_id="loki.source.file.kube_apiserver_audit"'
BODY_EXPR = (
    f'sum by (pod) (increase(loki_process_dropped_lines_total{{{PROC},reason="audit_body"}}[15m])) > 0 '
    f'or sum by (pod) ( loki_process_dropped_lines_total{{{PROC},reason="audit_body"}} '
    f'unless present_over_time(loki_process_dropped_lines_total{{{PROC},reason="audit_body"}}[5m] offset 15m) ) > 0'
)
STALL_EXPR = (
    f'sum by (pod) (rate(loki_source_file_read_lines_total{{{SRC}}}[15m])) == 0 '
    f'or absent(loki_source_file_read_lines_total{{{SRC}}})'
)
# D-1155-RATE-LIMIT: rate limits are counted per attempt and Alloy retries them, so they are not alerted.
DISCARD = f'loki_discarded_samples_total{{retention_hours="{AUDIT_PERIOD[:-1]}",reason!~"rate_limited|per_stream_rate_limit"}}'
DISCARD_EXPR = (
    f'sum by (reason) (increase({DISCARD}[15m])) > 0 '
    f'or sum by (reason) ( {DISCARD} unless present_over_time({DISCARD}[5m] offset 15m) ) > 0'
)
# D-1152-SHIP-ALERT: what Alloy gave up on (401 included), first sample too.
SHIP = 'loki_write_dropped_entries_total{component_id="loki.write.loki"}'
SHIP_EXPR = (
    f'sum by (pod, reason) (increase({SHIP}[15m])) > 0 '
    f'or sum by (pod, reason) ( {SHIP} unless present_over_time({SHIP}[5m] offset 15m) ) > 0'
)
# D-1160-LOSS: apiserver events against lines read, once with each side 30s earlier, over 10m and over 20m.
EVENTS = 'apiserver_audit_event_total{job="apiserver"}'
AUDIT_ERR = 'apiserver_audit_error_total{job="apiserver"}'
READ = f'loki_source_file_read_lines_total{{{SRC}}}'


def read_sum(window: str, off: str, first_off: str) -> str:
    return (
        f'( sum(increase({READ}[{window}]{off})) + ( sum( min_over_time({READ}[{window}]{off}) '
        f'unless present_over_time({READ}[1h] offset {first_off}) ) or vector(0) ) )'
    )


def loss_branch(window: str, shifted: str) -> str:
    return (
        f'label_replace( ( sum(increase({EVENTS}[{window}] offset 30s)) - {read_sum(window, "", window)} ) > 100 '
        f'and ( sum(increase({EVENTS}[{window}])) - {read_sum(window, " offset 30s", shifted)} ) > 100 '
        f'and on() present_over_time({READ}[2m]), '
        f'"window", "{window}", "", "")'
    )


LOSS_EXPR = f'{loss_branch("10m", "10m30s")} or {loss_branch("20m", "20m30s")}'
WRITE_EXPR = (
    f'sum by (instance, plugin) (increase({AUDIT_ERR}[15m])) > 0 '
    f'or sum by (instance, plugin) ( {AUDIT_ERR} unless present_over_time({AUDIT_ERR}[5m] offset 15m) ) > 0'
)
BLIND_EXPR = f'absent({EVENTS}) or up{{job="apiserver"}} unless on (instance) {EVENTS}'
RULES = (
    ("AuditLogBodyDropped", BODY_EXPR, "warning", None),
    ("AuditLogIngestStalled", STALL_EXPR, "critical", "5m"),
    ("AuditLogLinesLost", LOSS_EXPR, "warning", "2m"),
    ("AuditLogWriteFailed", WRITE_EXPR, "critical", None),
    ("AuditLogLossUnobservable", BLIND_EXPR, "warning", "10m"),
    ("AuditLogLineDiscarded", DISCARD_EXPR, "warning", None),
    ("LogShippingDropped", SHIP_EXPR, "warning", None),
)
RELABEL_REGEX = (
    r"loki_source_file_read_lines_total;loki\.source\.file\.kube_apiserver_audit"
    r"|loki_process_dropped_lines_total;loki\.process\.kube_apiserver_audit"
    r"|loki_write_dropped_entries_total;loki\.write\.loki"
)


def hours(v) -> int:
    m = re.fullmatch(r"(\d+)h", str(v))
    return int(m.group(1)) if m else -1


def gitops_loki(text: str) -> dict:
    return yaml.safe_load(text)["spec"]["source"]["helm"]["valuesObject"]


def boot_values(text: str, tag: str) -> dict:
    m = re.search(rf"cat <<'{tag}' > /tmp/[a-z0-9-]+-values\.yaml\n(.*?)\n{tag}\n", text, re.S)
    return yaml.safe_load(m.group(1)) if m else {}


def check_loki(vals: dict, label: str, store: str, markers: str | None, errors: list[str]) -> tuple:
    loki = vals.get("loki") or {}
    lim = loki.get("limits_config") or {}
    comp = loki.get("compactor") or {}
    if comp.get("retention_enabled") is not True:
        errors.append(f"{label}: loki.compactor.retention_enabled must be true")
    if comp.get("delete_request_store") != store:
        errors.append(f"{label}: loki.compactor.delete_request_store must be {store}")
    if markers is not None and comp.get("deletion_marker_object_store_prefix") != markers:
        errors.append(f"{label}: loki.compactor.deletion_marker_object_store_prefix must be {markers} (delete markers must survive an emptyDir restart)")
    if lim.get("retention_period") != GLOBAL_PERIOD:
        errors.append(f"{label}: loki.limits_config.retention_period must be {GLOBAL_PERIOD}")
    streams = lim.get("retention_stream")
    if streams != [{"selector": AUDIT_SELECTOR, "priority": 1, "period": AUDIT_PERIOD}]:
        errors.append(f"{label}: retention_stream must be exactly one {AUDIT_SELECTOR} entry of {AUDIT_PERIOD} (priority 1), got {streams!r}")
    if not (0 < hours(lim.get("retention_period")) < hours(AUDIT_PERIOD)):
        errors.append(f"{label}: audit retention must be longer than the global retention_period")
    cfgs = (loki.get("schemaConfig") or {}).get("configs") or [{}]
    if not all((c.get("index") or {}).get("period") == "24h" for c in cfgs):
        errors.append(f"{label}: compactor retention needs a 24h TSDB index period in every schema config")
    return comp, lim


def check_podmonitor(objs: list, label: str, errors: list[str]) -> dict:
    mons = [o for o in objs or [] if isinstance(o, dict) and o.get("kind") == "PodMonitor" and (o.get("metadata") or {}).get("name") == "alloy-logs"]
    if len(mons) != 1:
        errors.append(f"{label}: extraObjects must hold exactly one PodMonitor alloy-logs")
        return {}
    pm = mons[0]
    if pm["metadata"].get("namespace") != "monitoring" or (pm["metadata"].get("labels") or {}).get("release") != "prometheus-stack":
        errors.append(f"{label}: PodMonitor alloy-logs must be in monitoring with label release=prometheus-stack (Prometheus podMonitorSelector)")
    spec = pm.get("spec") or {}
    if (spec.get("selector") or {}).get("matchLabels") != {"app.kubernetes.io/name": "alloy-logs", "app.kubernetes.io/instance": "k8s-monitoring-alloy-logs"}:
        errors.append(f"{label}: PodMonitor selector must match exactly the alloy-logs pod")
    if (spec.get("namespaceSelector") or {}).get("matchNames") != ["monitoring"]:
        errors.append(f"{label}: PodMonitor namespaceSelector must be monitoring only")
    eps = spec.get("podMetricsEndpoints") or []
    if len(eps) != 1 or eps[0].get("port") != "http-metrics" or eps[0].get("path") != "/metrics":
        errors.append(f"{label}: PodMonitor must scrape exactly http-metrics /metrics")
    else:
        rel = eps[0].get("metricRelabelings")
        if rel != [{"action": "keep", "sourceLabels": ["__name__", "component_id"], "regex": RELABEL_REGEX}]:
            errors.append(f"{label}: PodMonitor must keep only the two audit-component series and loki.write drops, got {rel!r}")
    return pm


def check_loki_podmonitor(objs: list, label: str, errors: list[str]) -> dict:
    mons = [o for o in objs or [] if isinstance(o, dict) and o.get("kind") == "PodMonitor" and (o.get("metadata") or {}).get("name") == "loki"]
    if len(mons) != 1:
        errors.append(f"{label}: extraObjects must hold exactly one PodMonitor loki")
        return {}
    pm = mons[0]
    if pm["metadata"].get("namespace") != "monitoring" or (pm["metadata"].get("labels") or {}).get("release") != "prometheus-stack":
        errors.append(f"{label}: PodMonitor loki must be in monitoring with label release=prometheus-stack")
    spec = pm.get("spec") or {}
    if (spec.get("selector") or {}).get("matchLabels") != {"app.kubernetes.io/name": "loki", "app.kubernetes.io/instance": "loki", "app.kubernetes.io/component": "single-binary"}:
        errors.append(f"{label}: PodMonitor loki selector must match exactly the single-binary pod")
    if (spec.get("namespaceSelector") or {}).get("matchNames") != ["monitoring"]:
        errors.append(f"{label}: PodMonitor loki namespaceSelector must be monitoring only")
    eps = spec.get("podMetricsEndpoints") or []
    keep = [{"action": "keep", "sourceLabels": ["__name__"], "regex": "loki_discarded_samples_total"}]
    if len(eps) != 1 or eps[0].get("port") != "http-metrics" or eps[0].get("path") != "/metrics" or eps[0].get("metricRelabelings") != keep:
        errors.append(f"{label}: PodMonitor loki must scrape http-metrics /metrics and keep only loki_discarded_samples_total")
    return pm


def check_alerts(text: str, errors: list[str]) -> dict:
    doc = yaml.safe_load(text)
    groups = [g for g in doc["spec"]["groups"] if g["name"] == "audit-evidence"]
    if len(groups) != 1:
        errors.append("prometheus-alerts.yaml: exactly one audit-evidence group required")
        return doc["spec"]
    if doc["metadata"].get("namespace") != "monitoring" or (doc["metadata"].get("labels") or {}).get("release") != "prometheus-stack":
        errors.append("prometheus-alerts.yaml: the PrometheusRule must be in monitoring with label release=prometheus-stack")
    if set(groups[0]) != {"name", "rules"}:
        errors.append(f"audit-evidence group must set only name and rules (no interval, limit, query_offset, labels), got {sorted(groups[0])}")
    names = [r.get("alert") for r in groups[0]["rules"]]
    if names != [n for n, *_ in RULES]:
        errors.append(f"audit-evidence must hold exactly {[n for n, *_ in RULES]} in this order, got {names}")
        return doc["spec"]
    rules = {r["alert"]: r for r in groups[0]["rules"]}
    for name, expr, sev, for_ in RULES:
        r = rules[name]
        if " ".join(r["expr"].split()) != expr:
            errors.append(f"{name}: expr drifted from the pinned predicate: {' '.join(r['expr'].split())}")
        if r["labels"] != {"severity": sev}:
            errors.append(f"{name}: labels must be exactly severity={sev}")
        if set(r) - {"for"} != {"alert", "expr", "labels", "annotations"}:
            errors.append(f"{name}: unexpected rule keys {sorted(r)}")
        if r.get("for") != for_:
            errors.append(f"{name}: for must be {for_}")
    return doc["spec"]


def check(t: dict[str, str]) -> list[str]:
    errors: list[str] = []
    try:
        check_loki(gitops_loki(t["loki"]), "gitops loki", "s3", MARKER_PREFIX, errors)
        check_loki(boot_values(t["sh"], "LOKIVALUES"), "bootstrap loki", "filesystem", None, errors)
        g = gitops_loki(t["loki"])["loki"]["limits_config"]
        b = boot_values(t["sh"], "LOKIVALUES")["loki"]["limits_config"]
        if g != b:
            errors.append("GitOps and bootstrap limits_config must be identical")
    except (KeyError, TypeError, AttributeError) as e:
        errors.append(f"loki values unreadable: {e!r}")
    try:
        gm = check_podmonitor(gitops_loki(t["k8smon"]).get("extraObjects"), "gitops k8s-monitoring", errors)
        bm = check_podmonitor(boot_values(t["sh"], "K8SMONVALUES").get("extraObjects"), "bootstrap k8s-monitoring", errors)
        if gm != bm:
            errors.append("PodMonitor alloy-logs differs between GitOps and bootstrap")
    except (KeyError, TypeError, AttributeError) as e:
        errors.append(f"k8s-monitoring values unreadable: {e!r}")
    try:
        gl = check_loki_podmonitor(gitops_loki(t["k8smon"]).get("extraObjects"), "gitops k8s-monitoring", errors)
        bl = check_loki_podmonitor(boot_values(t["sh"], "K8SMONVALUES").get("extraObjects"), "bootstrap k8s-monitoring", errors)
        if gl != bl:
            errors.append("PodMonitor loki differs between GitOps and bootstrap")
    except (KeyError, TypeError, AttributeError) as e:
        errors.append(f"loki extraObjects unreadable: {e!r}")
    try:
        check_alerts(t["alerts"], errors)
    except (KeyError, TypeError, AttributeError, yaml.YAMLError) as e:
        errors.append(f"prometheus-alerts.yaml unreadable: {e!r}")
    if "check R458 " not in t["reg"] or "check-audit-retention-alerts.py --mutation-verify" not in t["reg"]:
        errors.append("regression-check-kakao.sh must register R458 with check-audit-retention-alerts.py --mutation-verify")
    return errors


def loss_cases() -> list:
    """D-1160-LOSS cases. 30s samples (sample 40 = 20m); 300 per sample = 10 events/s.

    Both sides share sample times here, so a scrape age difference is imitated by shifting the read values.
    """
    events = lambda v, i="a": (f'apiserver_audit_event_total{{job="apiserver",instance="{i}:6443"}}', v)
    up = lambda v, i="a": (f'up{{job="apiserver",instance="{i}:6443"}}', v)
    read = lambda v, p="a": (f'loki_source_file_read_lines_total{{pod="{p}",component_id="loki.source.file.kube_apiserver_audit"}}', v)
    err = lambda v: ('apiserver_audit_error_total{job="apiserver",instance="a:6443",plugin="log"}', v)
    steady = "0+300x80"
    lost, blind, failed, stalled = "AuditLogLinesLost", "AuditLogLossUnobservable", "AuditLogWriteFailed", "AuditLogIngestStalled"
    warn = {"exp_labels": {"severity": "warning"}}
    w10 = {"exp_labels": {"severity": "warning", "window": "10m"}}
    w20 = {"exp_labels": {"severity": "warning", "window": "20m"}}
    both = [w10, w20]

    def counter(rate, lost=lambda i: 0, n=140):
        out, total = [], 0
        for i in range(n + 1):
            out.append(str(total))
            total += rate(i) - lost(i)
        return out

    def at(sample, count):
        return lambda i: count if i == sample else 0

    def gaps(values, bad):
        return " ".join("stale" if bad(i) else v for i, v in enumerate(values))

    def pair(rate, lost=lambda i: 0, bad=lambda i: False):
        return [events(" ".join(counter(rate))), read(gaps(counter(rate, lost), bad))]

    onoff = lambda i: 600 if (i // 20) % 2 == 0 else 0
    base = lambda i: 300
    quiet = lambda *times: [(t, lost, []) for t in times]
    blind_at = lambda **kw: {"exp_labels": {"severity": "warning", "job": "apiserver", **kw}}
    write_at = {"exp_labels": {"severity": "critical", "instance": "a:6443", "plugin": "log"}}
    return [
        ("loss: normal traffic", [events(steady), up("1+0x80"), read(steady), err("0+0x80")],
         quiet("5m", "20m", "35m") + [("20m", blind, []), ("20m", failed, [])]),
        ("loss: burst of 200 events, 40 read", [events("0+300x39 12200+300x40"), read("0+300x39 12040+300x40")],
         quiet("21m") + [("25m", lost, both), ("29m", lost, both), ("35m", lost, [w20])] + quiet("42m")),
        ("loss: small steady loss above the threshold", [events(steady), read("0+294x80")], [("25m", lost, both)]),
        ("loss: smaller steady loss is seen by the 20m window only", [events(steady), read("0+296x80")], [("35m", lost, [w20])]),
        ("loss: steady loss below the threshold of both windows stays undetected", [events(steady), read("0+298x80")], quiet("25m", "35m")),
        ("loss: rate step up, read side scraped later", [events("0+300x39 14700+3000x40"), read("0+300x39 13200+3000x40")],
         quiet("23m", "26m", "29m", "33m", "39m")),
        ("loss: rate step down, read side scraped earlier", [events("0+3000x39 117300+300x40"), read("1500+3000x38 117150 117450+300x40")],
         quiet("23m", "26m", "29m", "33m")),
        ("loss: apiserver restart resets its counter", [events("0+300x39 100+300x40"), read(steady)], quiet("23m", "28m")),
        ("loss: alloy restart in the same pod misses a few lines", [events(steady), read("0+300x39 250+300x40")], quiet("23m", "28m")),
        ("loss: alloy pod recreated, first sample counted", [events(steady), read("0+300x39 stale"), read("_x40 250+300x40", "b")],
         quiet("23m", "28m")),
        # increase() extrapolates a new series toward zero by half a sample at most; this first sample is far above that
        ("loss: alloy pod recreated, large first sample", [events("0+300x39 13700+300x40"), read("0+300x39 stale"), read("_x40 2000+300x40", "b")],
         quiet("23m", "28m")),
        ("loss: alloy pod recreated and lines skipped", [events(steady), read("0+300x39 stale"), read("_x43 100+300x37", "b")],
         [("26m", lost, both)]),
        ("loss: two control planes, normal", [events("0+150x80"), events("0+150x80", "b"), up("1+0x80"), up("1+0x80", "b"),
                                              read("0+150x80"), read("0+150x80", "b")], quiet("20m", "35m") + [("20m", blind, [])]),
        ("loss: two control planes, one loses a burst", [events("0+150x80"), events("0+150x39 6200+150x40", "b"),
                                                         read("0+150x80"), read("0+150x39 6040+150x40", "b")], [("25m", lost, both)]),
        ("loss: one minute backlog that catches up", [events(steady), read("0+300x39 11700 11700 12600+300x38")],
         quiet("21m", "22m", "23m", "25m", "31m")),
        ("loss: five minute backlog fires, then clears", [events(steady), read("0+300x39 11700x9 15000+300x30")],
         [("24m", lost, both)] + quiet("29m", "33m", "39m")),
        ("loss: 160 lost while the rate rises 1.2/s", pair(lambda i: 300 + (200 if i == 40 else 0) + (36 if i >= 40 else 0), at(40, 160)),
         [("25m", lost, both)]),
        ("loss: 1200 lost while the rate rises 20/s", pair(lambda i: 300 + (2000 if i == 40 else 0) + (600 if i >= 40 else 0), at(40, 1200)),
         [("25m", lost, both)]),
        # known gap: a lasting rate change at the loss hides up to 100 + 30 * change (same sample times, age difference 0)
        ("loss: KNOWN GAP, 500 lost while the rate rises 20/s for good",
         pair(lambda i: 300 + (700 if i == 40 else 0) + (600 if i >= 40 else 0), at(40, 500)), quiet("23m", "27m", "33m", "39m", "45m")),
        ("loss: 160 lost under a load that ends after 9 minutes, 20m window",
         pair(lambda i: 300 + (200 if i == 40 else 0) + (600 if 40 <= i < 58 else 0), at(40, 160)), [("34m", lost, [w20])]),
        ("loss: 500 per 10m lost while a 20/s load is on and off every 10m",
         pair(lambda i: 300 + onoff(i), lambda i: 25 if i >= 60 else 0), [("45m", lost, [w20]), ("55m", lost, [w20])]),
        ("loss: one failed alloy scrape every 3m does not hide a burst",
         pair(lambda i: 300 + (5000 if i == 80 else 0), at(80, 5000), lambda i: i % 6 == 1),
         [("45m", lost, both), ("48m", lost, both)]),
        ("loss: one failed alloy scrape before a burst", pair(lambda i: 300 + (5000 if i == 80 else 0), at(80, 5000), lambda i: i == 60),
         [("43m", lost, both), ("46m", lost, both)]),
        ("loss: no loss, failed alloy scrapes", pair(base, bad=lambda i: i % 4 == 1 or 80 <= i < 86), quiet("25m", "43m", "46m", "55m")),
        ("loss: new alloy pod whose container restarts, nothing lost",
         [events(steady), read("0+300x39 stale"), read("_x40 300+300x11 300+300x28", "b")], quiet("23m", "28m", "33m", "38m")),
        # known gap: min_over_time takes the smaller sample after the restart, so a much larger first sample is lost
        ("loss: KNOWN GAP, new alloy pod with a burst in its first sample, then a restart, false alarm",
         [events("0+300x39 13700+300x40"), read("0+300x39 stale"), read("_x40 2000+300x11 300+300x28", "b")], [("33m", lost, [w20])]),
        ("loss: alloy scrapes fail for 2m, no false alarm later", pair(base, bad=lambda i: 80 <= i < 84),
         quiet("51m", "52m", "53m", "61m", "62m", "63m")),
        # known gap: increase() does not see across a scrape gap at the start of its window
        ("loss: KNOWN GAP, alloy scrapes fail for 3m, false alarm one window later", pair(base, bad=lambda i: 80 <= i < 86),
         [("52m", lost, [w10])]),
        # D-1160-SCRAPE-GUARD, from the 2026-12-24 kind trial (6m scrape block fired while nothing was lost)
        ("loss: no alarm while alloy scrapes are blocked", pair(base, bad=lambda i: 80 <= i < 92), quiet("42m", "43m", "44m", "45m", "46m")),
        ("loss: no alarm while scrapes are blocked at 100 events/s", pair(lambda i: 3000, bad=lambda i: 80 <= i < 92),
         quiet("42m", "43m", "44m", "45m", "46m")),
        ("loss: one of two alloy-logs pods not scraped is still reported",
         [events("0+150x80"), events("0+150x80", "b"), read("0+150x80"), read("0+150x39 stale", "b")], [("25m", lost, both)]),
        # KNOWN GAP, shaped like the trial's API server restart (150s without samples, counter reset): the events between
        # the last scrape and the shutdown are never counted, so a loss close to the restart is cancelled by them
        ("loss: KNOWN GAP, 500 lost 3 minutes after an apiserver restart",
         [events("0+360x40 stale _x3 900+360x3 2840+360x80"), read(" ".join(counter(lambda i: 360 + (500 if i == 48 else 0), at(48, 500))))],
         quiet("27m", "28m", "30m", "33m", "35m", "40m")),
        ("loss: control for the restart gap, the same 500 lost without a restart",
         pair(lambda i: 360 + (500 if i == 48 else 0), at(48, 500)), [("28m", lost, both)]),
        ("loss: read series absent is the stall alert's case", [events(steady), up("1+0x80")],
         quiet("25m") + [("25m", stalled, [{"exp_labels": {"severity": "critical", "component_id": "loki.source.file.kube_apiserver_audit"}}])]),
        ("loss: audit metric absent", [up("1+0x80"), read(steady)],
         quiet("25m") + [("9m", blind, []), ("15m", blind, [blind_at(), blind_at(instance="a:6443")])]),
        ("loss: one of two apiservers not scraped", [events(steady), up("1+0x80"), up("0+0x80", "b"), read(steady)],
         [("15m", blind, [blind_at(instance="b:6443")])]),
        ("loss: first write error creates the series", [events(steady), err("_x40 1+0x40")],
         [("19m", failed, []), ("21m", failed, [write_at]), ("38m", failed, [])]),
        ("loss: write errors grow", [events(steady), err("0+1x80")], [("30m", failed, [write_at])]),
        ("loss: an old write error and one failed apiserver scrape", [events(steady), err("0x9 1x70 stale 1x40")],
         [("45m", failed, []), ("55m", failed, []), ("58m", failed, [])]),
    ]


def restart_cases() -> list:
    """D-1160-FIRST-SAMPLE cases for the four first-sample rules; 30s samples (sample 60 = 30m)."""
    rules = (
        ("AuditLogWriteFailed", 'apiserver_audit_error_total{job="apiserver",instance="a:6443",plugin="log"}',
         {"severity": "critical", "instance": "a:6443", "plugin": "log"}),
        ("AuditLogBodyDropped", 'loki_process_dropped_lines_total{pod="a",component_id="loki.process.kube_apiserver_audit",reason="audit_body"}',
         {"severity": "warning", "pod": "a"}),
        ("AuditLogLineDiscarded", 'loki_discarded_samples_total{reason="line_too_long",retention_hours="2160",tenant="fake"}',
         {"severity": "warning", "reason": "line_too_long"}),
        ("LogShippingDropped", 'loki_write_dropped_entries_total{pod="a",component_id="loki.write.loki",host="loki:3100",reason="ingester_error"}',
         {"severity": "warning", "pod": "a", "reason": "ingester_error"}),
    )
    out = []
    for alert, series, labels in rules:
        fires = [{"exp_labels": labels}]
        for label, values, checks in (
            ("new event 16m after a restart", "3x59 stale _x31 1x90", [("55m", fires)]),
            ("new event 30m after a restart", "3x59 stale _x59 1x90", [("62m", fires)]),
            ("new event 8m after a restart", "3x59 stale _x15 1x90", [("40m", fires)]),
            ("new event 80m after a restart", "3x59 stale _x159 1x60", [("112m", fires)]),
            ("events only before the first scrape", "_x60 40x60", [("31m", fires)]),
            ("two failed scrapes of an old counter", "3x79 stale stale 3x60", [("45m", []), ("56m", []), ("58m", [])]),
            ("KNOWN GAP, same value again 2m after a restart", "1x59 stale _x3 1x90", [("33m", []), ("40m", []), ("52m", [])]),
            ("KNOWN GAP, old counter after an 8m data gap, false alarm", "3x79 _x16 3x90", [("61m", fires)]),
        ):
            out.append((f"restart: {alert}: {label}", [(series, values)], [(at, alert, exp) for at, exp in checks]))
    return out


def behavior(text: str) -> None:
    """promtool cases: body drop (incl. first-appearing series), stall, absent, other reasons/components ignored."""
    if not shutil.which("promtool"):
        print("SKIP: promtool unavailable; R458 behaviour cases not run")
        return
    spec = yaml.safe_load(text)["spec"]
    rules = [{"name": "audit-evidence", "rules": [{k: v for k, v in r.items() if k != "annotations"}
             for g in spec["groups"] if g["name"] == "audit-evidence" for r in g["rules"]]}]
    drop = 'loki_process_dropped_lines_total{pod="a",component_id="loki.process.kube_apiserver_audit",reason="%s"}'
    read = 'loki_source_file_read_lines_total{pod="a",component_id="%s",path="/var/log/kubernetes/audit/audit.log"}'
    sev = lambda s, **kw: {"exp_labels": {"severity": s, **kw}}
    cases = [
        ("steady lease noise only", [(drop % "audit_lease_noise", "0+10x40"), (read % "loki.source.file.kube_apiserver_audit", "0+100x40")],
         [("30m", "AuditLogBodyDropped", []), ("30m", "AuditLogIngestStalled", [])]),
        ("body drop grows", [(drop % "audit_body", "0+1x40"), (read % "loki.source.file.kube_apiserver_audit", "0+100x40")],
         [("30m", "AuditLogBodyDropped", [sev("warning", pod="a")])]),
        ("body drop series appears mid-run (first burst)", [(drop % "audit_body", "_x20 5+0x20"), (read % "loki.source.file.kube_apiserver_audit", "0+100x40")],
         [("25m", "AuditLogBodyDropped", [sev("warning", pod="a")]), ("38m", "AuditLogBodyDropped", [])]),
        ("stale body counter does not keep firing", [(drop % "audit_body", "5+0x60"), (read % "loki.source.file.kube_apiserver_audit", "0+100x60")],
         [("50m", "AuditLogBodyDropped", [])]),
        ("audit file stops growing", [(read % "loki.source.file.kube_apiserver_audit", "0+100x10 1000+0x50")],
         [("19m", "AuditLogIngestStalled", []), ("40m", "AuditLogIngestStalled", [sev("critical", pod="a")])]),
        ("only pod logs read, audit series absent", [(read % "loki.source.file.pod_logs", "0+100x60")],
         [("25m", "AuditLogIngestStalled", [sev("critical", component_id="loki.source.file.kube_apiserver_audit")])]),
    ]
    lost = 'loki_discarded_samples_total{reason="%s",retention_hours="%s",tenant="fake"}'
    ok_read = (read % "loki.source.file.kube_apiserver_audit", "0+100x60")
    cases += [
        ("loki refuses an audit line", [(lost % ("line_too_long", "2160"), "0+0x20 1+0x40"), ok_read],
         [("9m", "AuditLogLineDiscarded", []), ("20m", "AuditLogLineDiscarded", [sev("warning", reason="line_too_long")]),
          ("29m", "AuditLogLineDiscarded", [])]),
        ("first refused audit line creates the series", [(lost % ("line_too_long", "2160"), "_x20 1+0x20"), ok_read],
         [("20m", "AuditLogLineDiscarded", [sev("warning", reason="line_too_long")])]),
        ("a retried rate limit is not a lost line", [(lost % ("rate_limited", "2160"), "0+5x60"), (lost % ("per_stream_rate_limit", "2160"), "0+5x60"), ok_read],
         [("20m", "AuditLogLineDiscarded", [])]),
        ("another stream's refused lines are ignored", [(lost % ("line_too_long", "720"), "0+5x60"), ok_read],
         [("30m", "AuditLogLineDiscarded", [])]),
    ]
    ship = 'loki_write_dropped_entries_total{pod="%s",component_id="%s",host="loki:3100",reason="%s"}'
    # Alloy creates every reason at 0 when it starts; a 401 is ingester_error
    cases += [
        ("alloy drops nothing", [(ship % ("a", "loki.write.loki", "ingester_error"), "0+0x60"), ok_read], [("20m", "LogShippingDropped", [])]),
        ("a push without a tenant is dropped by one pod", [(ship % ("a", "loki.write.loki", "ingester_error"), "0+0x20 3+3x40"),
                                                         (ship % ("b", "loki.write.loki", "ingester_error"), "0+0x60"), ok_read],
         [("9m", "LogShippingDropped", []), ("12m", "LogShippingDropped", [sev("warning", pod="a", reason="ingester_error")])]),
        ("a drop after the last rate limit retry", [(ship % ("a", "loki.write.loki", "rate_limited"), "0+0x20 1+0x40"), ok_read],
         [("12m", "LogShippingDropped", [sev("warning", pod="a", reason="rate_limited")]), ("29m", "LogShippingDropped", [])]),
        ("another loki.write component is ignored", [(ship % ("a", "loki.write.other", "ingester_error"), "0+3x60"), ok_read],
         [("20m", "LogShippingDropped", [])]),
    ]
    # one failed scrape must not make an old counter look new (present_over_time)
    cases += [
        ("an old body drop and one failed scrape", [(drop % "audit_body", "5x79 stale 5x40"), (read % "loki.source.file.kube_apiserver_audit", "0+100x120")],
         [("45m", "AuditLogBodyDropped", []), ("55m", "AuditLogBodyDropped", [])]),
    ]
    cases += [
        ("an old refused line and one failed scrape", [(lost % ("line_too_long", "2160"), "1x79 stale 1x40"), (read % "loki.source.file.kube_apiserver_audit", "0+100x120")],
         [("45m", "AuditLogLineDiscarded", []), ("55m", "AuditLogLineDiscarded", [])]),
    ]
    tests = []
    for name, series, checks in cases + restart_cases() + loss_cases():
        tests.append({
            "interval": "30s" if name.startswith("restart") or any(a not in ("AuditLogBodyDropped", "AuditLogIngestStalled") for _, a, _ in checks) else "1m",
            "input_series": [{"series": s, "values": v} for s, v in series],
            "alert_rule_test": [{"eval_time": et, "alertname": an, "exp_alerts": exp} for et, an, exp in checks],
        })
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "rules.yaml").write_text(yaml.safe_dump({"groups": rules}))
        (Path(d) / "tests.yaml").write_text(yaml.safe_dump({"rule_files": ["rules.yaml"], "evaluation_interval": "30s", "tests": tests}))
        r = subprocess.run(["promtool", "test", "rules", "tests.yaml"], cwd=d, capture_output=True, text=True, timeout=HANG_TIMEOUT)
    if r.returncode != 0:
        print(r.stdout + r.stderr, file=sys.stderr)
        raise SystemExit("FAIL: R458 promtool behaviour cases")
    print(f"promtool: {len(tests)} R458 behaviour cases passed")


MUTATIONS: list[tuple[str, str, str, str]] = [
    ("gitops retention disabled", "loki", "retention_enabled: true", "retention_enabled: false"),
    ("gitops delete_request_store removed", "loki", "            delete_request_store: s3\n", ""),
    ("gitops delete_request_store wrong backend", "loki", "delete_request_store: s3", "delete_request_store: filesystem"),
    ("gitops delete markers back on emptyDir", "loki", "            deletion_marker_object_store_prefix: __markers__/\n", ""),
    ("gitops marker prefix without trailing slash", "loki", "deletion_marker_object_store_prefix: __markers__/", "deletion_marker_object_store_prefix: __markers__"),
    ("gitops global period unlimited", "loki", "retention_period: 720h", "retention_period: 0s"),
    ("gitops global period raised", "loki", "retention_period: 720h", "retention_period: 8760h"),
    ("gitops audit period shortened", "loki", "period: 2160h", "period: 24h"),
    ("gitops audit period equals global", "loki", "period: 2160h", "period: 720h"),
    ("gitops audit selector widened", "loki", """selector: '{job="kube-apiserver-audit"}'""", """selector: '{job=~".+"}'"""),
    ("gitops audit selector narrowed to another job", "loki", """selector: '{job="kube-apiserver-audit"}'""", """selector: '{job="kube-apiserver-audit-x"}'"""),
    ("gitops stream rule removed", "loki", "            retention_stream:\n              - selector: '{job=\"kube-apiserver-audit\"}'\n                priority: 1\n                period: 2160h\n", ""),
    ("gitops index period raised", "loki", "period: 24h", "period: 168h"),
    ("bootstrap retention disabled", "sh", "retention_enabled: true", "retention_enabled: false"),
    ("bootstrap delete_request_store removed", "sh", "    delete_request_store: filesystem\n", ""),
    ("bootstrap delete_request_store wrong backend", "sh", "delete_request_store: filesystem", "delete_request_store: s3"),
    ("bootstrap global period drifts", "sh", "retention_period: 720h", "retention_period: 360h"),
    ("bootstrap audit period drifts", "sh", "period: 2160h", "period: 1440h"),
    ("bootstrap audit selector drifts", "sh", """selector: '{job="kube-apiserver-audit"}'""", """selector: '{job="audit"}'"""),
    ("body alert threshold raised", "alerts", "reason=\"audit_body\"}[15m])) > 0", "reason=\"audit_body\"}[15m])) > 5"),
    ("body alert reason changed", "alerts", "increase(loki_process_dropped_lines_total{component_id=\"loki.process.kube_apiserver_audit\",reason=\"audit_body\"}", "increase(loki_process_dropped_lines_total{component_id=\"loki.process.kube_apiserver_audit\",reason=\"audit_lease_noise\"}"),
    ("body alert first-burst branch removed", "alerts", "            or\n            sum by (pod) (\n              loki_process_dropped_lines_total", "            and\n            sum by (pod) (\n              loki_process_dropped_lines_total"),
    ("body alert severity raised", "alerts", "          labels:\n            severity: warning\n          annotations:\n            summary: \"감사 로그 본문", "          labels:\n            severity: critical\n          annotations:\n            summary: \"감사 로그 본문"),
    ("stall alert absent branch removed", "alerts", "            or\n            absent(loki_source_file_read_lines_total", "            and\n            absent(loki_source_file_read_lines_total"),
    ("stall alert reads the pod log component", "alerts", "rate(loki_source_file_read_lines_total{component_id=\"loki.source.file.kube_apiserver_audit\"}", "rate(loki_source_file_read_lines_total{component_id=\"loki.source.file.pod_logs\"}"),
    ("stall alert threshold loosened", "alerts", "[15m])) == 0", "[15m])) < 5"),
    ("stall alert for removed", "alerts", "          for: 5m\n          labels:\n            severity: critical\n          annotations:\n            summary: \"apiserver", "          labels:\n            severity: critical\n          annotations:\n            summary: \"apiserver"),
    ("stall alert downgraded", "alerts", "            severity: critical\n          annotations:\n            summary: \"apiserver", "            severity: warning\n          annotations:\n            summary: \"apiserver"),
    ("audit-evidence group renamed", "alerts", "- name: audit-evidence", "- name: audit-evidence-x"),
    ("gitops podmonitor release label removed", "k8smon", "                release: prometheus-stack\n", ""),
    ("gitops podmonitor selects every pod", "k8smon", "                  app.kubernetes.io/name: alloy-logs\n", "                  app.kubernetes.io/name: grafana\n"),
    ("gitops podmonitor wrong port", "k8smon", "                - port: http-metrics", "                - port: otlp-grpc"),
    ("gitops podmonitor keeps every series", "k8smon", "                  metricRelabelings:", "                  metricRelabelingsOff:"),
    ("gitops podmonitor relabel regex widened", "k8smon", "loki_source_file_read_lines_total;loki\\\\.source\\\\.file\\\\.kube_apiserver_audit", "loki_source_file_read_lines_total;.*"),
    ("bootstrap podmonitor removed", "sh", "  - apiVersion: monitoring.coreos.com/v1\n    kind: PodMonitor", "  - apiVersion: monitoring.coreos.com/v1\n    kind: ServiceMonitor"),
    ("parity-only: bootstrap podmonitor interval drifts", "sh", "          interval: 30s\n          metricRelabelings", "          interval: 60s\n          metricRelabelings"),
    ("discard alert watches the pod-log retention", "alerts", "increase(loki_discarded_samples_total{retention_hours=\"2160\",", "increase(loki_discarded_samples_total{retention_hours=\"720\","),
    ("discard alert narrowed to one reason", "alerts", "increase(loki_discarded_samples_total{retention_hours=\"2160\",reason!~\"rate_limited|per_stream_rate_limit\"}", "increase(loki_discarded_samples_total{retention_hours=\"2160\",reason=\"line_too_long\"}"),
    ("discard alert first-burst branch removed", "alerts", "            or\n            sum by (reason) (", "            and\n            sum by (reason) ("),
    ("discard alert fires on retried rate limits", "alerts", "increase(loki_discarded_samples_total{retention_hours=\"2160\",reason!~\"rate_limited|per_stream_rate_limit\"}", "increase(loki_discarded_samples_total{retention_hours=\"2160\"}"),
    ("alloy write drops no longer scraped", "k8smon", "|loki_write_dropped_entries_total;loki\\\\.write\\\\.loki", ""),
    ("discard alert removed", "alerts", "- alert: AuditLogLineDiscarded", "- alert: AuditLogLineDiscardedOff"),
    ("gitops loki not scraped", "k8smon", "              name: loki\n              namespace: monitoring", "              name: loki-x\n              namespace: monitoring"),
    ("gitops loki scrape drops the discard counter", "k8smon", "regex: loki_discarded_samples_total", "regex: loki_build_info"),
    ("bootstrap loki not scraped", "sh", "    kind: PodMonitor\n    metadata:\n      name: loki\n", "    kind: ServiceMonitor\n    metadata:\n      name: loki\n"),
    ("loss alert removed", "alerts", "- alert: AuditLogLinesLost", "- alert: AuditLogLinesLostOff"),
    ("loss alert threshold raised", "alerts", "              ) > 100\n              and", "              ) > 1000\n              and"),
    ("loss alert second alignment threshold raised", "alerts", "              ) > 100\n              and on()", "              ) > 1000\n              and on()"),
    ("loss alert: no read-sample guard", "alerts", "and on() present_over_time(", "or on() present_over_time("),
    ("loss alert: guard resets on every failed scrape", "alerts", "kube_apiserver_audit\"}[2m]),", "kube_apiserver_audit\"}[30s]),"),
    ("loss alert: guard too long to stop an alarm during a scrape block", "alerts", "kube_apiserver_audit\"}[2m]),", "kube_apiserver_audit\"}[20m]),"),
    ("loss alert loses the second alignment", "alerts", "              ) > 100\n              and", "              ) > 100\n              or"),
    ("loss alert events no longer shifted", "alerts", "[10m] offset 30s))", "[10m]))"),
    ("loss alert shift widened back to 1m", "alerts", "[10m] offset 30s))", "[10m] offset 1m))"),
    ("loss alert window widened", "alerts", "sum(increase(apiserver_audit_event_total{job=\"apiserver\"}[10m]))", "sum(increase(apiserver_audit_event_total{job=\"apiserver\"}[1h]))"),
    ("loss alert 20m window dropped", "alerts", "\"window\", \"10m\", \"\", \"\")\n            or\n", "\"window\", \"10m\", \"\", \"\")\n            and\n"),
    ("loss alert windows share one for timer", "alerts", "\"window\", \"20m\", \"\", \"\")", "\"window\", \"10m\", \"\", \"\")"),
    ("loss alert drops the new-pod first sample", "alerts", "unless present_over_time(loki", "and present_over_time(loki"),
    ("loss alert: one failed scrape makes a series new", "alerts", "[1h] offset 10m)\n", "[1m] offset 10m)\n"),
    ("loss alert: a restarted new pod loses its first life", "alerts", "min_over_time(loki", "last_over_time(loki"),
    ("loss alert: no first samples empties the expression", "alerts", ") or vector(0)\n", ")\n"),
    ("loss alert for lengthened", "alerts", "          for: 2m\n", "          for: 30m\n"),
    ("loss alert downgraded", "alerts", "            severity: warning\n          annotations:\n            summary: \"감사 이벤트를", "            severity: info\n          annotations:\n            summary: \"감사 이벤트를"),
    ("write error first-sample branch removed", "alerts", "            or\n            sum by (instance, plugin) (", "            and\n            sum by (instance, plugin) ("),
    ("write error threshold raised", "alerts", "audit_error_total{job=\"apiserver\"}[15m])) > 0", "audit_error_total{job=\"apiserver\"}[15m])) > 10"),
    ("write error downgraded", "alerts", "            severity: critical\n          annotations:\n            summary: \"apiserver 감사 이벤트", "            severity: info\n          annotations:\n            summary: \"apiserver 감사 이벤트"),
    ("unobservable absent branch removed", "alerts", "            absent(apiserver_audit_event_total{job=\"apiserver\"})\n            or", "            absent(apiserver_audit_event_total{job=\"apiserver\"})\n            and"),
    ("unobservable per-instance branch removed", "alerts", "unless on (instance) apiserver_audit_event_total", "and on (instance) apiserver_audit_event_total"),
    ("unobservable alert removed", "alerts", "- alert: AuditLogLossUnobservable", "- alert: AuditLogLossUnobservableOff"),
    ("write error: one failed scrape makes the counter new", "alerts", "present_over_time(apiserver_audit_error_total{job=\"apiserver\"}[5m] offset 15m)", "apiserver_audit_error_total{job=\"apiserver\"} offset 15m"),
    ("body drop: one failed scrape makes the counter new", "alerts", "reason=\"audit_body\"}[5m] offset 15m)", "reason=\"audit_body\"}[1m] offset 15m)"),
    ("discard: one failed scrape makes the counter new", "alerts", "per_stream_rate_limit\"}[5m] offset 15m)", "per_stream_rate_limit\"}[1m] offset 15m)"),
    ("write error: restart hidden by a long lookback", "alerts", "apiserver\"}[5m] offset 15m)", "apiserver\"}[1h] offset 15m)"),
    ("body drop: restart hidden by a long lookback", "alerts", "reason=\"audit_body\"}[5m] offset 15m)", "reason=\"audit_body\"}[1h] offset 15m)"),
    ("discard: restart hidden by a long lookback", "alerts", "per_stream_rate_limit\"}[5m] offset 15m)", "per_stream_rate_limit\"}[1h] offset 15m)"),
    ("group interval raised", "alerts", "    - name: audit-evidence\n      rules:", "    - name: audit-evidence\n      interval: 6h\n      rules:"),
    ("group limit", "alerts", "    - name: audit-evidence\n      rules:", "    - name: audit-evidence\n      limit: 1\n      rules:"),
    ("group query_offset", "alerts", "    - name: audit-evidence\n      rules:", "    - name: audit-evidence\n      query_offset: 1h\n      rules:"),
    ("group labels", "alerts", "    - name: audit-evidence\n      rules:", "    - name: audit-evidence\n      labels:\n        silenced: \"true\"\n      rules:"),
    ("extra alert label", "alerts", "            severity: warning\n          annotations:\n            summary: \"감사 이벤트를", "            severity: warning\n            silenced: \"true\"\n          annotations:\n            summary: \"감사 이벤트를"),
    ("rule object moved to another namespace", "alerts", "  namespace: monitoring\n  labels:\n    release: prometheus-stack", "  namespace: default\n  labels:\n    release: prometheus-stack"),
    ("duplicate rule name", "alerts", "        - alert: AuditLogLinesLost\n", "        - alert: AuditLogLinesLost\n          expr: vector(1)\n          labels:\n            severity: warning\n          annotations: {}\n        - alert: AuditLogLinesLost\n"),
    ("shipping alert removed", "alerts", "- alert: LogShippingDropped", "- alert: LogShippingDroppedOff"),
    ("shipping alert threshold raised", "alerts", "increase(loki_write_dropped_entries_total{component_id=\"loki.write.loki\"}[15m])) > 0", "increase(loki_write_dropped_entries_total{component_id=\"loki.write.loki\"}[15m])) > 100"),
    ("shipping alert first-burst branch removed", "alerts", "            or\n            sum by (pod, reason) (", "            and\n            sum by (pod, reason) ("),
    ("shipping alert excludes what a 401 counts as", "alerts", "increase(loki_write_dropped_entries_total{component_id=\"loki.write.loki\"}", "increase(loki_write_dropped_entries_total{component_id=\"loki.write.loki\",reason!=\"ingester_error\"}"),
    ("shipping alert: one failed scrape makes the counter new", "alerts", "loki.write.loki\"}[5m] offset 15m)", "loki.write.loki\"}[1m] offset 15m)"),
    ("not registered", "reg", "check-audit-retention-alerts.py --mutation-verify", "check-audit-retention-alerts.py"),
]
PARITY_ONLY = {"parity-only: bootstrap podmonitor interval drifts"}


def main() -> int:
    root = Path(__file__).resolve().parents[3]
    texts = {k: (root / p).read_text(encoding="utf-8") for k, p in FILES.items()}
    errors = check(texts)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    if "--mutation-verify" in sys.argv:
        for name, key, old, new in MUTATIONS:
            mutated = copy.deepcopy(texts)
            if mutated[key].count(old) < 1:
                print(f"FAIL: mutation target not found for {name}", file=sys.stderr)
                return 1
            start = mutated[key].index("- name: audit-evidence") if key == "alerts" else 0
            at = mutated[key].find(old, start)
            at = mutated[key].index(old) if at < 0 else at
            mutated[key] = mutated[key][:at] + new + mutated[key][at + len(old):]
            errs = check(mutated)
            if not errs:
                print(f"FAIL: mutation not rejected: {name}", file=sys.stderr)
                return 1
            if name in PARITY_ONLY and not all(" differs " in e for e in errs):
                print(f"FAIL: {name} must be caught only by the parity check, got {errs}", file=sys.stderr)
                return 1
        behavior(texts["alerts"])
        print(f"PASS: R458 audit retention and alerts pinned ({len(MUTATIONS)} mutations rejected)")
        return 0
    print("PASS: R458 audit retention and alerts pinned")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
