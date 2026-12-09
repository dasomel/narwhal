#!/usr/bin/env python3
"""R473: admission webhook failure / fail-open / latency alerts (narwhal#143, D-143-WEBHOOK-ALERTS, D-143-ERROR-TYPE,
D-143-FIRST-SAMPLE, D-143-LATENCY-BOUND).

Usage: check-admission-webhook-alerts.py [--mutation-verify]

Pins, in gitops/resources/prometheus-alerts.yaml, the group admission-webhooks, exactly:
  - AdmissionWebhookCallFailing (warning, for 5m): >= 3 apiserver_admission_webhook_rejection_count increases in 10m
    with error_type calling_webhook_error|apiserver_internal_error (the webhook was unreachable or timed out; a
    failurePolicy=Fail webhook blocks writes). Policy denials are error_type="no_error" and are not counted;
  - AdmissionWebhookUnavailable (critical, for 10m): those failures are over 50% of apiserver_admission_webhook_request_total
    and at least 3 in 5m;
  - AdmissionWebhookFailOpen (warning, no for): apiserver_admission_webhook_fail_open_count increased in 10m, plus the
    per-apiserver series that has no value before the 10m window or dropped below it (a counter series is created by
    its first increment, which increase() misses; a counter reset is a restart followed by a new fail-open). The
    reference is last_over_time([1h] offset 10m) per instance, so HA apiservers do not mask each other and a scrape
    gap or stale marker shorter than 1h does not make an existing series look new (no up{} guard: 14 samples are only
    7m at the real 30s scrape interval). The FailOpen promtool cases run at that 30s interval, the rest at 1m;
  - AdmissionWebhookLatencyHigh (warning, for 10m): p99 of admission_duration_seconds above 2.5s (the largest histogram
    bucket bound below the shortest 5s webhook timeout; 4s has no bucket) with a 0.02 req/s traffic guard (live Kyverno
    Fail webhooks run ~0.04-0.08 req/s);
  - only the five metric series that exist on Kubernetes 1.35 are used, every alert links
    docs/common/admission-webhook-continuity.md#7-admission-webhook-알림-대응, which holds a heading per alert, the
    R235 self-lock warning and the owner-approval-only emergency failurePolicy change;
  - R473 is registered, and promtool behaviour cases run when promtool is installed; --mutation-verify also runs a
    few semantic rule mutations (error_type regex, fail-open guards, latency bound, traffic guard) through promtool
    and requires the named case to fail. They print SKIP without promtool (CI has none, the static pins cover it).
"""
import copy
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ALERTS = "gitops/resources/prometheus-alerts.yaml"
REG = "scripts/test/regression-check-kakao.sh"
RB = "docs/common/admission-webhook-continuity.md"
FILES = {"alerts": ALERTS, "reg": REG, "rb": RB}

URL = "https://github.com/dasomel/narwhal/blob/main/" + RB + "#7-admission-webhook-알림-대응"
FAIL = 'apiserver_admission_webhook_rejection_count{error_type=~"calling_webhook_error|apiserver_internal_error"}'
REQ = "apiserver_admission_webhook_request_total"
OPEN = "apiserver_admission_webhook_fail_open_count"
DUR = "apiserver_admission_webhook_admission_duration_seconds"
LAST = f"last_over_time({OPEN}[1h] offset 10m)"
RULES = {
    "AdmissionWebhookCallFailing": (f"sum by (name, type) (increase({FAIL}[10m])) >= 3", "warning", "5m"),
    "AdmissionWebhookUnavailable": (f"sum by (name, type) (rate({FAIL}[5m])) / sum by (name, type) (rate({REQ}[5m])) > 0.5 "
                                    f"and sum by (name, type) (increase({FAIL}[5m])) >= 3", "critical", "10m"),
    "AdmissionWebhookFailOpen": (f"sum by (name, type) (increase({OPEN}[10m])) > 0 or sum by (name, type) ( "
                                 f"({OPEN} unless {LAST}) or ({OPEN} < {LAST}) )", "warning", None),
    "AdmissionWebhookLatencyHigh": (f"histogram_quantile(0.99, sum by (le, name, type) (rate({DUR}_bucket[5m]))) > 2.5 "
                                    f"and on (name, type) sum by (name, type) (rate({DUR}_count[5m])) > 0.02", "warning", "10m"),
}
ALLOWED_METRICS = {"apiserver_admission_webhook_rejection_count", REQ, OPEN, DUR + "_bucket", DUR + "_count"}
DESC_WORDS = {
    "AdmissionWebhookCallFailing": "failurePolicy=Fail",
    "AdmissionWebhookUnavailable": "failurePolicy=Fail",
    "AdmissionWebhookFailOpen": "failurePolicy=Ignore",
    "AdmissionWebhookLatencyHigh": "timeout은 5초",
}
YAML_WORDS = ("D-143-ERROR-TYPE:", "D-143-FIRST-SAMPLE:", "D-143-LATENCY-BOUND:", "D-143-WEBHOOK-ALERTS", "no_error")
HEADINGS = ("## 7. Admission webhook 알림 대응", "### AdmissionWebhookCallFailing (warning), AdmissionWebhookUnavailable (critical)",
            "### AdmissionWebhookFailOpen (warning)", "### AdmissionWebhookLatencyHigh (warning)")
RB_WORDS = ("R235", "루틴 대응이 아니며 소유자 승인", "namespaceSelector", "error_type=\"no_error\"", "endpointslices", "`failurePolicy`를 `Ignore`")


def N(expr: object) -> str:
    return " ".join(str(expr).split())


def check(t: dict[str, str]) -> list[str]:
    errors: list[str] = []
    try:
        doc = yaml.safe_load(t["alerts"])
        groups = [g for g in doc["spec"]["groups"] if g["name"] == "admission-webhooks"]
        if len(groups) != 1:
            errors.append("exactly one admission-webhooks group required")
        else:
            rules = groups[0]["rules"]
            alerts = {r["alert"]: r for r in rules if "alert" in r}
            if set(alerts) != set(RULES) or len(alerts) != len(rules):
                errors.append(f"admission-webhooks must hold exactly alerts {sorted(RULES)}, got {sorted(alerts)}")
            for alert, (expr, sev, for_) in RULES.items():
                r = alerts.get(alert)
                if r is None:
                    continue
                if N(r["expr"]) != expr:
                    errors.append(f"{alert}: expr drifted from the pinned predicate: {N(r['expr'])}")
                for m in re.findall(r"apiserver_admission_webhook_\w+", str(r["expr"])):
                    if m not in ALLOWED_METRICS:
                        errors.append(f"{alert}: unknown metric {m} (not a Kubernetes 1.35 admission webhook series)")
                if (r.get("labels") or {}).get("severity") != sev:
                    errors.append(f"{alert}: severity must be {sev}")
                if r.get("for") != for_:
                    errors.append(f"{alert}: for must be {for_}")
                ann = r.get("annotations") or {}
                if ann.get("runbook_url") != URL:
                    errors.append(f"{alert}: runbook_url must be {URL}")
                if not ann.get("summary") or not ann.get("description"):
                    errors.append(f"{alert}: summary and description are required")
                elif DESC_WORDS[alert] not in N(ann["description"]):
                    errors.append(f"{alert}: description must say {DESC_WORDS[alert]}")
    except (KeyError, TypeError, AttributeError, yaml.YAMLError) as e:
        errors.append(f"prometheus-alerts.yaml unreadable: {e!r}")
    for w in YAML_WORDS:
        if t["alerts"].count(w) < 1:
            errors.append(f"{ALERTS} must keep the decision record {w}")
    lines = t["rb"].splitlines()
    for h in HEADINGS:
        if lines.count(h) != 1:
            errors.append(f"{RB} must hold the heading {h!r} exactly once")
    for w in RB_WORDS:
        if w not in t["rb"]:
            errors.append(f"{RB} must mention {w}")
    if "check R473 " not in t["reg"] or "check-admission-webhook-alerts.py --mutation-verify" not in t["reg"]:
        errors.append("regression-check-kakao.sh must register R473 with check-admission-webhook-alerts.py --mutation-verify")
    return errors


def run_cases(text: str) -> tuple[int, str | None]:
    """promtool cases from the requirement: unreachable webhook fires, policy denial is quiet, fail-open fires (first, HA, restart; not after a scrape gap), near-timeout latency with traffic fires, low traffic is quiet.
    Returns (case count, name of the first failing case or None)."""
    spec = yaml.safe_load(text)["spec"]
    rules = [{"name": g["name"], "rules": [{k: v for k, v in r.items() if k != "annotations"} for r in g["rules"]]}
             for g in spec["groups"] if g["name"] == "admission-webhooks"]
    rej = 'apiserver_admission_webhook_rejection_count{name="w.example",type="validating",operation="CREATE",error_type="%s",rejection_code="%s"}'
    call = rej % ("calling_webhook_error", "503")
    deny = rej % ("no_error", "400")
    req = 'apiserver_admission_webhook_request_total{name="w.example",type="validating",operation="CREATE",code="200",rejected="false"}'
    fo = 'apiserver_admission_webhook_fail_open_count{name="w.example",type="validating",instance="%s",job="apiserver"}'
    b = 'apiserver_admission_webhook_admission_duration_seconds_bucket{name="w.example",type="validating",operation="CREATE",rejected="false",le="%s"}'
    cnt = 'apiserver_admission_webhook_admission_duration_seconds_count{name="w.example",type="validating",operation="CREATE",rejected="false"}'
    w = {"name": "w.example", "type": "validating"}

    def lab(s: str) -> list:
        return [{"exp_labels": {"severity": s, **w}}]

    def hist(per_min: dict[str, int], total: int) -> list:
        # cumulative counters growing per minute: one per bucket bound, plus +Inf and _count
        out = [(b % le, f"0+{n}x40") for le, n in per_min.items()]
        return out + [(b % "+Inf", f"0+{total}x40"), (cnt, f"0+{total}x40")]

    def steps(*vals: tuple[int, int]) -> str:
        return " ".join(" ".join([str(v)] * n) for v, n in vals)

    def m(v: str, mins: float) -> str:
        # 30s-interval samples for `mins` minutes (the FailOpen cases; the apiserver ServiceMonitor scrapes every 30s)
        return " ".join([v] * int(mins * 2))

    fo_quiet = lambda times: [(f"{t}m", "AdmissionWebhookFailOpen", []) for t in times]
    quiet = lambda *names: [(t, n, []) for t in ("5m", "20m") for n in names]
    cases = [
        ("unreachable webhook (1 failure/min of 1 request/min): warning pending then firing, critical after 10m",
         [(call, "0+1x40"), (req, "0+1x40")],
         [("3m", "AdmissionWebhookCallFailing", []), ("15m", "AdmissionWebhookCallFailing", lab("warning")),
          ("8m", "AdmissionWebhookUnavailable", []), ("20m", "AdmissionWebhookUnavailable", lab("critical"))]),
        ("20% of calls fail (2/min of 10/min): warning only, not unavailable",
         [(call, "0+2x40"), (req, "0+10x40")],
         [("15m", "AdmissionWebhookCallFailing", lab("warning")), ("20m", "AdmissionWebhookUnavailable", [])]),
        ("policy denials (error_type=no_error, 400) at 5/min are quiet",
         [(deny, "0+5x40"), (req, "0+5x40")],
         quiet("AdmissionWebhookCallFailing", "AdmissionWebhookUnavailable", "AdmissionWebhookFailOpen")),
        ("a single failed call is a blip, not an alert",
         [(call, steps((0, 4), (1, 36))), (req, "0+1x40")],
         quiet("AdmissionWebhookCallFailing", "AdmissionWebhookUnavailable")),
        ("apiserver_internal_error counts as a failure too",
         [(rej % ("apiserver_internal_error", "500"), "0+1x40"), (req, "0+1x40")],
         [("15m", "AdmissionWebhookCallFailing", lab("warning"))]),
        ("healthy webhook: requests only, quiet", [(req, "0+5x40")],
         quiet("AdmissionWebhookCallFailing", "AdmissionWebhookUnavailable", "AdmissionWebhookFailOpen")),
        ("first fail-open on a long-scraped apiserver (series appears at 20m) fires, then goes quiet after 10m",
         [(fo % "a", m("_", 20) + " " + m("1", 30))],
         [("19m", "AdmissionWebhookFailOpen", []), ("21m", "AdmissionWebhookFailOpen", lab("warning")), ("35m", "AdmissionWebhookFailOpen", [])], "30s"),
        ("HA: first fail-open on the second apiserver fires although the first already has the series",
         [(fo % "a", "2x100"), (fo % "b", m("_", 30) + " " + m("1", 20))],
         [("31m", "AdmissionWebhookFailOpen", lab("warning")), ("45m", "AdmissionWebhookFailOpen", [])], "30s"),
        ("a 2m apiserver scrape failure (stale marker) does not make an existing series look new",
         [(fo % "a", m("1", 20) + " stale " + m("_", 2) + " " + m("1", 30))],
         fo_quiet(range(21, 40)), "30s"),
        ("an 8m scrape gap (longer than 14 samples at 30s) does not make an existing series look new",
         [(fo % "a", m("1", 20) + " " + m("_", 8) + " " + m("1", 30))],
         fo_quiet(range(28, 45)), "30s"),
        ("a 20m scrape gap does not make an existing series look new (no false fail-open)",
         [(fo % "a", m("1", 20) + " " + m("_", 20) + " " + m("1", 30))],
         fo_quiet((40, 41, 45, 47, 49, 50, 52, 55, 65)), "30s"),
        ("apiserver restart (counter reset) with a new fail-open fires, then goes quiet",
         [(fo % "a", m("3", 20) + " stale " + m("_", 2) + " " + m("1", 30))],
         [("23m", "AdmissionWebhookFailOpen", lab("warning")), ("40m", "AdmissionWebhookFailOpen", [])], "30s"),
        ("first fail-open long after the series start (30m, any time after Prometheus start) fires",
         [(fo % "a", m("_", 30) + " " + m("1", 20))],
         [("31m", "AdmissionWebhookFailOpen", lab("warning"))], "30s"),
        ("restart, a 21m scrape gap, then a new fail-open (value below the one before the gap) fires",
         [(fo % "a", m("3", 20) + " stale " + m("_", 21) + " " + m("1", 30))],
         [("42m", "AdmissionWebhookFailOpen", lab("warning")), ("70m", "AdmissionWebhookFailOpen", [])], "30s"),
        ("a further fail-open on an existing series fires",
         [(fo % "a", steps((3, 30), (4, 10)))],
         [("20m", "AdmissionWebhookFailOpen", []), ("31m", "AdmissionWebhookFailOpen", lab("warning"))]),
        ("p99 in the 2.5-10s bucket with traffic fires after for: 10m",
         hist({"0.025": 0, "2.5": 0, "10.0": 10}, 10),
         [("5m", "AdmissionWebhookLatencyHigh", []), ("15m", "AdmissionWebhookLatencyHigh", lab("warning"))]),
        ("p99 exactly at the 2.5s bound is not above it",
         hist({"0.025": 0, "2.5": 10, "10.0": 10}, 10), quiet("AdmissionWebhookLatencyHigh")),
        ("fast webhook (all under 25ms) is quiet",
         hist({"0.025": 10, "2.5": 10, "10.0": 10}, 10), quiet("AdmissionWebhookLatencyHigh")),
        ("slow Kyverno-like traffic (2 requests/min = 0.033/s, above the 0.02 guard) fires",
         hist({"0.025": 0, "2.5": 0, "10.0": 2}, 2),
         [("5m", "AdmissionWebhookLatencyHigh", []), ("15m", "AdmissionWebhookLatencyHigh", lab("warning"))]),
        ("slow but under 0.02 req/s (1 request/min = 0.017/s) is not evaluated",
         hist({"0.025": 0, "2.5": 0, "10.0": 1}, 1), quiet("AdmissionWebhookLatencyHigh")),
    ]
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "rules.yaml").write_text(yaml.safe_dump({"groups": rules}))
        for name, series, checks, *iv in cases:
            interval = iv[0] if iv else "1m"
            test = {"interval": interval, "input_series": [{"series": s, "values": v} for s, v in series],
                    "alert_rule_test": [{"eval_time": et, "alertname": an, "exp_alerts": exp} for et, an, exp in checks]}
            (Path(d) / "tests.yaml").write_text(yaml.safe_dump({"rule_files": ["rules.yaml"], "evaluation_interval": interval, "tests": [test]}))
            r = subprocess.run(["promtool", "test", "rules", "tests.yaml"], cwd=d, capture_output=True, text=True)
            if r.returncode != 0:
                return len(cases), name
    return len(cases), None


def block(summary: str, sev_old: str, sev_new: str, for_old: str, for_new: str) -> tuple[str, str]:
    """(old, new) text of one alert's for/severity/summary lines; for_old/new may be '' for an alert without for."""
    def one(f: str, s: str) -> str:
        return (f"          {f}\n" if f else "") + f"          labels:\n            severity: {s}\n          annotations:\n            summary: \"{summary}"
    return one(for_old, sev_old), one(for_new, sev_new)


SUM_CALL = "Admission webhook 호출 실패"
SUM_UNAV = "Admission webhook 사실상 중단"
SUM_FO = "Admission webhook fail-open"
SUM_LAT = "Admission webhook 지연"
UNAVAIL_GUARD = f"\n            and\n            sum by (name, type) (increase({FAIL}[5m])) >= 3"
FO_LAST = "last_over_time(apiserver_admission_webhook_fail_open_count[1h] offset 10m)"
FO_NEW = f"(apiserver_admission_webhook_fail_open_count unless {FO_LAST})"
FO_RESET = f"\n              or\n              (apiserver_admission_webhook_fail_open_count < {FO_LAST})"
FO_OLD = "(apiserver_admission_webhook_fail_open_count unless apiserver_admission_webhook_fail_open_count offset 10m)"
FO_BRANCH = ("\n            or\n            sum by (name, type) (\n              " + FO_NEW + FO_RESET + "\n            )")
# semantic mutations: (name, old, new, fragment of the promtool case that must fail); run only with promtool
SEMANTIC = [
    ("error_type regex widened to every rejection", 'error_type=~"calling_webhook_error|apiserver_internal_error"}[10m]', 'error_type=~".+"}[10m]', "policy denials"),
    ("fail-open new-series branch removed", FO_BRANCH, "", "first fail-open on a long-scraped"),
    ("fail-open gap-proof reference replaced by the old offset 10m form", FO_NEW, FO_OLD, "2m apiserver scrape failure"),
    ("fail-open counter-reset branch dropped", FO_RESET, "", "restart, a 21m scrape gap"),
    ("fail-open unless matched on (name, type) instead of per apiserver series", "(apiserver_admission_webhook_fail_open_count unless last", "(apiserver_admission_webhook_fail_open_count unless on (name, type) last", "HA:"),
    ("latency bound raised to 10s", "[5m]))) > 2.5", "[5m]))) > 10", "p99 in the 2.5-10s bucket"),
    ("latency traffic guard lowered to 0", "_count[5m])) > 0.02", "_count[5m])) > 0", "under 0.02 req/s"),
    ("latency traffic guard back at 0.05", "_count[5m])) > 0.02", "_count[5m])) > 0.05", "above the 0.02 guard"),
]
MUTATIONS: list[tuple[str, str, str, str, str]] = [
    # (name, file key, old, new, expected failure fragment)
    ("CallFailing threshold lowered to 1", "alerts", "[10m])) >= 3\n          for: 5m", "[10m])) >= 1\n          for: 5m", "AdmissionWebhookCallFailing: expr drifted"),
    ("CallFailing counts every error_type (policy denials would page)", "alerts", 'error_type=~"calling_webhook_error|apiserver_internal_error"}[10m]', 'error_type=~".+"}[10m]', "AdmissionWebhookCallFailing: expr drifted"),
    ("CallFailing for shortened", "alerts", "[10m])) >= 3\n          for: 5m", "[10m])) >= 3\n          for: 1m", "AdmissionWebhookCallFailing: for must be 5m"),
    ("CallFailing severity raised", "alerts", *block(SUM_CALL, "warning", "critical", "for: 5m", "for: 5m"), "AdmissionWebhookCallFailing: severity must be warning"),
    ("CallFailing description loses the Fail policy", "alerts", "calling_webhook_error는 failurePolicy=Fail webhook이라는 뜻이라", "calling_webhook_error는 webhook이라는 뜻이라", "AdmissionWebhookCallFailing: description must say"),
    ("Unavailable ratio lowered to 5%", "alerts", ") > 0.5\n", ") > 0.05\n", "AdmissionWebhookUnavailable: expr drifted"),
    ("Unavailable minimum-count guard removed", "alerts", UNAVAIL_GUARD, "", "AdmissionWebhookUnavailable: expr drifted"),
    ("Unavailable downgraded to warning", "alerts", *block(SUM_UNAV, "critical", "warning", "for: 10m", "for: 10m"), "AdmissionWebhookUnavailable: severity must be critical"),
    ("Unavailable for shortened", "alerts", *block(SUM_UNAV, "critical", "critical", "for: 10m", "for: 1m"), "AdmissionWebhookUnavailable: for must be 10m"),
    ("Unavailable divides by a nonexistent metric", "alerts", "rate(apiserver_admission_webhook_request_total[5m])", "rate(apiserver_admission_webhook_request_count[5m])", "unknown metric apiserver_admission_webhook_request_count"),
    ("FailOpen loses the new-series branch (first event missed)", "alerts", FO_BRANCH, "", "AdmissionWebhookFailOpen: expr drifted"),
    ("FailOpen loses the counter-reset branch (restart then new fail-open missed)", "alerts", FO_RESET, "", "AdmissionWebhookFailOpen: expr drifted"),
    ("FailOpen back to the offset 10m reference (false warning after a scrape gap)", "alerts", FO_NEW, FO_OLD, "AdmissionWebhookFailOpen: expr drifted"),
    ("FailOpen compares after aggregation (HA masking)", "alerts", "(apiserver_admission_webhook_fail_open_count unless last", "(apiserver_admission_webhook_fail_open_count unless on (name, type) last", "AdmissionWebhookFailOpen: expr drifted"),
    ("FailOpen threshold raised", "alerts", "[10m])) > 0\n            or", "[10m])) > 5\n            or", "AdmissionWebhookFailOpen: expr drifted"),
    ("FailOpen gets a for", "alerts", *block(SUM_FO, "warning", "warning", "", "for: 10m"), "AdmissionWebhookFailOpen: for must be None"),
    ("FailOpen severity raised", "alerts", *block(SUM_FO, "warning", "critical", "", ""), "AdmissionWebhookFailOpen: severity must be warning"),
    ("FailOpen summary removed", "alerts", "            summary: \"Admission webhook fail-open: {{ $labels.name }}\"\n", "", "AdmissionWebhookFailOpen: summary and description are required"),
    ("FailOpen description loses the Ignore policy", "alerts", "failurePolicy=Ignore인 admission webhook", "admission webhook", "AdmissionWebhookFailOpen: description must say"),
    ("Latency threshold moved to 4s (no bucket resolves it)", "alerts", "[5m]))) > 2.5", "[5m]))) > 4", "AdmissionWebhookLatencyHigh: expr drifted"),
    ("Latency traffic guard removed", "alerts", f"\n            and on (name, type)\n            sum by (name, type) (rate({DUR}_count[5m])) > 0.02", "", "AdmissionWebhookLatencyHigh: expr drifted"),
    ("Latency traffic guard lowered to 0", "alerts", "_count[5m])) > 0.02", "_count[5m])) > 0", "AdmissionWebhookLatencyHigh: expr drifted"),
    ("Latency uses the median instead of p99", "alerts", "histogram_quantile(0.99, sum by (le, name, type)", "histogram_quantile(0.5, sum by (le, name, type)", "AdmissionWebhookLatencyHigh: expr drifted"),
    ("Latency for shortened", "alerts", *block(SUM_LAT, "warning", "warning", "for: 10m", "for: 1m"), "AdmissionWebhookLatencyHigh: for must be 10m"),
    ("Latency description loses the timeout reference", "alerts", "가장 짧은 webhook timeout은 5초이므로", "가장 짧은 webhook timeout이므로", "AdmissionWebhookLatencyHigh: description must say"),
    ("Latency runbook anchor drifts", "alerts", "humanizeDuration }}\n            runbook_url: " + URL, "humanizeDuration }}\n            runbook_url: " + URL.split("#")[0] + "#7", "AdmissionWebhookLatencyHigh: runbook_url must be"),
    ("group renamed", "alerts", "    - name: admission-webhooks", "    - name: admission-webhooks-x", "exactly one admission-webhooks group"),
    ("extra alert hidden in the group", "alerts", "        - alert: AdmissionWebhookFailOpen", "        - alert: AdmissionWebhookExtra\n          expr: vector(1)\n        - alert: AdmissionWebhookFailOpen", "must hold exactly alerts"),
    ("alert renamed", "alerts", "        - alert: AdmissionWebhookLatencyHigh", "        - alert: AdmissionWebhookLatencyHighX", "must hold exactly alerts"),
    ("error_type decision record removed", "alerts", "D-143-ERROR-TYPE: 정책 거부와", "정책 거부와", "decision record D-143-ERROR-TYPE:"),
    ("first-sample decision record removed", "alerts", "D-143-FIRST-SAMPLE: counter", "counter", "decision record D-143-FIRST-SAMPLE:"),
    ("latency-bound decision record removed", "alerts", "D-143-LATENCY-BOUND: 가장", "가장", "decision record D-143-LATENCY-BOUND:"),
    ("header decision id removed", "alerts", "(#143, D-143-WEBHOOK-ALERTS, D-143-ERROR-TYPE,", "(#143, D-143-ERROR-TYPE,", "decision record D-143-WEBHOOK-ALERTS"),
    ("runbook heading renamed", "rb", "## 7. Admission webhook 알림 대응", "## 7. Admission webhook 알림", "must hold the heading"),
    ("runbook heading duplicated", "rb", "### AdmissionWebhookFailOpen (warning)", "### AdmissionWebhookFailOpen (warning)\n\n### AdmissionWebhookFailOpen (warning)", "must hold the heading"),
    ("runbook loses the latency section", "rb", "### AdmissionWebhookLatencyHigh (warning)", "### Latency", "must hold the heading"),
    ("runbook loses the R235 self-lock warning", "rb", "자기 잠금(R235 계열)", "자기 잠금", "must mention R235"),
    ("runbook prescribes failurePolicy change as routine", "rb", "루틴 대응이 아니며 소유자 승인", "루틴 대응이며 승인", "must mention 루틴 대응이 아니며 소유자 승인"),
    ("runbook loses the denial/failure distinction", "rb", "`error_type=\"no_error\"`", "`error_type`", "must mention error_type=\"no_error\""),
    ("runbook loses the endpoint check", "rb", "endpointslices", "endpoints", "must mention endpointslices"),
    ("runbook loses the emergency failurePolicy note", "rb", "`failurePolicy`를 `Ignore`로 바꾸거나", "정책을 바꾸거나", "must mention `failurePolicy`를 `Ignore`"),
    ("not registered", "reg", "check-admission-webhook-alerts.py --mutation-verify", "check-admission-webhook-alerts.py", "must register R473"),
]


def main() -> int:
    root = Path(__file__).resolve().parents[3]
    texts = {k: (root / p).read_text(encoding="utf-8") for k, p in FILES.items()}
    errors = check(texts)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    have_promtool = bool(shutil.which("promtool"))
    if have_promtool:
        n, failed = run_cases(texts["alerts"])
        if failed:
            print(f"FAIL: R473 promtool behaviour case: {failed}", file=sys.stderr)
            return 1
        print(f"promtool: {n} R473 behaviour cases passed")
    else:
        print("SKIP: promtool unavailable; R473 behaviour cases not run")
    if "--mutation-verify" in sys.argv:
        if have_promtool:
            for name, old, new, case in SEMANTIC:
                if texts["alerts"].count(old) != 1:
                    print(f"FAIL: semantic mutation target for {name} must match exactly once, got {texts['alerts'].count(old)}", file=sys.stderr)
                    return 1
                _, failed = run_cases(texts["alerts"].replace(old, new, 1))
                if failed is None:
                    print(f"FAIL: promtool did not catch semantic mutation: {name}", file=sys.stderr)
                    return 1
                if case not in failed:
                    print(f"FAIL: semantic mutation {name} failed the wrong case (want {case!r}): {failed}", file=sys.stderr)
                    return 1
            print(f"promtool: {len(SEMANTIC)} semantic rule mutations caught by their specific case")
        for name, key, old, new, reason in MUTATIONS:
            clean = copy.deepcopy(texts)
            if clean[key].count(old) != 1:
                print(f"FAIL: mutation target for {name} must match exactly once, got {clean[key].count(old)}", file=sys.stderr)
                return 1
            clean[key] = clean[key].replace(old, new, 1)
            errs = check(clean)
            if not errs:
                print(f"FAIL: mutation not rejected: {name}", file=sys.stderr)
                return 1
            if not any(reason in e for e in errs):
                print(f"FAIL: mutation {name} rejected for the wrong reason (want {reason!r}): {errs}", file=sys.stderr)
                return 1
        print(f"PASS: R473 admission webhook alerts pinned ({len(MUTATIONS)} mutations rejected)")
        return 0
    print("PASS: R473 admission webhook alerts pinned")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
