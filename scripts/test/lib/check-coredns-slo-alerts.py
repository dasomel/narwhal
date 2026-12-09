#!/usr/bin/env python3
"""R470: CoreDNS SLI alerts (narwhal#120, D-120-COREDNS-SLI, D-120-RUNBOOK).

Usage: check-coredns-slo-alerts.py [--mutation-verify]

Pins, in gitops/resources/prometheus-alerts.yaml, the PrometheusRule group coredns-slo with exactly:
  - CoreDNSServFailRatioHigh (warning, for 10m): SERVFAIL share of coredns_dns_responses_total above 5%, only while
    the total response rate is above 0.1 req/s (traffic guard; the live rate is ~3 req/s, one SERVFAIL must not page);
    NXDOMAIN is deliberately not counted (ndots makes it ~50% of normal traffic);
  - CoreDNSRequestLatencyP99High (warning, for 10m): replica-summed p99 above 0.256 (a le bucket bound of
    coredns_dns_request_duration_seconds) with the same traffic guard;
  - CoreDNSForwardUpstreamsDown (warning, no for; D-120-FORWARD-WARN): increase of
    coredns_forward_healthcheck_broken_total over 10m above 0; an event counter, the 10m window already holds the
    alert and increase() absorbs counter resets. Warning, not critical: the counter has no labels and is shared by
    every forward block (hairpin zone dnsmasq and .:53 upstreams), and without failfast queries keep flowing while it
    rises (2026-12-07 23:21 UTC: both pods 0 -> 1, no SERVFAIL). The description names both blocks and the runbook
    section keeps the per-`to` coredns_proxy_healthcheck_failures_total query;
each with the exact expression measured against live Prometheus, a runbook_url on the troubleshooting.md section
(CoreDNSDown shares it), no use of coredns_forward_responses_total or coredns_forward_requests_total (they do not
exist in CoreDNS 1.13.1), registration of R470, and promtool behaviour cases when promtool is installed (CI has none,
the pins above cover it). The thresholds are initial values with no repo evidence; tuning is a follow-up.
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
TS = "docs/common/troubleshooting.md"
FILES = {"alerts": ALERTS, "reg": REG, "ts": TS}

GROUP = "coredns-slo"
RUNBOOK = "https://github.com/dasomel/narwhal/blob/main/docs/common/troubleshooting.md#coredns-sli-alert-대응"
GUARD = "sum(rate(coredns_dns_responses_total[5m])) > 0.1"
EXPECTED = {
    "CoreDNSServFailRatioHigh": (
        'sum(rate(coredns_dns_responses_total{rcode="SERVFAIL"}[5m])) '
        f"/ sum(rate(coredns_dns_responses_total[5m])) > 0.05 and {GUARD}",
        "warning", "10m"),
    "CoreDNSRequestLatencyP99High": (
        "histogram_quantile(0.99, sum by (le) (rate(coredns_dns_request_duration_seconds_bucket[5m]))) > 0.256 "
        f"and {GUARD}",
        "warning", "10m"),
    "CoreDNSForwardUpstreamsDown": (
        "increase(coredns_forward_healthcheck_broken_total[10m]) > 0", "warning", None),
}
FWD_DESC = ("dnsmasq", "coredns_proxy_healthcheck_failures_total", "CoreDNSServFailRatioHigh")
FWD_PROMQL = "sum by (pod, to) (increase(coredns_proxy_healthcheck_failures_total[10m]))"
FORBIDDEN = ("coredns_forward_responses_total", "coredns_forward_requests_total")


def check(t: dict[str, str]) -> list[str]:
    errors: list[str] = []
    try:
        doc = yaml.safe_load(t["alerts"])
        groups = [g for g in doc["spec"]["groups"] if g["name"] == GROUP]
        if len(groups) != 1:
            errors.append(f"exactly one {GROUP} group required")
        else:
            rules = {r["alert"]: r for r in groups[0]["rules"]}
            if set(rules) != set(EXPECTED) or len(rules) != len(groups[0]["rules"]):
                errors.append(f"{GROUP} must hold exactly {sorted(EXPECTED)}, got {sorted(rules)}")
            for name, (expr, sev, for_) in EXPECTED.items():
                r = rules.get(name)
                if r is None:
                    continue
                if " ".join(str(r["expr"]).split()) != expr:
                    errors.append(f"{name}: expr drifted from the pinned predicate: {' '.join(str(r['expr']).split())}")
                if (r.get("labels") or {}).get("severity") != sev:
                    errors.append(f"{name}: severity must be {sev}")
                if r.get("for") != for_:
                    errors.append(f"{name}: for must be {for_}")
                ann = r.get("annotations") or {}
                if ann.get("runbook_url") != RUNBOOK:
                    errors.append(f"{name}: runbook_url must be {RUNBOOK}")
                if not ann.get("summary") or not ann.get("description"):
                    errors.append(f"{name}: summary and description are required")
                if name == "CoreDNSForwardUpstreamsDown" and not all(w in str(ann.get("description")) for w in FWD_DESC):
                    errors.append(f"{name}: description must name the dnsmasq block, the per-upstream metric and CoreDNSServFailRatioHigh")
        down = [r for g in doc["spec"]["groups"] for r in g["rules"] if r.get("alert") == "CoreDNSDown"]
        if len(down) != 1 or (down[0].get("annotations") or {}).get("runbook_url") != RUNBOOK:
            errors.append(f"CoreDNSDown must carry runbook_url {RUNBOOK}")
        for g in doc["spec"]["groups"]:
            for r in g["rules"]:
                for bad in FORBIDDEN:
                    if bad in str(r.get("expr", "")):
                        errors.append(f"{r.get('alert') or r.get('record')}: {bad} does not exist in CoreDNS 1.13.1")
    except (KeyError, TypeError, AttributeError, yaml.YAMLError) as e:
        errors.append(f"prometheus-alerts.yaml unreadable: {e!r}")
    if FWD_PROMQL not in t["ts"]:
        errors.append(f"{TS} must keep the per-upstream query {FWD_PROMQL}")
    if "check R470 " not in t["reg"] or "check-coredns-slo-alerts.py --mutation-verify" not in t["reg"]:
        errors.append("regression-check-kakao.sh must register R470 with check-coredns-slo-alerts.py --mutation-verify")
    return errors


def behavior(text: str) -> None:
    """promtool cases: healthy, SERVFAIL ratio and its 5% / for boundaries, low traffic, p99 and its bucket / quantile / for boundaries, all-upstreams-down, counter reset."""
    if not shutil.which("promtool"):
        print("SKIP: promtool unavailable; R470 behaviour cases not run")
        return
    spec = yaml.safe_load(text)["spec"]
    rules = [{"name": GROUP, "rules": [{k: v for k, v in r.items() if k != "annotations"}
             for g in spec["groups"] if g["name"] == GROUP for r in g["rules"]]}]
    resp = 'coredns_dns_responses_total{pod="a",rcode="%s"}'
    bucket = 'coredns_dns_request_duration_seconds_bucket{pod="a",le="%s"}'
    broken = 'coredns_forward_healthcheck_broken_total{pod="a"}'
    sev = lambda s, **kw: {"exp_labels": {"severity": s, **kw}}
    fast = [(bucket % "0.001", "0+180x60"), (bucket % "0.256", "0+180x60"), (bucket % "0.512", "0+180x60"), (bucket % "+Inf", "0+180x60")]
    slow = [(bucket % "0.001", "0+0x60"), (bucket % "0.256", "0+0x60"), (bucket % "0.512", "0+180x60"), (bucket % "+Inf", "0+180x60")]
    hist = lambda b128, b256, b512, inf: [(bucket % le, "0+%dx60" % n) for le, n in
                                          (("0.001", b128), ("0.128", b128), ("0.256", b256), ("0.512", b512), ("+Inf", inf))]
    noerr = (resp % "NOERROR", "0+1000x60")
    quiet = lambda et: [(et, n, []) for n in EXPECTED]
    cases = [
        ("healthy: 3 req/s, no SERVFAIL, fast, upstream ok",
         [(resp % "NOERROR", "0+180x60"), (resp % "SERVFAIL", "0+0x60"), (broken, "0+0x60")] + fast, quiet("30m")),
        ("NXDOMAIN at 50% is not an error",
         [(resp % "NOERROR", "0+90x60"), (resp % "NXDOMAIN", "0+90x60"), (resp % "SERVFAIL", "0+0x60")] + fast, quiet("30m")),
        ("SERVFAIL ratio ~9% at 3 req/s",
         [(resp % "NOERROR", "0+180x60"), (resp % "SERVFAIL", "0+18x60")] + fast,
         [("30m", "CoreDNSServFailRatioHigh", [sev("warning")])]),
        ("SERVFAIL 4% stays under the 5% threshold",
         [(resp % "NOERROR", "0+960x60"), (resp % "SERVFAIL", "0+40x60")], quiet("30m")),
        ("SERVFAIL 9% is only pending before for: 10m, firing after",
         [(resp % "NOERROR", "0+180x60"), (resp % "SERVFAIL", "0+18x60")] + fast,
         [("9m", "CoreDNSServFailRatioHigh", []), ("12m", "CoreDNSServFailRatioHigh", [sev("warning")])]),
        ("one SERVFAIL at 3 req/s",
         [(resp % "NOERROR", "0+180x60"), (resp % "SERVFAIL", "0x9 1+0x50")] + fast, quiet("30m")),
        ("SERVFAIL 25% but under 0.1 req/s (traffic guard)",
         [(resp % "NOERROR", "0+3x60"), (resp % "SERVFAIL", "0+1x60")],
         [("30m", "CoreDNSServFailRatioHigh", [])]),
        ("p99 above 256ms",
         [(resp % "NOERROR", "0+180x60")] + slow, [("30m", "CoreDNSRequestLatencyP99High", [sev("warning")])]),
        ("p99 above 256ms is only pending before for: 10m",
         [(resp % "NOERROR", "0+180x60")] + slow,
         [("9m", "CoreDNSRequestLatencyP99High", []), ("12m", "CoreDNSRequestLatencyP99High", [sev("warning")])]),
        ("p99 inside the (128ms, 256ms] bucket does not fire",
         [noerr] + hist(0, 1000, 1000, 1000), quiet("30m")),
        ("p99 in the +Inf bucket reports exactly the 256ms bound and does not fire (strict >)",
         [noerr] + [(bucket % le, "0+%dx60" % n) for le, n in (("0.001", 980), ("0.256", 980), ("+Inf", 1000))], quiet("30m")),
        ("p50 fast but p99 slow (2% slow) fires",
         [noerr] + hist(980, 980, 1000, 1000), [("30m", "CoreDNSRequestLatencyP99High", [sev("warning")])]),
        ("only 0.5% slow keeps p99 normal",
         [noerr] + hist(995, 995, 1000, 1000), quiet("30m")),
        ("p99 above 256ms but under 0.1 req/s (traffic guard)",
         [(resp % "NOERROR", "0+3x60"), (bucket % "0.256", "0+0x60"), (bucket % "0.512", "0+3x60"), (bucket % "+Inf", "0+3x60")],
         [("30m", "CoreDNSRequestLatencyP99High", [])]),
        ("all upstreams broken fires, then leaves the 10m window",
         [(broken, "0x10 1+0x50")],
         [("12m", "CoreDNSForwardUpstreamsDown", [sev("warning", pod="a")]), ("25m", "CoreDNSForwardUpstreamsDown", [])]),
        ("pod restart resets the broken counter",
         [(broken, "5x10 0x50")], [("15m", "CoreDNSForwardUpstreamsDown", []), ("30m", "CoreDNSForwardUpstreamsDown", [])]),
        ("reset then new break: increase counts it, delta would be negative",
         [(broken, "10x10 0 3x50")],
         [("13m", "CoreDNSForwardUpstreamsDown", [sev("warning", pod="a")]), ("30m", "CoreDNSForwardUpstreamsDown", [])]),
    ]
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "rules.yaml").write_text(yaml.safe_dump({"groups": rules}))
        for name, series, checks in cases:
            test = {"interval": "1m", "input_series": [{"series": s, "values": v} for s, v in series],
                    "alert_rule_test": [{"eval_time": et, "alertname": an, "exp_alerts": exp} for et, an, exp in checks]}
            (Path(d) / "tests.yaml").write_text(yaml.safe_dump({"rule_files": ["rules.yaml"], "evaluation_interval": "1m", "tests": [test]}))
            r = subprocess.run(["promtool", "test", "rules", "tests.yaml"], cwd=d, capture_output=True, text=True)
            if r.returncode != 0:
                print(r.stdout + r.stderr, file=sys.stderr)
                raise SystemExit(f"FAIL: R470 promtool behaviour case: {name}")
    print(f"promtool: {len(cases)} R470 behaviour cases passed")


SF = "            summary: \"CoreDNS SERVFAIL"
MUTATIONS: list[tuple[str, str, str, str]] = [
    ("servfail threshold loosened", "alerts", "total[5m])) > 0.05", "total[5m])) > 0.5"),
    ("servfail rcode changed", "alerts", 'rcode="SERVFAIL"}[5m])', 'rcode="NXDOMAIN"}[5m])'),
    ("servfail rcode matcher removed", "alerts", '{rcode="SERVFAIL"}', ""),
    ("servfail traffic guard removed", "alerts", "> 0.05\n            and\n            sum(rate(coredns_dns_responses_total[5m])) > 0.1\n", "> 0.05\n"),
    ("servfail traffic guard zeroed", "alerts", "> 0.05\n            and\n            sum(rate(coredns_dns_responses_total[5m])) > 0.1\n", "> 0.05\n            and\n            sum(rate(coredns_dns_responses_total[5m])) > 0\n"),
    ("servfail for removed", "alerts", "          for: 10m\n          labels:\n            severity: warning\n          annotations:\n" + SF, "          labels:\n            severity: warning\n          annotations:\n" + SF),
    ("servfail severity raised", "alerts", "            severity: warning\n          annotations:\n" + SF, "            severity: critical\n          annotations:\n" + SF),
    ("servfail counts a nonexistent forward metric", "alerts", 'coredns_dns_responses_total{rcode="SERVFAIL"}', 'coredns_forward_responses_total{rcode="SERVFAIL"}'),
    ("latency bucket bound changed", "alerts", "> 0.256", "> 0.5"),
    ("latency quantile changed", "alerts", "histogram_quantile(0.99, sum by (le)", "histogram_quantile(0.5, sum by (le)"),
    ("latency traffic guard removed", "alerts", "0.256\n            and\n            sum(rate(coredns_dns_responses_total[5m])) > 0.1\n", "0.256\n"),
    ("latency for shortened", "alerts", "          for: 10m\n          labels:\n            severity: warning\n          annotations:\n            summary: \"CoreDNS 요청", "          for: 1m\n          labels:\n            severity: warning\n          annotations:\n            summary: \"CoreDNS 요청"),
    ("latency reads a nonexistent forward metric", "alerts", "coredns_dns_request_duration_seconds_bucket", "coredns_forward_requests_total"),
    ("upstreams-down reverted to critical (D-120-FORWARD-WARN)", "alerts", "            severity: warning\n          annotations:\n            summary: \"CoreDNS forward", "            severity: critical\n          annotations:\n            summary: \"CoreDNS forward"),
    ("upstreams-down description loses the dnsmasq block", "alerts", "local.narwhal.internal의 dnsmasq,", "local.narwhal.internal의 upstream,"),
    ("upstreams-down description loses the per-upstream metric", "alerts", "coredns_proxy_healthcheck_failures_total의 to 라벨", "to 라벨"),
    ("upstreams-down description loses the SERVFAIL pointer", "alerts", "CoreDNSServFailRatioHigh와 함께 판단하세요", "함께 판단하세요"),
    ("runbook loses the per-upstream query", "ts", FWD_PROMQL, "sum by (pod) (increase(coredns_forward_healthcheck_broken_total[10m]))"),
    ("forbidden metric in another group's rule", "alerts", 'expr: absent(up{job="coredns"} == 1)', 'expr: absent(coredns_forward_requests_total)'),
    ("duplicate rule hidden behind the original", "alerts", "        - alert: CoreDNSForwardUpstreamsDown\n          expr: increase", "        - alert: CoreDNSForwardUpstreamsDown\n          expr: vector(1)\n        - alert: CoreDNSForwardUpstreamsDown\n          expr: increase"),
    ("servfail summary removed", "alerts", "            summary: \"CoreDNS SERVFAIL 비율 높음\"\n", ""),
    ("servfail description removed", "alerts", "            description: \"CoreDNS 응답 중 SERVFAIL", "            descriptionx: \"CoreDNS 응답 중 SERVFAIL"),
    ("upstreams-down window shortened", "alerts", "healthcheck_broken_total[10m]", "healthcheck_broken_total[1m]"),
    ("upstreams-down raw counter instead of increase", "alerts", "increase(coredns_forward_healthcheck_broken_total[10m]) > 0", "coredns_forward_healthcheck_broken_total > 0"),
    ("upstreams-down per-upstream metric", "alerts", "increase(coredns_forward_healthcheck_broken_total", "increase(coredns_proxy_healthcheck_failures_total"),
    ("upstreams-down for added", "alerts", "          expr: increase(coredns_forward_healthcheck_broken_total[10m]) > 0\n", "          expr: increase(coredns_forward_healthcheck_broken_total[10m]) > 0\n          for: 5m\n"),
    ("upstreams-down runbook removed", "alerts", "함께 판단하세요.\n            runbook_url: " + RUNBOOK + "\n", "함께 판단하세요.\n"),
    ("runbook anchor drifts", "alerts", "troubleshooting.md#coredns-sli-alert-대응\n\n        - alert: CoreDNSRequestLatencyP99High", "troubleshooting.md#coredns-sli\n\n        - alert: CoreDNSRequestLatencyP99High"),
    ("CoreDNSDown loses runbook", "alerts", "클러스터 DNS가 작동하지 않을 수 있습니다.\"\n            runbook_url: https://github.com/dasomel/narwhal/blob/main/docs/common/troubleshooting.md#coredns-sli-alert-대응\n", "클러스터 DNS가 작동하지 않을 수 있습니다.\"\n"),
    ("group renamed", "alerts", "- name: coredns-slo", "- name: coredns-slo-x"),
    ("alert renamed", "alerts", "- alert: CoreDNSServFailRatioHigh", "- alert: CoreDNSServFailRatioHigh2"),
    ("not registered", "reg", "check-coredns-slo-alerts.py --mutation-verify", "check-coredns-slo-alerts.py"),
]


def main() -> int:
    root = Path(__file__).resolve().parents[3]
    texts = {k: (root / p).read_text(encoding="utf-8") for k, p in FILES.items()}
    errors = check(texts)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    if "--mutation-verify" in sys.argv:
        for name, key, old, new in MUTATIONS:
            clean = copy.deepcopy(texts)
            if check(clean):
                print(f"FAIL: unmutated copy is not clean before {name}", file=sys.stderr)
                return 1
            if clean[key].count(old) != 1:
                print(f"FAIL: mutation target for {name} must match exactly once, got {clean[key].count(old)}", file=sys.stderr)
                return 1
            clean[key] = clean[key].replace(old, new, 1)
            if not check(clean):
                print(f"FAIL: mutation not rejected: {name}", file=sys.stderr)
                return 1
        behavior(texts["alerts"])
        print(f"PASS: R470 CoreDNS SLI alerts pinned ({len(MUTATIONS)} mutations rejected)")
        return 0
    print("PASS: R470 CoreDNS SLI alerts pinned")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
