#!/usr/bin/env python3
"""R472: tiered certificate expiry alerts that can fire (narwhal#107, D-107-TIERS, D-107-SCRAPE, D-107-ABSENT,
D-107-CP-EARLY, D-107-CP-GAP).

Usage: check-cert-expiry-alerts.py [--mutation-verify]

Pins, in gitops/resources/prometheus-alerts.yaml:
  - group certificates, exactly: CertificateExpiry30d (info), 14d (warning), 7d (warning), 1d (critical) on
    certmanager_certificate_expiration_timestamp_seconds, each a bounded range so one certificate fires only its
    current tier (the 1d tier has no lower bound: an expired certificate stays in it), CertificateNotReady and
    CertManagerMetricsAbsent (absent() for 30m, so a lost scrape cannot silently disable the tiers again);
  - group control-plane-certs, exactly: the recording rule narwhal:control_plane_cert_ttl_seconds (kubelet client and
    server TTL gauges, label `source`) and ControlPlaneCertExpiry30d (info) / 14d (warning), bounded at 7d where the
    kube-prometheus-stack rules take over; the apiserver client-cert histogram is deliberately not used (buckets
    7d/30d/90d, D-107-CP-GAP);
  - the old CertificateExpiringSoon is gone, every alert above carries its runbook_url on
    docs/runbooks/cluster-pki-expiry.md, which holds those headings plus the kubeadm and re-hardening steps;
  - gitops/charts/narwhal-apps/templates/cert-manager.yaml enables the chart ServiceMonitor with the
    release=prometheus-stack label the Prometheus serviceMonitorSelector requires (before #107 nothing scraped
    certmanager_*, live 2026-12-09, so the old alerts could never fire);
  - the same ServiceMonitor sets honorLabels: true, otherwise Prometheus overwrites the certificate's `namespace`
    label with the target namespace (platform-system) and alerts/runbook point at the wrong namespace;
  - R472 is registered, and promtool behaviour cases run (normal and --mutation-verify) when promtool is installed;
    they print SKIP without promtool (CI has none, the static pins cover it).
"""
import copy
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ALERTS = "gitops/resources/prometheus-alerts.yaml"
REG = "scripts/test/regression-check-kakao.sh"
RB = "docs/runbooks/cluster-pki-expiry.md"
CM = "gitops/charts/narwhal-apps/templates/cert-manager.yaml"
FILES = {"alerts": ALERTS, "reg": REG, "rb": RB, "cm": CM}

BASE = "https://github.com/dasomel/narwhal/blob/main/" + RB + "#"
CMR = BASE + "cert-manager-인증서-만료-대응"
CPR = BASE + "컨트롤-플레인-인증서-만료-대응"
ABR = BASE + "인증서-메트릭-수집-중단-대응"
REM = "(certmanager_certificate_expiration_timestamp_seconds - time())"
CPT = "narwhal:control_plane_cert_ttl_seconds"
D = "(%d * 24 * 3600)"
CM_RULES = {
    "CertificateExpiry30d": (f"{REM} < {D % 30} and {REM} >= {D % 14}", "info", "0m", CMR),
    "CertificateExpiry14d": (f"{REM} < {D % 14} and {REM} >= {D % 7}", "warning", "0m", CMR),
    "CertificateExpiry7d": (f"{REM} < {D % 7} and {REM} >= {D % 1}", "warning", "0m", CMR),
    "CertificateExpiry1d": (f"{REM} < {D % 1}", "critical", "0m", CMR),
    "CertificateNotReady": ('certmanager_certificate_ready_status{condition="True"} == 0', "warning", "15m", CMR),
    "CertManagerMetricsAbsent": ("absent(certmanager_certificate_expiration_timestamp_seconds)", "warning", "30m", ABR),
}
CP_RULES = {
    "ControlPlaneCertExpiry30d": (f"{CPT} < {D % 30} and {CPT} >= {D % 14}", "info", "0m", CPR),
    "ControlPlaneCertExpiry14d": (f"{CPT} < {D % 14} and {CPT} >= {D % 7}", "warning", "0m", CPR),
}
RECORD = ('label_replace(kubelet_certificate_manager_client_ttl_seconds, "source", "kubelet-client", "", "") or '
          'label_replace(kubelet_certificate_manager_server_ttl_seconds, "source", "kubelet-server", "", "")')
HEADINGS = ("## cert-manager 인증서 만료 대응", "## 컨트롤 플레인 인증서 만료 대응", "## 인증서 메트릭 수집 중단 대응")
RB_WORDS = ("CA 인증서는 이 절차에서 제외한다", "sudo kubeadm certs check-expiration", "mv /etc/kubernetes/manifests", "cert-manager|cainjector|webhook", "kubeadm certs renew", "narwhal-harden-node-files.sh",
            "kubectl -n <namespace> describe certificate", "D-107-CP-GAP")


def N(expr: object) -> str:
    return " ".join(str(expr).split())


def check_group(doc: dict, name: str, expected: dict, record: str | None, errors: list[str]) -> None:
    groups = [g for g in doc["spec"]["groups"] if g["name"] == name]
    if len(groups) != 1:
        errors.append(f"exactly one {name} group required")
        return
    rules = groups[0]["rules"]
    alerts = {r["alert"]: r for r in rules if "alert" in r}
    records = [r for r in rules if "record" in r]
    if set(alerts) != set(expected) or len(alerts) != sum(1 for r in rules if "alert" in r):
        errors.append(f"{name} must hold exactly alerts {sorted(expected)}, got {sorted(alerts)}")
    if record is None:
        if records:
            errors.append(f"{name} must not hold recording rules")
    elif len(records) != 1 or records[0]["record"] != CPT or N(records[0]["expr"]) != record:
        errors.append(f"{name} must hold exactly the recording rule {CPT} with the pinned expr")
    for alert, (expr, sev, for_, runbook) in expected.items():
        r = alerts.get(alert)
        if r is None:
            continue
        if N(r["expr"]) != expr:
            errors.append(f"{alert}: expr drifted from the pinned predicate: {N(r['expr'])}")
        if (r.get("labels") or {}).get("severity") != sev:
            errors.append(f"{alert}: severity must be {sev}")
        if r.get("for") != for_:
            errors.append(f"{alert}: for must be {for_}")
        ann = r.get("annotations") or {}
        if ann.get("runbook_url") != runbook:
            errors.append(f"{alert}: runbook_url must be {runbook}")
        if not ann.get("summary") or not ann.get("description"):
            errors.append(f"{alert}: summary and description are required")
        desc = N(ann.get("description"))
        if alert == "CertificateExpiry30d" and "renewBefore 720h" not in desc:
            errors.append(f"{alert}: description must say the 30d tier is a renewal-failure signal (renewBefore 720h)")
        if alert == "ControlPlaneCertExpiry14d" and "kube-prometheus-stack" not in desc:
            errors.append(f"{alert}: description must say kube-prometheus-stack takes over under 7d")
        if alert == "CertManagerMetricsAbsent" and "CertificateExpiry30d" not in desc:
            errors.append(f"{alert}: description must name the alerts it protects")


def check(t: dict[str, str]) -> list[str]:
    errors: list[str] = []
    try:
        doc = yaml.safe_load(t["alerts"])
        check_group(doc, "certificates", CM_RULES, None, errors)
        check_group(doc, "control-plane-certs", CP_RULES, RECORD, errors)
        for g in doc["spec"]["groups"]:
            for r in g["rules"]:
                if r.get("alert") == "CertificateExpiringSoon":
                    errors.append("CertificateExpiringSoon is replaced by the four CertificateExpiry tiers")
    except (KeyError, TypeError, AttributeError, yaml.YAMLError) as e:
        errors.append(f"prometheus-alerts.yaml unreadable: {e!r}")
    try:
        prom = yaml.safe_load(t["cm"])["spec"]["source"]["helm"]["valuesObject"]["prometheus"]
        sm = prom.get("servicemonitor") or {}
        if prom.get("enabled") is not True or sm.get("enabled") is not True:
            errors.append("cert-manager prometheus.enabled and prometheus.servicemonitor.enabled must both be true (D-107-SCRAPE)")
        if sm.get("honorLabels") is not True:
            errors.append("cert-manager servicemonitor.honorLabels must be true (else namespace is overwritten with platform-system and the real one moves to exported_namespace)")
        if (sm.get("labels") or {}).get("release") != "prometheus-stack":
            errors.append("cert-manager servicemonitor.labels.release must be prometheus-stack (the Prometheus serviceMonitorSelector)")
    except (KeyError, TypeError, AttributeError, yaml.YAMLError) as e:
        errors.append(f"cert-manager.yaml unreadable: {e!r}")
    lines = t["rb"].splitlines()
    for h in HEADINGS:
        if lines.count(h) != 1:
            errors.append(f"{RB} must hold the heading {h!r} exactly once")
    for w in RB_WORDS:
        if w not in t["rb"]:
            errors.append(f"{RB} must mention {w}")
    if "check R472 " not in t["reg"] or "check-cert-expiry-alerts.py --mutation-verify" not in t["reg"]:
        errors.append("regression-check-kakao.sh must register R472 with check-cert-expiry-alerts.py --mutation-verify")
    return errors


def behavior(text: str) -> None:
    """promtool cases: one tier per remaining time incl. every boundary and an expired cert, healthy renewed cert, NotReady for-window, absent, kubelet early tiers."""
    if not shutil.which("promtool"):
        print("SKIP: promtool unavailable; R472 behaviour cases not run")
        return
    spec = yaml.safe_load(text)["spec"]
    rules = [{"name": g["name"], "rules": [{k: v for k, v in r.items() if k != "annotations"} for r in g["rules"]]}
             for g in spec["groups"] if g["name"] in ("certificates", "control-plane-certs")]
    day = 86400
    cert = 'certmanager_certificate_expiration_timestamp_seconds{name="a",namespace="n"}'
    ready = 'certmanager_certificate_ready_status{name="a",namespace="n",condition="True"}'
    ktl = 'kubelet_certificate_manager_%s_ttl_seconds{job="kubelet",instance="i"}'
    tiers = ["CertificateExpiry30d", "CertificateExpiry14d", "CertificateExpiry7d", "CertificateExpiry1d"]
    sev = {"CertificateExpiry30d": "info", "CertificateExpiry14d": "warning", "CertificateExpiry7d": "warning", "CertificateExpiry1d": "critical"}

    def lab(s: str, **kw: str) -> dict:
        return {"exp_labels": {"severity": s, "name": "a", "namespace": "n", **kw}}

    def remaining(secs: int, want: str | None) -> tuple[list, list]:
        # evaluated at 1m: time() = 60, so notAfter = secs + 60 leaves exactly `secs` remaining
        return ([(cert, "%d+0x5" % (secs + 60))],
                [("1m", t, [lab(sev[t])] if t == want else []) for t in tiers])

    cases = []
    for label, secs, want in [
        ("renewed cert, 335d left: quiet", 335 * day, None),
        ("31d left: above every tier", 31 * day, None),
        ("exactly 30d: not under 30d, nothing fires", 30 * day, None),
        ("29d left: 30d tier only", 29 * day, "CertificateExpiry30d"),
        ("exactly 14d: still the 30d tier", 14 * day, "CertificateExpiry30d"),
        ("13d left: 14d tier only", 13 * day, "CertificateExpiry14d"),
        ("exactly 7d: still the 14d tier", 7 * day, "CertificateExpiry14d"),
        ("6d left: 7d tier only", 6 * day, "CertificateExpiry7d"),
        ("exactly 1d: still the 7d tier", 1 * day, "CertificateExpiry7d"),
        ("23h left: 1d tier only", 23 * 3600, "CertificateExpiry1d"),
        ("expired 1h ago stays in the 1d tier", -3600, "CertificateExpiry1d"),
    ]:
        series, checks = remaining(secs, want)
        cases.append((label, series, checks))
    two = [(cert, "%d+0x5" % (29 * day + 60)),
           ('certmanager_certificate_expiration_timestamp_seconds{name="b",namespace="m"}', "%d+0x5" % (6 * day + 60))]
    cases.append(("two certs in different tiers: each fires only its own tier", two,
                  [("1m", "CertificateExpiry30d", [lab("info")]),
                   ("1m", "CertificateExpiry14d", []),
                   ("1m", "CertificateExpiry7d", [{"exp_labels": {"severity": "warning", "name": "b", "namespace": "m"}}]),
                   ("1m", "CertificateExpiry1d", [])]))
    cp = lambda s, **kw: [{"exp_labels": {"severity": s, "job": "kubelet", "instance": "i", **kw}}]
    cases += [
        ("NotReady is pending before for: 15m, firing after",
         [(ready, "0+0x30")],
         [("10m", "CertificateNotReady", []), ("16m", "CertificateNotReady", [lab("warning", condition="True")])]),
        ("Ready certificate does not fire NotReady", [(ready, "1+0x30")], [("20m", "CertificateNotReady", [])]),
        ("cert metrics gone: absent fires only after for: 30m",
         [('up{job="x"}', "1+0x60")],
         [("20m", "CertManagerMetricsAbsent", []), ("32m", "CertManagerMetricsAbsent", [{"exp_labels": {"severity": "warning"}}])]),
        ("cert metrics present: absent stays quiet", [(cert, "%d+0x60" % (335 * day))], [("40m", "CertManagerMetricsAbsent", [])]),
        ("kubelet client 29d: 30d tier with source label",
         [(ktl % "client", "%d+0x5" % (29 * day))],
         [("1m", "ControlPlaneCertExpiry30d", cp("info", source="kubelet-client")), ("1m", "ControlPlaneCertExpiry14d", [])]),
        ("kubelet server 13d: 14d tier only",
         [(ktl % "server", "%d+0x5" % (13 * day))],
         [("1m", "ControlPlaneCertExpiry30d", []), ("1m", "ControlPlaneCertExpiry14d", cp("warning", source="kubelet-server"))]),
        ("kubelet 6d is left to kube-prometheus-stack",
         [(ktl % "client", "%d+0x5" % (6 * day))],
         [("1m", "ControlPlaneCertExpiry30d", []), ("1m", "ControlPlaneCertExpiry14d", [])]),
        ("healthy kubelet TTL (341d/352d) is quiet",
         [(ktl % "client", "%d+0x5" % (341 * day)), (ktl % "server", "%d+0x5" % (352 * day))],
         [("1m", "ControlPlaneCertExpiry30d", []), ("1m", "ControlPlaneCertExpiry14d", [])]),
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
                raise SystemExit(f"FAIL: R472 promtool behaviour case: {name}")
    print(f"promtool: {len(cases)} R472 behaviour cases passed")


EXP = "(certmanager_certificate_expiration_timestamp_seconds - time())"
MUTATIONS: list[tuple[str, str, str, str, str]] = [
    # (name, file key, old, new, expected failure fragment)
    ("30d upper bound moved to 31d", "alerts", "< (30 * 24 * 3600)\n            and\n            " + EXP + " >= (14", "< (31 * 24 * 3600)\n            and\n            " + EXP + " >= (14", "CertificateExpiry30d: expr drifted"),
    ("30d lower bound removed (tiers would stack)", "alerts", "< (30 * 24 * 3600)\n            and\n            " + EXP + " >= (14 * 24 * 3600)\n", "< (30 * 24 * 3600)\n", "CertificateExpiry30d: expr drifted"),
    ("14d lower bound changed to 6d", "alerts", EXP + " >= (7 * 24 * 3600)\n          for", EXP + " >= (6 * 24 * 3600)\n          for", "CertificateExpiry14d: expr drifted"),
    ("7d lower bound changed to 2d", "alerts", ">= (1 * 24 * 3600)\n          for: 0m\n          labels:\n            severity: warning", ">= (2 * 24 * 3600)\n          for: 0m\n          labels:\n            severity: warning", "CertificateExpiry7d: expr drifted"),
    ("1d tier gains a lower bound (expired certs would go silent)", "alerts", "          expr: |\n            " + EXP + " < (1 * 24 * 3600)\n          for", "          expr: |\n            " + EXP + " < (1 * 24 * 3600)\n            and\n            " + EXP + " > 0\n          for", "CertificateExpiry1d: expr drifted"),
    ("1d tier downgraded to warning", "alerts", "            severity: critical\n          annotations:\n            summary: \"인증서 만료 1일", "            severity: warning\n          annotations:\n            summary: \"인증서 만료 1일", "CertificateExpiry1d: severity must be critical"),
    ("30d tier raised to warning", "alerts", "            severity: info\n          annotations:\n            summary: \"인증서 만료 30일", "            severity: warning\n          annotations:\n            summary: \"인증서 만료 30일", "CertificateExpiry30d: severity must be info"),
    ("14d tier gets a for", "alerts", "          for: 0m\n          labels:\n            severity: warning\n          annotations:\n            summary: \"인증서 만료 14일", "          for: 1h\n          labels:\n            severity: warning\n          annotations:\n            summary: \"인증서 만료 14일", "CertificateExpiry14d: for must be 0m"),
    ("30d description loses the renewal-failure explanation", "alerts", "(renewBefore 720h)에 갱신되므로", "에 갱신되므로", "must say the 30d tier is a renewal-failure signal"),
    ("NotReady for shortened", "alerts", "          for: 15m\n          labels:\n            severity: warning\n          annotations:\n            summary: \"인증서 Ready 아님", "          for: 1m\n          labels:\n            severity: warning\n          annotations:\n            summary: \"인증서 Ready 아님", "CertificateNotReady: for must be 15m"),
    ("NotReady runbook removed", "alerts", "cert-manager 로그를 확인하세요.\"\n            runbook_url: " + CMR + "\n", "cert-manager 로그를 확인하세요.\"\n", "CertificateNotReady: runbook_url must be"),
    ("absent alert renamed", "alerts", "        - alert: CertManagerMetricsAbsent", "        - alert: CertManagerMetricsAbsentX", "must hold exactly alerts"),
    ("absent for shortened", "alerts", "          for: 30m\n          labels:\n            severity: warning\n          annotations:\n            summary: \"cert-manager 인증서 메트릭", "          for: 1m\n          labels:\n            severity: warning\n          annotations:\n            summary: \"cert-manager 인증서 메트릭", "CertManagerMetricsAbsent: for must be 30m"),
    ("absent watches a different metric", "alerts", "absent(certmanager_certificate_expiration_timestamp_seconds)", "absent(certmanager_certificate_ready_status)", "CertManagerMetricsAbsent: expr drifted"),
    ("old CertificateExpiringSoon re-added", "alerts", "        - alert: CertificateNotReady", "        - alert: CertificateExpiringSoon\n          expr: vector(1)\n        - alert: CertificateNotReady", "CertificateExpiringSoon is replaced"),
    ("extra alert hidden in certificates group", "alerts", "        - alert: CertificateNotReady", "        - alert: CertificateExtra\n          expr: vector(1)\n        - alert: CertificateNotReady", "must hold exactly alerts"),
    ("duplicate tier rule", "alerts", "        - alert: CertificateExpiry1d\n", "        - alert: CertificateExpiry1d\n          expr: vector(1)\n        - alert: CertificateExpiry1d\n", "must hold exactly alerts"),
    ("tier summary removed", "alerts", "            summary: \"인증서 만료 14일 이내: {{ $labels.name }} ({{ $labels.namespace }})\"\n", "", "CertificateExpiry14d: summary and description are required"),
    ("tier runbook anchor drifts", "alerts", "cluster-pki-expiry.md#cert-manager-인증서-만료-대응\n\n        - alert: CertificateExpiry14d", "cluster-pki-expiry.md#cert-manager\n\n        - alert: CertificateExpiry14d", "CertificateExpiry30d: runbook_url must be"),
    ("group renamed", "alerts", "    - name: control-plane-certs", "    - name: control-plane-certs-x", "exactly one control-plane-certs group"),
    ("control-plane record loses the server source", "alerts", "            or\n            label_replace(kubelet_certificate_manager_server_ttl_seconds, \"source\", \"kubelet-server\", \"\", \"\")\n", "", "recording rule"),
    ("control-plane record renamed", "alerts", "- record: narwhal:control_plane_cert_ttl_seconds", "- record: narwhal:cp_ttl", "recording rule"),
    ("control-plane 30d bound removed", "alerts", "narwhal:control_plane_cert_ttl_seconds < (30 * 24 * 3600)\n            and\n            narwhal:control_plane_cert_ttl_seconds >= (14 * 24 * 3600)\n", "narwhal:control_plane_cert_ttl_seconds < (30 * 24 * 3600)\n", "ControlPlaneCertExpiry30d: expr drifted"),
    ("control-plane 14d reaches below 7d (double-pages with upstream)", "alerts", "narwhal:control_plane_cert_ttl_seconds >= (7 * 24 * 3600)", "narwhal:control_plane_cert_ttl_seconds >= (1 * 24 * 3600)", "ControlPlaneCertExpiry14d: expr drifted"),
    ("control-plane 14d loses the upstream hand-off note", "alerts", "7일 아래부터는 kube-prometheus-stack 기본 규칙이 이어받습니다.", "7일 아래는 다른 규칙입니다.", "must say kube-prometheus-stack takes over"),
    ("control-plane 30d severity raised", "alerts", "            severity: info\n          annotations:\n            summary: \"컨트롤 플레인", "            severity: critical\n          annotations:\n            summary: \"컨트롤 플레인", "ControlPlaneCertExpiry30d: severity must be info"),
    ("control-plane runbook anchor drifts", "alerts", "cluster-pki-expiry.md#컨트롤-플레인-인증서-만료-대응\n\n        - alert: ControlPlaneCertExpiry14d", "cluster-pki-expiry.md#컨트롤\n\n        - alert: ControlPlaneCertExpiry14d", "ControlPlaneCertExpiry30d: runbook_url must be"),
    ("ServiceMonitor disabled", "cm", "          servicemonitor:\n            enabled: true", "          servicemonitor:\n            enabled: false", "servicemonitor.enabled must both be true"),
    ("ServiceMonitor honorLabels removed", "cm", "            honorLabels: true\n", "", "honorLabels must be true"),
    ("ServiceMonitor honorLabels false", "cm", "            honorLabels: true\n", "            honorLabels: false\n", "honorLabels must be true"),
    ("runbook loses the CA exclusion", "rb", "CA 인증서는 이 절차에서 제외한다", "CA 인증서도 이 절차로 갱신한다", "must mention CA 인증서는 이 절차에서 제외한다"),
    ("runbook loses the static pod restart method", "rb", "mv /etc/kubernetes/manifests", "mv /x", "must mention mv /etc/kubernetes/manifests"),
    ("runbook job query covers only the controller", "rb", "cert-manager|cainjector|webhook", "cert-manager", "must mention cert-manager|cainjector|webhook"),
    ("ServiceMonitor label drifts", "cm", "              release: prometheus-stack", "              release: prom", "release must be prometheus-stack"),
    ("prometheus metrics disabled", "cm", "        prometheus:\n          enabled: true\n", "        prometheus:\n          enabled: false\n", "servicemonitor.enabled must both be true"),
    ("runbook loses the kubeadm check", "rb", "sudo kubeadm certs check-expiration", "sudo kubeadm certs list", "must mention sudo kubeadm certs check-expiration"),
    ("runbook loses the re-hardening step", "rb", "narwhal-harden-node-files.sh", "harden.sh", "must mention narwhal-harden-node-files.sh"),
    ("runbook loses the gap record", "rb", "D-107-CP-GAP", "gap", "must mention D-107-CP-GAP"),
    ("runbook heading renamed", "rb", "## 컨트롤 플레인 인증서 만료 대응", "## 컨트롤 플레인 인증서", "must hold the heading"),
    ("runbook heading duplicated", "rb", "## 인증서 메트릭 수집 중단 대응", "## 인증서 메트릭 수집 중단 대응\n\n## 인증서 메트릭 수집 중단 대응", "must hold the heading"),
    ("not registered", "reg", "check-cert-expiry-alerts.py --mutation-verify", "check-cert-expiry-alerts.py", "must register R472"),
]


def main() -> int:
    root = Path(__file__).resolve().parents[3]
    texts = {k: (root / p).read_text(encoding="utf-8") for k, p in FILES.items()}
    errors = check(texts)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    behavior(texts["alerts"])
    if "--mutation-verify" in sys.argv:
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
        print(f"PASS: R472 certificate expiry alerts pinned ({len(MUTATIONS)} mutations rejected)")
        return 0
    print("PASS: R472 certificate expiry alerts pinned")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
