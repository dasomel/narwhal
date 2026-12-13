#!/usr/bin/env python3
"""R433: Portal Compliance > Frameworks live controls (D-LIVE-CONTROLS, D-NSA-BENCH-MAP, D-NOT-APPLICABLE).

Verifies, without helm or a cluster:
1. Live API rules (portal/src/lib/compliance-live-controls.ts): exactly the nine owner-approved controls;
   a failed/forbidden list is never a pass (not_evaluated coverage_unknown / rbac_not_granted); an empty
   pod list is not a pass; a live pass only upgrades not_evaluated and only `tested` sets testedByLive;
   the weaker no-failure-recorded label (NSA 2.0, KISA-NET-01) never counts as tested.
2. The summary_only early return in compliance.ts is NOT relaxed (a relaxed return would turn "object is
   missing" controls 4.0/4.1/5.3.2 into a misleading pass); tested/no-failure counters stay disjoint.
3. NSA 6.0/8.0 consume kube-bench only through the pinned id map and "all mapped ids PASS"; CIS 1.2.13 /
   NSA 5.0 are not_applicable only when the measured kube-bench kubernetesVersion passes the pinned gate,
   stay not_evaluated (never pass), and remain in the denominator.
4. RBAC: ClusterRole/narwhal-portal gets limitranges get/list only; live reads never touch secrets.
5. Acceptance: Service is an exact acceptance kind; the 40 exact upstream/inherent rules exist with their
   checks (incl. kube-public KSV122, D-KUBEADM-CLUSTERINFO-ANON); FIXABLE rows owned by other lanes are not accepted; no wildcard/name patterns.
6. UI/i18n: new reasons and live badge exist in ko+en, tested/total stays primary (no 100% / all-passed text).
"""

from __future__ import annotations

import copy
import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]

FILES = {
    "live": ROOT / "portal/src/lib/compliance-live-controls.ts",
    "compliance": ROOT / "portal/src/lib/compliance.ts",
    "bench": ROOT / "portal/src/lib/kube-bench.ts",
    "acceptance": ROOT / "portal/src/lib/compliance-acceptance.ts",
    "types": ROOT / "portal/src/types/compliance.ts",
    "i18n": ROOT / "portal/src/lib/i18n.ts",
    "rbac": ROOT / "gitops/charts/narwhal-platform/templates/narwhal-portal-k8s.yaml",
    "rules": ROOT / "portal/src/data/compliance-acceptance-rules.json",
    "grid": ROOT / "portal/src/components/compliance/frameworks-grid.tsx",
    "page": ROOT / "portal/src/app/(dashboard)/compliance/frameworks/[id]/page.tsx",
    "unit": ROOT / "portal/src/lib/compliance-live-controls.test.ts",
    "integration": ROOT / "portal/src/lib/compliance-live-controls.integration.test.ts",
    "reg": ROOT / "scripts/test/regression-check-kakao.sh",
}

LIVE_IDS = (
    "5.3.1", "5.3.2", "5.7.4", "1.6", "2.0", "3.0", "4.0", "4.1", "KISA-NET-01", "1.8",
)

# (namespace, kind, name) -> checks that must be exactly accepted (new rules of this change).
EXPECTED_RULES: dict[tuple[str, str, str], list[str]] = {
    ("chaos-testing", "DaemonSet", "chaos-daemon"): ["KSV014"],
    ("chaos-testing", "ReplicaSet", "chaos-controller-manager"): ["KSV014", "KSV106"],
    ("devtools", "ReplicaSet", "harbor-core"): ["KSV014"],
    ("devtools", "ReplicaSet", "harbor-jobservice"): ["KSV014"],
    ("devtools", "ReplicaSet", "harbor-nginx"): ["KSV014"],
    ("devtools", "ReplicaSet", "harbor-portal"): ["KSV014"],
    ("devtools", "ReplicaSet", "harbor-registry"): ["KSV014"],
    ("devtools", "StatefulSet", "harbor-redis"): ["KSV014"],
    ("istio-system", "DaemonSet", "istio-cni-node"): ["KSV002", "KSV014", "KSV029"],
    ("kube-system", "DaemonSet", "cilium"): ["KSV002", "KSV014", "KSV037"],
    ("kube-system", "DaemonSet", "cilium-envoy"): ["KSV002", "KSV014", "KSV037"],
    ("kube-system", "LimitRange", "kube-system-default-requests"): ["KSV039", "KSV037"],
    ("kube-system", "ResourceQuota", "kube-system-object-counts"): ["KSV040", "KSV037"],
    ("", "Namespace", "kube-system"): ["KSV038"],
    ("kube-system", "ReplicaSet", "cilium-operator"): ["KSV037"],
    ("kube-system", "ReplicaSet", "hubble-relay"): ["KSV037"],
    ("kube-system", "ReplicaSet", "hubble-ui"): ["KSV037"],
    ("kube-system", "Service", "hubble-relay"): ["KSV037"],
    ("kube-system", "Service", "hubble-ui"): ["KSV037"],
    ("kube-system", "Service", "hubble-peer"): ["KSV037"],
    ("kube-system", "Service", "cilium-envoy"): ["KSV037"],
    ("kube-system", "Pod", "kube-vip-narwhal-master-1"): ["KSV037"],
    ("kube-system", "ReplicaSet", "coredns"): ["KSV037"],
    ("kube-system", "Service", "kube-dns"): ["KSV037"],
    ("kube-system", "Service", "prometheus-stack-kube-prom-coredns"): ["KSV037"],
    ("kube-system", "Service", "prometheus-stack-kube-prom-kube-controller-manager"): ["KSV037"],
    ("kube-system", "Service", "prometheus-stack-kube-prom-kube-etcd"): ["KSV037"],
    ("kube-system", "Service", "prometheus-stack-kube-prom-kube-scheduler"): ["KSV037"],
    ("kube-system", "Service", "prometheus-stack-kube-prom-kubelet"): ["KSV037"],
    ("kube-public", "RoleBinding", "kubeadm:bootstrap-signer-clusterinfo"): ["KSV122"],
    ("security-system", "CronJob", "cis-bench-974178c0082e"): ["KSV105", "KSV106"],
    ("nfs-quota-agent", "DaemonSet", "nfs-quota-agent"): ["KSV106"],
    ("platform-system", "DaemonSet", "metallb-speaker"): ["KSV106"],
}

# FIXABLE rows owned by other lanes: this change must not accept them.
NOT_ACCEPTED: tuple[tuple[str, str, str, str], ...] = (
    ("devtools", "LimitRange", "devtools-default-requests", "KSV039"),
    ("devtools", "ResourceQuota", "devtools-object-counts", "KSV040"),
    ("", "Namespace", "default", "KSV038"),
    ("devtools", "ReplicaSet", "gitea", "KSV014"),
    ("kube-system", "ReplicaSet", "hubble-relay", "KSV014"),
    ("kube-system", "ReplicaSet", "hubble-ui", "KSV014"),
    ("kube-system", "ReplicaSet", "cilium-operator", "KSV014"),
    ("iam", "StatefulSet", "keycloak", "KSV014"),
    ("kube-system", "DaemonSet", "csi-nfs-node", "KSV014"),
    ("kube-system", "ReplicaSet", "csi-nfs-controller", "KSV014"),
    ("kube-system", "Pod", "kube-apiserver-narwhal-master-1", "KSV014"),
    ("kube-system", "ReplicaSet", "kubelet-csr-approver", "KSV037"),
    ("kube-system", "Service", "kubelet-csr-approver", "KSV037"),
    ("kube-system", "ReplicaSet", "metrics-server", "KSV037"),
    ("kube-system", "Service", "metrics-server", "KSV037"),
)


def count(text: str, needle: str) -> int:
    return text.count(needle)


def check(t: dict[str, str]) -> list[str]:
    errors: list[str] = []
    live, comp, bench, acc = t["live"], t["compliance"], t["bench"], t["acceptance"]

    # 1. live module invariants -------------------------------------------------------------
    for cid in LIVE_IDS:
        if f"`${{CIS_FRAMEWORK_ID}}:{cid}`" not in live and f"`${{NSA_FRAMEWORK_ID}}:{cid}`" not in live and f"`${{KISA_FRAMEWORK_ID}}:{cid}`" not in live:
            errors.append(f"live module LIVE_CONTROL_IDS missing {cid}")
    for pss in ("PSS_BASELINE_FRAMEWORK_ID}:7", "PSS_RESTRICTED_FRAMEWORK_ID}:7"):
        if pss not in live.split("export const LIVE_CONTROL_IDS", 1)[-1].split("])", 1)[0]:
            errors.append(f"LIVE_CONTROL_IDS missing {pss}")
    ids_block = live.split("export const LIVE_CONTROL_IDS", 1)[-1].split("])", 1)[0]
    if ids_block.count("FRAMEWORK_ID}:") != 12:
        errors.append("LIVE_CONTROL_IDS must contain exactly the twelve approved controls (nine plus AppArmor 1.8/baseline 7/restricted 7)")
    for manual in ("3.1.1", "3.2.2", "5.4.1", "5.4.2", "5.5.1", "5.7.1", "1.2.13", "6.0", "8.0"):
        if re.search(rf"FRAMEWORK_ID}}:{re.escape(manual)}`", ids_block):
            errors.append(f"control {manual} must stay manual/benchmark-owned, not a live API rule")
    if 'return notEvaluated(forbidden ? "rbac_not_granted" : "coverage_unknown"' not in live:
        errors.append("a failed list must yield not_evaluated (rbac_not_granted on 403, coverage_unknown otherwise)")
    if count(live, "firstListError(") < 7:
        errors.append("every live rule must call firstListError before reading a list (fetch error is never a pass)")
    if count(live, "pod list returned no running pods") < 3:
        errors.append("rules over pods (1.6, 4.0, 4.1) must not pass on an empty pod list")
    vac = live.split("const VACUOUS_REPORT_PASS_IDS", 1)[-1].split("])", 1)[0]
    for vid in ("CIS_FRAMEWORK_ID}:5.3.2", "NSA_FRAMEWORK_ID}:2.0", "KISA_FRAMEWORK_ID}:KISA-NET-01"):
        if vid not in vac:
            errors.append(f"VACUOUS_REPORT_PASS_IDS missing {vid}")
    if 'control.testedByReport !== true || control.testedByBenchmark === true' not in live:
        errors.append("demoteVacuousReportPass must only demote report-only tested passes")
    if "namespace list returned no active namespaces" not in live:
        errors.append("CIS 5.3.2 must not pass on an empty namespace list")
    if "no NetworkPolicy objects to reconcile" not in live:
        errors.append("NSA 2.0/KISA-NET-01 must not pass with zero NetworkPolicies")
    if 'label: "no_failure_recorded"' not in live:
        errors.append("reconciliation must use the weaker no_failure_recorded label")
    if '...(outcome.label === "tested" ? { testedByLive: true } : {})' not in live:
        errors.append("only the tested label may set testedByLive")
    pass_branch = live.split("export function applyLiveOutcome(", 1)[-1]
    gate = 'if (state !== "not_evaluated") return control'
    if gate not in pass_branch:
        errors.append("applyLiveOutcome must only upgrade/replace not_evaluated controls")
    elif pass_branch.index(gate) < pass_branch.index('if (outcome.state === "failed") {'):
        errors.append("applyLiveOutcome failure branch must precede the not_evaluated gate (failure first)")
    if 'evaluationState: "failed",\n      notEvaluatedReason: undefined' not in live:
        errors.append("applyLiveOutcome failure branch must clear the not_evaluated reason")
    if "classify(f)" not in live:
        errors.append("live failures must be classified through the exact-acceptance engine")
    if "secrets" in re.sub(r"//[^\n]*", "", live.split("const LIVE_PATHS", 1)[-1].split("} as const", 1)[0]):
        errors.append("live reads must never list secrets")
    # D-LIVE-APPARMOR: field-form Unconfined is a failure (Trivy KSV002 reads only the annotation)
    if 'fieldType === "Unconfined" || annotated' not in live:
        errors.append("AppArmor rule must fail on field-form Unconfined as well as the annotation")
    if 'c.securityContext?.appArmorProfile?.type ?? podType' not in live:
        errors.append("AppArmor rule must evaluate the container field, else the pod field")
    if "evaluateUnconfinedAppArmor(snap)" not in live:
        errors.append("AppArmor rule must be wired for NSA 1.8 and PSS baseline/restricted 7")
    if "alreadyCounted.has(liveFindingTarget(f))" not in live:
        errors.append("live findings must not double count a resource Trivy already failed")
    if 'checkId: "KSV038"' not in live or 'kind: "Namespace"' not in live:
        errors.append("CIS 5.3.2 failures must be reported per Namespace")

    # 2. compliance.ts wiring ----------------------------------------------------------------
    summary_only_guard = (
        'if (!hasDetailReport) {\n      return {\n        evaluationState: "not_evaluated",\n        notEvaluatedReason: "summary_only",'
    )
    if summary_only_guard not in comp:
        errors.append("compliance.ts summary_only early return must not be relaxed (misleading pass for 4.0/4.1/5.3.2)")
    if "evaluateLiveControl(item.spec.compliance.id, ctrl.id, liveSnapshot)" not in comp:
        errors.append("compliance.ts must evaluate live controls per framework control")
    if "applyNotApplicable(item.spec.compliance.id, ctrl, versionFloor)" not in comp:
        errors.append("compliance.ts must apply the evidence-gated not-applicable table")
    if comp.index("mergeCisControlWithBenchmark(ctrl, evalCtx.benchmarkStore)") > comp.index("applyLiveOutcome("):
        errors.append("benchmark merge must run before the live merge (failure-first precedence)")
    if "evalCtx.live = await fetchLiveSnapshot(liveList, networkPolicyReports)" not in comp:
        errors.append("compliance.ts must fetch the live snapshot through the paged try-list helper")
    if "c.testedByLive !== true" not in comp:
        errors.append("noFailureRecordedPassCount must exclude testedByLive controls")
    if "(c.testedByBenchmark === true || c.testedByReport === true || c.testedByLive === true)" not in comp:
        errors.append("testedPassCount must include testedByLive and nothing weaker")
    if "const effectiveNumerator = Math.max(0, evaluatedPassCount + acceptedFailCount + droppedFailCount - unaccountedFailTotal)" not in comp:
        errors.append("effectivePassRate numerator must stay unchanged (exception-adjusted figure is secondary)")
    if "liveOutcome ? demoteVacuousReportPass(item.spec.compliance.id, ctrl) : ctrl" not in comp:
        errors.append("vacuous KSV038 report passes (CIS 5.3.2, NSA 2.0, KISA-NET-01) must be demoted before the live merge")
    if "classifyFrameworkCheck(\n          { checkID: finding.checkId" not in comp:
        errors.append("live findings must use classifyFrameworkCheck")
    if '"Service",\n  "LimitRange",\n  "ResourceQuota",\n  "Namespace",\n  "RoleBinding",\n])\nconst RBAC_TARGET_KINDS' not in comp:
        errors.append("WORKLOAD_TARGET_KINDS must include Service and RoleBinding so their exact acceptances apply")

    # 3. kube-bench mapping and not-applicable gate -------------------------------------------
    if '"6.0": ["1.1.13", "1.1.14", "1.1.15", "1.1.16", "1.1.17", "1.1.18", "4.1.5", "4.1.6"]' not in bench:
        errors.append("NSA 6.0 benchmark map must be the eight kubeconfig permission/ownership checks")
    if '"8.0": ["3.2.1"]' not in bench:
        errors.append("NSA 8.0 benchmark map must be exactly 3.2.1")
    if "if (!ev) return control" not in bench:
        errors.append("a missing kube-bench record must leave the NSA control unchanged")
    if "if (failed.length > 0) {" not in bench or "else if (notEvaluated.length > 0)" not in bench:
        errors.append("mapped merge must be fail > not_evaluated > pass (all ids must PASS)")
    if "if (!m) return null" not in bench:
        errors.append("kubernetesVersionFloor must fail closed when a record lacks a parseable version")
    if "minMinor: 30" not in live or "minMinor: 24" not in live:
        errors.append("not-applicable gates must be 1.30 (CIS 1.2.13) and 1.24 (NSA 5.0)")
    na_body = live.split("export function applyNotApplicable(", 1)[-1]
    if 'notEvaluatedReason: "not_applicable"' not in na_body or "evaluationState: \"not_evaluated\"" not in na_body:
        errors.append("not applicable must stay evaluationState not_evaluated (never pass)")
    if "testedBy" in na_body.split("return {", 1)[-1]:
        errors.append("not applicable must never set a tested flag")
    if 'if ((control.evaluationState ?? "not_evaluated") !== "not_evaluated") return control' not in na_body:
        errors.append("not applicable must not override an existing verdict")
    if '| "not_applicable"' not in t["types"] or '| "rbac_not_granted"' not in t["types"]:
        errors.append("types must declare not_applicable and rbac_not_granted reasons")

    # 4. RBAC --------------------------------------------------------------------------------
    docs = [d for d in yaml.safe_load_all(t["rbac"]) if isinstance(d, dict)]
    cr = next((d for d in docs if d.get("kind") == "ClusterRole" and d["metadata"]["name"] == "narwhal-portal"), None)
    if cr is None:
        errors.append("ClusterRole narwhal-portal missing")
    else:
        lr = [r for r in cr["rules"] if "limitranges" in (r.get("resources") or [])]
        if len(lr) != 1 or lr[0].get("resources") != ["limitranges"] or sorted(lr[0].get("verbs") or []) != ["get", "list"] or lr[0].get("apiGroups") != [""]:
            errors.append("ClusterRole narwhal-portal must grant core limitranges get/list only")
        if any("secrets" in (r.get("resources") or []) for r in cr["rules"]):
            errors.append("ClusterRole narwhal-portal must not grant secrets")

    # 5. acceptance --------------------------------------------------------------------------
    if '"Service"' not in acc.split("const VALID_WORKLOAD_KINDS", 1)[-1].split("\n", 1)[0] or 'WorkloadKind = "ReplicaSet" | "DaemonSet" | "StatefulSet" | "Pod" | "CronJob" | "Service"' not in acc:
        errors.append("acceptance schema must support the exact Service kind")
    if '"Service" | "LimitRange" | "ResourceQuota" | "Namespace" | "RoleBinding"' not in acc:
        errors.append("acceptance schema must support LimitRange, ResourceQuota, Namespace and RoleBinding kinds")
    rules = json.loads(t["rules"])["configAudit"]
    by_target: dict[tuple[str, str, str], set[str]] = {}
    for r in rules:
        if re.search(r"[*?\[\]()^$|\\]", r["name"]):
            errors.append(f"rule {r['id']} name must be an exact identifier, not a pattern")
        by_target.setdefault((r["namespace"], r["kind"], r["name"]), set()).update(r["checks"])
    for target, checks in EXPECTED_RULES.items():
        got = by_target.get(target, set())
        for c in checks:
            if c not in got:
                errors.append(f"missing exact acceptance {target} {c}")
    anon_checks = by_target.get(("kube-public", "RoleBinding", "kubeadm:bootstrap-signer-clusterinfo"), set())
    if anon_checks != {"KSV122"}:
        errors.append(f"D-KUBEADM-CLUSTERINFO-ANON must accept exactly KSV122, found {sorted(anon_checks)}")
    anon_rule = next(
        (r for r in rules if r["namespace"] == "kube-public" and r["kind"] == "RoleBinding" and r["name"] == "kubeadm:bootstrap-signer-clusterinfo"),
        None,
    )
    if not anon_rule or anon_rule.get("roleRef") != {"kind": "Role", "name": "kubeadm:bootstrap-signer-clusterinfo"} or anon_rule.get("subjects") != [{"kind": "User", "name": "system:anonymous"}]:
        errors.append("D-KUBEADM-CLUSTERINFO-ANON must pin exact roleRef Role/kubeadm:bootstrap-signer-clusterinfo and subjects [User/system:anonymous]")
    new_rules = [r for r in rules if r["reviewedAt"] == "2026-12-01"]
    # 6 harbor global-container-context rows were re-reviewed 2026-12-14 (Harbor 1.20.0 owner string), leaving 34.
    if len(new_rules) != 34:
        errors.append(f"expected 34 exact rules reviewed 2026-12-01, found {len(new_rules)}")
    # The re-reviewed rows keep the same shape rules (scope/namespace/owner) as the 2026-12-01 set.
    harbor_rereviewed_ids = {
        f"configAudit:devtools:{kind}:{name}:ksv014-chart"
        for kind, name in (
            ("ReplicaSet", "harbor-core"), ("ReplicaSet", "harbor-jobservice"), ("ReplicaSet", "harbor-nginx"),
            ("ReplicaSet", "harbor-portal"), ("ReplicaSet", "harbor-registry"), ("StatefulSet", "harbor-redis"),
        )
    }
    rereviewed = [r for r in rules if r["id"] in harbor_rereviewed_ids and r["reviewedAt"] == "2026-12-14"]
    if len(rereviewed) != 6:
        errors.append(f"expected the 6 Harbor KSV014 rows re-reviewed 2026-12-14, found {len(rereviewed)}")
    for r in new_rules + rereviewed:
        if r["kind"] == "Namespace":
            if r["scope"] != "cluster" or r["namespace"] != "" or r["name"] != "kube-system":
                errors.append(f"rule {r['id']} must be the cluster-scoped Namespace/kube-system rule")
        elif r["scope"] != "namespace" or not r["namespace"]:
            errors.append(f"rule {r['id']} must be namespace-scoped")
        if not r["owner"].strip():
            errors.append(f"rule {r['id']} needs an owner")
    for ns, kind, name, check_id in NOT_ACCEPTED:
        if check_id in by_target.get((ns, kind, name), set()):
            errors.append(f"FIXABLE row must not be accepted: {ns}/{kind}/{name} {check_id}")

    # 6. UI / i18n ----------------------------------------------------------------------------
    i18n = t["i18n"]
    ko, en = i18n.split("export const en", 1)
    ko = ko.split("export const en", 1)[0]
    en = en.split("const dictionaries", 1)[0]
    for key in (
        "compliance.framework.notEvaluatedReason.not_applicable",
        "compliance.framework.notEvaluatedReason.rbac_not_granted",
        "compliance.framework.testedLiveShort",
        "compliance.framework.liveEvidenceNoFailure",
    ):
        if f'"{key}"' not in ko or f'"{key}"' not in en:
            errors.append(f"i18n key {key} must exist in ko and en")
    for case in ('case "not_applicable":', 'case "rbac_not_granted":'):
        if case not in i18n:
            errors.append(f"translateNotEvaluatedReason missing {case}")
    for name in ("grid", "page"):
        if count(t[name], "ctrl.testedByLive === true") < 2:
            errors.append(f"{name} must render the live-tested badge")
        if "liveEvidence" not in t[name]:
            errors.append(f"{name} must render live evidence")
    if count(t["grid"], "hasNotEvaluated: hasNotEval") < 2:
        errors.append("frameworks-grid must keep formatPassRatePct(hasNotEvaluated) so incomplete frameworks never show 100%")
    for key in ("all passed", "전체 통과"):
        if key in live:
            errors.append(f"live module must not claim {key!r}")

    # tests + wiring
    for name, needles in (
        ("unit", ("empty pod list", "rbac_not_granted", "not_applicable", "NSA 6.0 / 8.0 kube-bench mapping", "fetchLiveSnapshot")),
        ("integration", ("rbac_not_granted", "not_applicable", "no_failure_recorded", "service-hubble-relay", "hubble-relay-evil")),
    ):
        for n in needles:
            if n not in t[name]:
                errors.append(f"{name} test missing coverage marker {n!r}")
    if "check-portal-compliance-live-controls.py --mutation-verify" not in t["reg"]:
        errors.append("regression-check-kakao.sh missing R433 wiring")
    return errors


MUTATIONS: list[tuple[str, str, str, str]] = [
    ("list error becomes pass-capable", "live", 'return notEvaluated(forbidden ? "rbac_not_granted" : "coverage_unknown"', 'return notEvaluated(forbidden ? "coverage_unknown" : "coverage_unknown"'),
    ("403 mapping dropped", "live", '"rbac_not_granted" : "coverage_unknown"', '"coverage_unknown" : "coverage_unknown"'),
    ("empty pod guard removed", "live", "pod list returned no running pods", "ok"),
    ("empty namespace guard removed", "live", "namespace list returned no active namespaces", "ok"),
    ("no-failure label promoted to tested", "live", 'label: "no_failure_recorded"', 'label: "tested"'),
    ("testedByLive set for any pass", "live", '...(outcome.label === "tested" ? { testedByLive: true } : {})', "testedByLive: true"),
    ("live pass may override existing verdict", "live", 'if (state !== "not_evaluated") return control', 'if (false) return control'),
    ("failures bypass the acceptance engine", "live", "classify(f)", "({ status: \"accepted\", scope: \"accept\" })"),
    ("secrets listed", "live", 'limitRanges: "/api/v1/limitranges",', 'limitRanges: "/api/v1/limitranges",\n  secrets: "/api/v1/secrets",'),
    ("manual control 5.4.1 made live", "live", "`${CIS_FRAMEWORK_ID}:5.7.4`,", "`${CIS_FRAMEWORK_ID}:5.7.4`,\n  `${CIS_FRAMEWORK_ID}:5.4.1`,"),
    ("summary_only early return relaxed", "compliance", 'if (!hasDetailReport) {\n      return {\n        evaluationState: "not_evaluated",\n        notEvaluatedReason: "summary_only",', 'if (false) {\n      return {\n        evaluationState: "not_evaluated",\n        notEvaluatedReason: "summary_only",'),
    ("vacuous report pass kept", "compliance", "liveOutcome ? demoteVacuousReportPass(item.spec.compliance.id, ctrl) : ctrl", "ctrl"),
    ("NSA 2.0 removed from demotion", "live", "  `${NSA_FRAMEWORK_ID}:2.0`,\n  `${KISA_FRAMEWORK_ID}:KISA-NET-01`,\n])\n\nexport function demoteVacuousReportPass", "  `${KISA_FRAMEWORK_ID}:KISA-NET-01`,\n])\n\nexport function demoteVacuousReportPass"),
    ("benchmark pass demoted", "live", "control.testedByReport !== true || control.testedByBenchmark === true", "control.testedByReport !== true"),
    ("field-form Unconfined no longer fails", "live", 'if (fieldType === "Unconfined" || annotated) {', 'if (annotated) {'),
    ("annotation form no longer fails", "live", 'if (fieldType === "Unconfined" || annotated) {', 'if (fieldType === "Unconfined") {'),
    ("container field ignored", "live", "c.securityContext?.appArmorProfile?.type ?? podType", "podType"),
    ("AppArmor rule unwired", "live", "return evaluateUnconfinedAppArmor(snap)", "return null"),
    ("double counting allowed", "live", "alreadyCounted.has(liveFindingTarget(f))", "false"),
    ("LimitRange kind removed", "acceptance", '"Service" | "LimitRange" | "ResourceQuota" | "Namespace"', '"Service"'),
    ("live merge dropped", "compliance", "evaluateLiveControl(item.spec.compliance.id, ctrl.id, liveSnapshot)", "null"),
    ("not-applicable dropped", "compliance", "applyNotApplicable(item.spec.compliance.id, ctrl, versionFloor)", "ctrl"),
    ("live counted in no-failure bucket", "compliance", "c.testedByLive !== true", "true"),
    ("tested count loses live", "compliance", "(c.testedByBenchmark === true || c.testedByReport === true || c.testedByLive === true)", "(c.testedByBenchmark === true || c.testedByReport === true)"),
    ("effective numerator changed", "compliance", "evaluatedPassCount + acceptedFailCount + droppedFailCount - unaccountedFailTotal", "evaluatedPassCount + acceptedFailCount + droppedFailCount + 1 - unaccountedFailTotal"),
    ("Service and RoleBinding dropped from acceptance targets", "compliance", '"Service",\n  "LimitRange",\n  "ResourceQuota",\n  "Namespace",\n  "RoleBinding",\n])\nconst RBAC_TARGET_KINDS', '"LimitRange",\n  "ResourceQuota",\n  "Namespace",\n])\nconst RBAC_TARGET_KINDS'),
    ("NSA 6.0 map shortened", "bench", '"4.1.5", "4.1.6"]', '"4.1.5"]'),
    ("NSA 8.0 map changed", "bench", '"8.0": ["3.2.1"]', '"8.0": ["3.2.2"]'),
    ("missing record no longer leaves control unchanged", "bench", "if (!ev) return control", "if (!ev) continue"),
    ("version floor no longer fails closed", "bench", "if (!m) return null", "if (!m) continue"),
    ("1.2.13 gate loosened", "live", "minMinor: 30", "minMinor: 20"),
    ("5.0 gate loosened", "live", "minMinor: 24", "minMinor: 10"),
    ("not applicable overrides verdicts", "live", 'if ((control.evaluationState ?? "not_evaluated") !== "not_evaluated") return control', "// removed"),
    ("not applicable becomes pass", "live", 'notEvaluatedReason: "not_applicable",', 'evaluationState: "passed", testedByLive: true,'),
    ("limitranges rbac removed", "rbac", "    resources: [limitranges]\n", "    resources: [pods]\n"),
    ("limitranges write verb", "rbac", "    resources: [limitranges]\n    verbs: [get, list]", "    resources: [limitranges]\n    verbs: [get, list, delete]"),
    ("secrets granted", "rbac", "    resources: [limitranges]\n", "    resources: [limitranges, secrets]\n"),
    ("Service kind removed from schema", "acceptance", '"CronJob", "Service", "LimitRange"', '"CronJob", "LimitRange"'),
    ("RoleBinding kind removed from schema", "acceptance", '"Namespace" | "RoleBinding"', '"Namespace"'),
    ("RoleBinding removed from framework targets", "compliance", '  "Namespace",\n  "RoleBinding",\n])', '  "Namespace",\n])'),
    ("hubble-relay Service rule removed", "rules", '"name": "hubble-peer"', '"name": "hubble-peer-x"'),
    ("istio-cni GID acceptance removed", "rules", '"KSV029"', '"KSV0290"'),
    ("not_applicable i18n removed", "i18n", '"compliance.framework.notEvaluatedReason.not_applicable": "Not applicable', '"compliance.framework.notEvaluatedReason.not_applicable_x": "Not applicable'),
    ("grid loses live badge", "grid", "ctrl.testedByLive === true", "false"),
    ("grid drops 100% guard", "grid", "hasNotEvaluated: hasNotEval", "hasNotEvaluated: false"),
    ("R433 unwired", "reg", "check-portal-compliance-live-controls.py --mutation-verify", "x"),
    ("unit test marker removed", "unit", "NSA 6.0 / 8.0 kube-bench mapping", "NSA mapping"),
]


def extra_mutations(base: dict[str, str]) -> list[tuple[str, dict[str, str]]]:
    """Structural mutations that need parsing (accepting a FIXABLE row, an extra new rule)."""
    out: list[tuple[str, dict[str, str]]] = []
    data = json.loads(base["rules"])
    d1 = copy.deepcopy(data)
    d1["configAudit"].append({
        "id": "configAudit:devtools:ReplicaSet:gitea:bad", "scope": "namespace", "namespace": "devtools",
        "kind": "ReplicaSet", "name": "gitea", "checks": ["KSV014"], "class": "upstream",
        "reasonKey": "compliance.acceptedReason.harborGlobalContainerContext", "owner": "x", "reviewedAt": "2026-12-02",
    })
    m1 = dict(base)
    m1["rules"] = json.dumps(d1)
    out.append(("fixable gitea KSV014 accepted", m1))
    d2 = copy.deepcopy(data)
    for r in d2["configAudit"]:
        if r["name"] == "chaos-daemon" and r["reviewedAt"] == "2026-12-01":
            r["name"] = "chaos-*"
    m2 = dict(base)
    m2["rules"] = json.dumps(d2)
    out.append(("wildcard name pattern in a rule", m2))
    d3 = copy.deepcopy(data)
    d3["configAudit"] = [r for r in d3["configAudit"] if r["id"] != "configAudit:kube-system:Service:kube-dns:ksv037-kube-system"]
    m3 = dict(base)
    m3["rules"] = json.dumps(d3)
    out.append(("kube-dns Service rule removed", m3))
    d4 = copy.deepcopy(data)
    d4["configAudit"].append({
        "id": "configAudit:devtools:LimitRange:devtools-default-requests:bad", "scope": "namespace", "namespace": "devtools",
        "kind": "LimitRange", "name": "devtools-default-requests", "checks": ["KSV039"], "class": "accept",
        "reasonKey": "compliance.acceptedReason.kubeSystemCountOnlyQuota", "owner": "x", "reviewedAt": "2026-12-02",
    })
    m4 = dict(base)
    m4["rules"] = json.dumps(d4)
    out.append(("LimitRange of another namespace accepted", m4))
    d5 = copy.deepcopy(data)
    d5["configAudit"] = [r for r in d5["configAudit"] if r["id"] != "configAudit:istio-system:DaemonSet:istio-cni-node:ksv002-apparmor"]
    m5 = dict(base)
    m5["rules"] = json.dumps(d5)
    out.append(("istio-cni KSV002 acceptance removed", m5))
    d6 = copy.deepcopy(data)
    d6["configAudit"] = [r for r in d6["configAudit"] if r["kind"] != "Namespace"]
    m6 = dict(base)
    m6["rules"] = json.dumps(d6)
    out.append(("kube-system Namespace acceptance removed", m6))
    anon = "configAudit:kube-public:RoleBinding:kubeadm:bootstrap-signer-clusterinfo:ksv122-anonymous"
    # D-KUBEADM-CLUSTERINFO-ANON must stay exactly one namespace + name + roleRef + subjects + check; each widening is rejected.
    for label, edit in (
        ("ksv122 acceptance removed", None),
        ("ksv122 namespace dropped", ("namespace", "")),
        ("ksv122 name widened to pattern", ("name", "kubeadm:*")),
        ("ksv122 extra check KSV123", ("checks", ["KSV122", "KSV123"])),
        ("ksv122 moved to another namespace", ("namespace", "default")),
        ("ksv122 roleRef widened", ("roleRef", {"kind": "Role", "name": "other"})),
        ("ksv122 extra subject added", ("subjects", [{"kind": "User", "name": "system:anonymous"}, {"kind": "Group", "name": "system:unauthenticated"}])),
    ):
        dm = copy.deepcopy(data)
        if edit is None:
            dm["configAudit"] = [r for r in dm["configAudit"] if r["id"] != anon]
        else:
            for r in dm["configAudit"]:
                if r["id"] == anon:
                    r[edit[0]] = edit[1]
        mm = dict(base)
        mm["rules"] = json.dumps(dm)
        out.append((label, mm))
    return out


def load() -> dict[str, str]:
    return {k: p.read_text(encoding="utf-8") for k, p in FILES.items()}


def main() -> int:
    texts = load()
    errors = check(texts)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    if "--mutation-verify" in sys.argv[1:]:
        total = 0
        for name, key, old, new in MUTATIONS:
            if old not in texts[key]:
                print(f"FAIL: mutation anchor not found: {name}", file=sys.stderr)
                return 1
            mutated = dict(texts)
            mutated[key] = texts[key].replace(old, new, 1)
            if not check(mutated):
                print(f"FAIL: mutation not rejected: {name}", file=sys.stderr)
                return 1
            total += 1
        for name, mutated in extra_mutations(texts):
            if not check(mutated):
                print(f"FAIL: mutation not rejected: {name}", file=sys.stderr)
                return 1
            total += 1
        print(f"PASS: {total} mutations rejected")
    print("portal compliance live controls ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
