#!/usr/bin/env python3
"""R471 (#977): static contract, pure-logic checks, and behavioural/static mutations for scripts/ops/upgrade-k8s.sh."""
from __future__ import annotations

import copy
from datetime import date, timedelta
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[3]
ENTRY = "scripts/ops/upgrade-k8s.sh"
LIB = "scripts/ops/lib/k8s-upgrade-lib.sh"
VERIFY = "scripts/ops/lib/k8s-upgrade-verify.sh"
NODE = "scripts/ops/lib/k8s-upgrade-node.sh"
HELPER = "scripts/ops/lib/k8s-upgrade.py"
STATE_HELPER = "scripts/ops/lib/k8s-upgrade-state.py"
DOC_RUNBOOK = "docs/common/k8s-upgrade.md"
DOC_OPS = "docs/vagrant/operations.md"
DOC_ORCH = "docs/common/upgrade-orchestration.md"
MATRIX = "docs/common/compatibility-matrix.json"
KUBEADM_IMAGES = "scripts/airgap/lib/kubeadm-images.tsv"
REG = "scripts/test/regression-check-kakao.sh"

DECISION_IDS = (
    "D-K8SUP-NOCONTROLLER",
    "D-K8SUP-ONE-MINOR",
    "D-K8SUP-COOLING",
    "D-K8SUP-IMAGES",
    "D-K8SUP-REPORT",
    "D-K8SUP-DEPRECATED",
    "D-K8SUP-SINGLE",
    "D-K8SUP-KUBE-BENCH",
    "D-K8SUP-ROLLBACK",
)

REPORT_SCHEMA_FIELDS = (
    "schemaVersion",
    "phase",
    "result",
    "startedAt",
    "finishedAt",
    "currentVersion",
    "targetVersion",
    "controlPlaneCount",
    "nodes",
    "gates",
    "backupDir",
    "lastPreflight",
    "lastApply",
    "lastVerify",
    "lastRollback",
)


def load_helper(helper_path: Path | None = None):
    target = helper_path or (ROOT / HELPER)
    spec = importlib.util.spec_from_file_location("k8s_upgrade_mod", target)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


def load_texts(root: Path) -> dict[str, str]:
    keys = (ENTRY, LIB, VERIFY, NODE, HELPER, STATE_HELPER, DOC_RUNBOOK, DOC_OPS, DOC_ORCH, MATRIX, KUBEADM_IMAGES, REG)
    return {k: (root / k).read_text(encoding="utf-8") for k in keys}


def check_refuse_unfinished_run(entry: str) -> list[str]:
    """#1056: run the real refuse_unfinished_run body against stubbed nodes (rc 0 present, 3 absent, other unreachable)."""
    m = re.search(r"^refuse_unfinished_run\(\) \{.*?^\}\n", entry, re.S | re.M)
    if not m:
        return [f"{ENTRY}: refuse_unfinished_run body not found"]
    cases = (
        ("all absent", "3 3", True, False, 0),
        ("one present one absent", "0 3", False, False, 0),
        ("one absent one unreachable", "3 255", False, True, 1),
        ("all unreachable", "255 1", False, True, 2),
        ("one present one unreachable", "0 255", False, True, 1),
        ("no nodes listed", "", False, False, 0),
    )
    errs: list[str] = []
    with tempfile.TemporaryDirectory() as td:
        (Path(td) / "state.json").write_text("{}", encoding="utf-8")
        for label, rcs, stale, mentions, count in cases:
            script = f"""
STATE_DIR={td}; HELPER=x; WORK=x; CURRENT_VERSION=v1; CLUSTER_STATE_KEY=k
RCS=({rcs}); NODES=(); for i in "${{!RCS[@]}}"; do NODES+=("n$i=x"); done; CP_NODES=(); WORKER_NODES=(); APPLIED_MAPPINGS=()
load_cluster_basics() {{ return 0; }}
cluster_state_key() {{ return 0; }}
python3() {{ printf x; }}
json_field() {{ case "$1" in checkpointDone) echo true;; finished) echo false;; backupDir) echo /bd;; targetVersion) echo v2;; esac; }}
add_gate() {{ echo "GATE $1 $2 $3"; }}
run_helper() {{ return 1; }}
topology_from_gate_out() {{ :; }}
print_applied_rollback_hints() {{ :; }}
IDX=0
run_node() {{ local rc=${{RCS[IDX]}}; IDX=$((IDX + 1)); return "$rc"; }}
{m.group(0)}
refuse_unfinished_run; echo "RC $?"
"""
            r = subprocess.run(["/bin/bash", "-c", script], capture_output=True, text=True, env={"PATH": ""}, check=False)
            out = r.stdout + r.stderr
            if "RC 1" not in r.stdout:
                errs.append(f"{ENTRY}: refuse_unfinished_run ({label}) must stay fail-closed (rc 1): {out.strip()[:200]}")
            if ("stale state:" in out) != stale:
                errs.append(f"{ENTRY}: refuse_unfinished_run ({label}) stale wording must be {stale}: {out.strip()[:200]}")
            if stale:
                continue
            if "--resume" not in out:
                errs.append(f"{ENTRY}: refuse_unfinished_run ({label}) must offer --resume/--rollback")
            has_count = f"{count} unreachable node(s)" in out
            if mentions and not has_count or (not mentions and "unreachable" in out):
                errs.append(f"{ENTRY}: refuse_unfinished_run ({label}) must report exactly {count} unreachable node(s): {out.strip()[:200]}")
    return errs


def check_static(texts: dict[str, str]) -> list[str]:
    errs: list[str] = check_refuse_unfinished_run(texts[ENTRY])
    entry = texts[ENTRY]
    lib = texts[LIB]
    verify = texts[VERIFY]
    node = texts[NODE]
    helper = texts[HELPER]
    state_helper = texts[STATE_HELPER]
    runbook = texts[DOC_RUNBOOK]
    ops = texts[DOC_OPS]
    orch = texts[DOC_ORCH]
    reg = texts[REG]

    for k in (ENTRY, NODE):
        if "set -euo pipefail" not in texts[k]:
            errs.append(f"{k}: missing set -euo pipefail")

    for did in DECISION_IDS:
        if did not in entry:
            errs.append(f"{ENTRY}: missing decision comment {did}")
        if did not in runbook:
            errs.append(f"{DOC_RUNBOOK}: missing decision documentation {did}")

    # D-K8SUP-REPORT pins
    for needle in (
        "narwhal-k8s-upgrade-report",
        "kube-system",
        "narwhal.io/upgrade-report",
        "kubernetes",
        "report.json",
    ):
        if needle not in state_helper or needle not in runbook:
            errs.append(f"D-K8SUP-REPORT contract missing {needle!r} in state helper or runbook")
    if "512 * 1024" not in state_helper or "512 KiB" not in runbook:
        errs.append("D-K8SUP-REPORT: 512 KiB size cap missing in state helper or runbook")
    if "resourceVersion" not in lib or "resourceVersion" not in state_helper:
        errs.append("D-K8SUP-REPORT: resourceVersion-safe patch missing")
    if 'exit "$real_rc"' not in lib:
        errs.append(f"{LIB}: report publishing trap must preserve real exit code")

    # D-K8SUP-SINGLE pin
    if "ACCEPT_DOWNTIME" not in entry or "CONTROL_PLANE_COUNT == 1" not in entry:
        errs.append(f"{ENTRY}: missing D-K8SUP-SINGLE controlPlaneCount==1 guard")

    # D-K8SUP-DEPRECATED pin
    if "get --raw /metrics" not in entry or "apiserver_requested_deprecated_apis" not in helper:
        errs.append("D-K8SUP-DEPRECATED: /metrics + apiserver_requested_deprecated_apis check missing")

    # Security / injection pins
    if "printf -v q '%q'" not in lib:
        errs.append(f"{LIB}: run_node must escape remote arguments/env with printf %q")
    if "^v[0-9]+\\.[0-9]+\\.[0-9]+$" not in entry:
        errs.append(f"{ENTRY}: missing strict --target semver validation")

    # Preflight package check must be read-only (no write to sources.list.d inside check-packages)
    m_pkg = re.search(r"check-packages\).*?;;", node, re.S)
    if not m_pkg:
        errs.append(f"{NODE}: check-packages case missing")
    elif "/etc/apt/sources.list.d" in "\n".join(
        ln for ln in m_pkg.group(0).splitlines() if not ln.lstrip().startswith("#")
    ):
        errs.append(f"{NODE}: check-packages must be read-only (must not write /etc/apt/sources.list.d)")

    # Preflight image check must be read-only (never crictl pull or kubeadm config images pull)
    # and must separate stderr from stdout + filter by image-ref regex (H2)
    m_img = re.search(r"check-images\).*?;;", node, re.S)
    if not m_img:
        errs.append(f"{NODE}: check-images case missing")
    else:
        img_active = "\n".join(ln for ln in m_img.group(0).splitlines() if not ln.lstrip().startswith("#"))
        if "crictl pull" in img_active or "images pull" in img_active:
            errs.append(f"{NODE}: check-images must be read-only (must not pull images)")
        if "2>&1" in img_active or "img_re=" not in img_active:
            errs.append(f"{NODE}: check-images must separate stderr and filter stdout by image-ref regex")
    if "kubeadm config images pull" not in node:
        errs.append(f"{NODE}: apply must run kubeadm config images pull before upgrade apply")
    node_active = "\n".join(ln for ln in node.splitlines() if ln.strip() and not ln.lstrip().startswith("#"))
    if "--patches" not in node_active:
        errs.append(f"{NODE}: kubeadm upgrade apply/node must pass --patches when PATCHES_DIR exists")
    if "instance-config.yaml" not in node_active:
        errs.append(f"{NODE}: checkpoint/rollback must handle /var/lib/kubelet/instance-config.yaml")

    # Operator-side state lock (L8), kube_long for wait/drain, post verify gates (H1), kube-bench cleanup (L6)
    if "state.json.lock" not in lib or "acquire_state_lock" not in entry:
        errs.append(f"{LIB}/{ENTRY}: missing mkdir-based state.json.lock guard")
    if "kube_long drain" not in entry or "kube_long -n security-system wait" not in verify:
        errs.append(f"{ENTRY}/{VERIFY}: drain and wait must use kube_long (no --request-timeout=15s)")
    for vneedle in ("post_server_version", "post_kubelet_skew", "ttlSecondsAfterFinished", "--cascade=background", "state clear"):
        if vneedle not in verify:
            errs.append(f"{VERIFY}: missing {vneedle!r}")

    # Live 2026-12-14 fixes: stale-checkpoint report, topology pass-through, bounded mirror-pod poll
    if "check-backup-dir)" not in node or "check-backup-dir" not in entry or "looks stale" not in entry:
        errs.append(f"{NODE}/{ENTRY}: refuse_unfinished_run must probe the recorded checkpoint (check-backup-dir) and report a stale entry")
    if "NARWHAL_TOPOLOGY" not in verify or "MIRROR_PODS_MAX_ATTEMPTS" not in verify:
        errs.append(f"{VERIFY}: post_verify_cluster must pass the measured topology and post_apiserver_mirror_pods must poll (bounded)")

    # PID-change gate before /readyz
    m_wait = re.search(r"wait_apiserver_restart\(\) \{.*?\n\}", node, re.S)
    if not m_wait or "old_pid" not in m_wait.group(0) or "wait_readyz" not in m_wait.group(0):
        errs.append(f"{NODE}: wait_apiserver_restart must verify PID change before wait_readyz")
    if "kubeadm upgrade apply" not in node or "kubeadm upgrade node" not in node:
        errs.append(f"{NODE}: missing kubeadm upgrade apply / upgrade node steps")

    # D-K8SUP-ROLLBACK: never execute etcdutl snapshot restore
    for ln in node.splitlines():
        stripped = ln.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "etcdutl" in stripped and "snapshot restore" in stripped and not stripped.startswith("echo "):
            errs.append(f"{NODE}: etcdutl snapshot restore must only be printed, never executed: {stripped!r}")
    if ".absent" not in node:
        errs.append(f"{NODE}: rollback must handle /etc/kubernetes/patches .absent markers")
    # D-K8SUP-DIRSAFE: root:root 775 dirs accepted; rollback validates everything before mutating
    if "D-K8SUP-DIRSAFE" not in node or "stat -c '%u %g %a'" not in node:
        errs.append(f"{NODE}: check_dir_safe must use uid/gid/mode (D-K8SUP-DIRSAFE)")
    if 'rollback_preflight "$bdir" || exit 1' not in node:
        errs.append(f"{NODE}: rollback-node must run rollback_preflight before any mutation")

    # D-K8SUP-HARDEN: package installs must re-run node hardening; modes proven by gates
    # D-K8SUP-KUBEADM-RETRY: one bounded retry of kubeadm upgrade apply/node after local /readyz
    for did in ("D-K8SUP-HARDEN", "D-K8SUP-KUBEADM-RETRY"):
        if did not in node:
            errs.append(f"{NODE}: missing decision comment {did}")
        if did not in runbook:
            errs.append(f"{DOC_RUNBOOK}: missing decision documentation {did}")
    if node.count("harden_node_files || exit 1") < 2:
        errs.append(f"{NODE}: step-packages and step-kubelet must run harden_node_files after the package install (D-K8SUP-HARDEN)")
    if "&& harden_node_files" not in node:
        errs.append(f"{NODE}: rollback package restore must run harden_node_files (D-K8SUP-HARDEN)")
    if "check-node-file-modes)" not in node:
        errs.append(f"{NODE}: missing check-node-file-modes action")
    # Final-review round (D-K8SUP-LOCK / D-K8SUP-FINISHED): mutation lock, finished-run guard, extra preflight gates
    for did, where, label in (("D-K8SUP-LOCK", node, NODE), ("D-K8SUP-FINISHED", entry, ENTRY)):
        if did not in where:
            errs.append(f"{label}: missing decision comment {did}")
        if did not in runbook:
            errs.append(f"{DOC_RUNBOOK}: missing decision documentation {did}")
    for tok in ("flock -n -E 75", "systemd-run --quiet --wait --pipe --collect", "setsid -w", "node_action_mutates"):
        if tok not in lib:
            errs.append(f"{LIB}: mutating node actions must run under the node-side launcher ({tok!r} missing, D-K8SUP-LOCK)")
    if "export DEBIAN_FRONTEND=noninteractive" not in node:
        errs.append(f"{NODE}: apt must run with DEBIAN_FRONTEND=noninteractive")
    for act in ("check-pkg-audit)", "check-harden-unit)", "check-version-line)"):
        if act not in node:
            errs.append(f"{NODE}: missing preflight action {act}")
    if "dpkg_audit_problems)" not in node.split("rollback_preflight() {", 1)[1].split("atomic_install_file()", 1)[0] and "$(dpkg_audit_problems)" not in node:
        errs.append(f"{NODE}: rollback_preflight must refuse on dpkg --audit output")
    if node.count("dpkg_audit_problems") < 3:
        errs.append(f"{NODE}: dpkg --audit must gate both preflight and rollback_preflight")
    if "/var/lib/etcd; do" not in node:
        errs.append(f"{NODE}: check-etcd-space must also check /var/lib/etcd staging space")
    for gid, res in (("version_consistency", "PASS"), ("version_consistency", "FAIL"), ("dpkg_audit", "PASS"), ("dpkg_audit", "FAIL"),
                     ("harden_unit", "PASS"), ("harden_unit", "FAIL"), ("unfinished_run", "FAIL")):
        if f"add_gate {gid} {res}" not in entry:
            errs.append(f"{ENTRY}: missing gate {gid} {res}")
    if "mark-finished" not in entry or "mark-finished" not in state_helper:
        errs.append("post-verify must mark the run finished (mark-finished in entry and state helper)")
    if "mark-rolled-back" not in state_helper or "mark-rolled-back" not in verify:
        errs.append("subset rollback must mark only restored nodes rolled back")
    if "refuse_unfinished_run() {" not in entry or "! refuse_unfinished_run; then" not in entry:
        errs.append(f"{ENTRY}: plain --apply must refuse over an unfinished checkpointed run")
    if "print_applied_rollback_hints" not in entry or "APPLIED_MAPPINGS" not in entry:
        errs.append(f"{ENTRY}: failure and signal paths must print hints for every touched node (workers first)")
    if "print_applied_rollback_hints" not in entry.split("handle_signal() {", 1)[1].split("trap cleanup_and_report", 1)[0]:
        errs.append(f"{ENTRY}: handle_signal must print hints for all touched nodes")
    if "ROLLBACK ALL-NODES COMMAND:" not in lib or "print_all_nodes_rollback_hint \"$bdir\"" not in lib:
        errs.append(f"{LIB}: failure/refusal paths must print one combined all-nodes --rollback before the per-node ones (N1)")
    if entry.count('"$drain_flag" "$(cluster_node_names_csv)"') < 2 or '"allNodes"' not in state_helper:
        errs.append(f"{ENTRY}: both state init calls must record the run's node set (allNodes) so per-node rollbacks can close it (N1)")
    if "cannot record step" not in entry or "could not be recorded" not in entry:
        errs.append(f"{ENTRY}: state write failures inside run_step/apply_single_node must FAIL explicitly")
    if entry.count("if ! cluster_state_key") < 2 or "if ! cluster_state_key" not in verify:
        errs.append("cluster_state_key failure must FAIL explicitly in preflight and rollback")
    sc_at, rb_at = verify.find("state clear"), verify.find("rollback-node")
    if sc_at < 0 or rb_at < 0 or sc_at < rb_at:
        errs.append(f"{VERIFY}: recorded state must be cleared only after the nodes were restored")
    if 'CONFORMANCE_RUNNER="run-conformance.sh"' not in entry or "for cand in" in verify:
        errs.append("conformance gate must call exactly run-conformance.sh, never the first *.sh")
    if "cross-minor rollback" not in verify or "kubeadm init phase addon" not in verify:
        errs.append(f"{VERIFY}: cross-minor rollback must print the kube-proxy/CoreDNS recovery commands")
    if "ensure_state_dir" not in lib or 'chmod 700 "$STATE_DIR"' not in lib or 'chmod 600 "$STATE_DIR/last-report.json"' not in lib:
        errs.append(f"{LIB}: state dir must always be 0700 and last-report.json 0600")
    for gate in ("post_node_file_modes", "rollback_node_file_modes"):
        if gate not in verify:
            errs.append(f"{VERIFY}: missing gate {gate}")
    for call in ("kubeadm_upgrade_retry_once kubeadm upgrade apply", "kubeadm_upgrade_retry_once kubeadm upgrade node"):
        if call not in node:
            errs.append(f"{NODE}: missing bounded retry wrapper: {call}")
    if "K8S_RETRY_WAIT_SECS" not in lib:
        errs.append(f"{LIB}: run_node must pass --timeout to the node as K8S_RETRY_WAIT_SECS")
    if "unpublished-report-" not in lib:
        errs.append(f"{LIB}: failed report publish must save the report JSON under the state dir")

    # Runbook schema fields
    for field in REPORT_SCHEMA_FIELDS:
        if f"`{field}`" not in runbook:
            errs.append(f"{DOC_RUNBOOK}: schema table missing field `{field}`")

    # operations.md replaced manual kubeadm block with script calls while keeping OIDC rationale
    m_ops = re.search(r"### Kubernetes 버전 업그레이드.*?(?=\n### |\Z)", ops, re.S)
    if not m_ops:
        errs.append(f"{DOC_OPS}: missing '### Kubernetes 버전 업그레이드' section")
    else:
        sec = m_ops.group(0)
        if "scripts/ops/upgrade-k8s.sh" not in sec:
            errs.append(f"{DOC_OPS}: Kubernetes upgrade section must call scripts/ops/upgrade-k8s.sh")
        if "sudo kubeadm upgrade apply" in sec:
            errs.append(f"{DOC_OPS}: manual 'sudo kubeadm upgrade apply' block must be replaced")
        for keep in ("D-KUBEADM-CONFIG-OIDC", "kubeadm-config", "oidc-ca.crt", "11-4c-kubeadm-config-oidc.sh"):
            if keep not in sec:
                errs.append(f"{DOC_OPS}: OIDC rationale missing {keep!r}")

    # upgrade-orchestration.md Wave 0 pointer
    if "scripts/ops/upgrade-k8s.sh" not in orch or "k8s-upgrade.md" not in orch:
        errs.append(f"{DOC_ORCH}: missing Wave 0 pointer to scripts/ops/upgrade-k8s.sh and k8s-upgrade.md")

    # Upgrade targets 1.35 -> 1.36 (live-upgraded 2026-12-14), 1.36 -> 1.37 (intermediate hop) and 1.37 -> 1.38
    # (static default since 2026-12-17): matrix row, kubeadm image rows, per-minor APT path.
    rows_text = texts[MATRIX].split('"supportPolicy"')[0]
    for minor in ("1.36", "1.37", "1.38"):
        if f'"{minor}": {{' not in rows_text:
            errs.append(f"{MATRIX}: supportedRows has no {minor} row (upgrade-k8s.sh would refuse v{minor}.x)")
        img_rows = {ln.split("\t")[1].rsplit("/", 1)[-1].split(":")[0] for ln in texts[KUBEADM_IMAGES].splitlines() if ln.startswith(f"{minor}\t")}
        for need in ("pause", "etcd", "coredns"):
            if need not in img_rows:
                errs.append(f"{KUBEADM_IMAGES}: no {minor} {need} row (image_availability gate would fail for v{minor}.x)")
    if "core:/stable:/v${target_minor}/deb/Release.key" not in node:
        errs.append(f"{NODE}: APT repo path is not derived from the target minor")

    # Regression registrations (non-comment executable lines only)
    reg_active = "\n".join(ln for ln in reg.splitlines() if ln.strip() and not ln.lstrip().startswith("#"))
    if "check R471 " not in reg_active or "check-k8s-upgrade.py --mutation-verify" not in reg_active:
        errs.append(f"{REG}: R471 not registered with check-k8s-upgrade.py --mutation-verify")
    if "check R471b " not in reg_active or "test-k8s-upgrade-behavior.py" not in reg_active:
        errs.append(f"{REG}: R471b not registered with test-k8s-upgrade-behavior.py")

    return errs


def check_pure_logic(mod=None) -> list[str]:
    errs: list[str] = []
    if mod is None:
        mod = load_helper()
    # 1. Version rule
    for cur, tgt, want in (
        ("v1.35.7", "v1.35.8", "PASS"),
        ("v1.35.7", "v1.36.0", "PASS"),
        ("v1.35.7", "v1.37.0", "FAIL"),
        ("v1.36.8", "v1.37.4", "PASS"),
        ("v1.37.4", "v1.38.0", "PASS"),
        ("v1.36.8", "v1.38.0", "FAIL"),
        ("v1.35.7", "v1.35.6", "FAIL"),
        ("v1.35.7", "v1.35.7", "FAIL"),
        ("v1.35.7", "v2.0.0", "FAIL"),
        ("v1.35.7", "1.36.0", "FAIL"),
    ):
        got = mod.check_version_rule(cur, tgt)["result"]
        if got != want:
            errs.append(f"version_rule({cur}, {tgt}) = {got}, want {want}")

    # 2. Compatibility matrix (real file + custom)
    if mod.check_compat_matrix(ROOT / MATRIX, "v1.35.8")["result"] != "PASS":
        errs.append("compat_matrix should PASS v1.35.8 against repo matrix")
    if mod.check_compat_matrix(ROOT / MATRIX, "v1.36.8")["result"] != "PASS":
        errs.append("compat_matrix should PASS v1.36.8 against repo matrix")
    for ok_target in ("v1.37.4", "v1.38.0"):
        if mod.check_compat_matrix(ROOT / MATRIX, ok_target)["result"] != "PASS":
            errs.append(f"compat_matrix should PASS {ok_target} against repo matrix")
    if mod.check_compat_matrix(ROOT / MATRIX, "v1.39.0")["result"] != "FAIL":
        errs.append("compat_matrix should FAIL v1.39.0 (not in supportedRows)")
    # D-K8SUP-COOLING-OWNER against the real matrix: only the exact v1.38.0 passes while fresh (2026-12-17, 1 day old).
    fresh_day = date(2026, 12, 17)
    # Deleting the entry once v1.38.0 has matured is the documented escape hatch: then the same fresh date must fail closed.
    exc_real = mod.check_cooling("v1.38.0", "", ROOT / MATRIX, False, "", today=fresh_day)
    if "v1.38.0" in (json.loads((ROOT / MATRIX).read_text(encoding="utf-8")).get("coolingExceptions") or {}):
        if exc_real["result"] != "PASS" or "COOLING EXCEPTION" not in exc_real["reason"] or "D-K8SUP-COOLING-OWNER" not in exc_real["reason"]:
            errs.append(f"cooling must PASS v1.38.0 through the real coolingExceptions entry with a loud reason: {exc_real}")
    elif exc_real["result"] != "FAIL":
        errs.append(f"cooling must fail closed for fresh v1.38.0 without a coolingExceptions entry: {exc_real}")
    if mod.check_cooling("v1.38.1", "2026-12-16", ROOT / MATRIX, False, "", today=fresh_day)["result"] != "FAIL":
        errs.append("cooling must still FAIL a different fresh version (v1.38.1) against the real matrix")
    if mod.check_cooling("v1.37.4", "", ROOT / MATRIX, False, "", today=fresh_day)["result"] != "PASS":
        errs.append("cooling must PASS v1.37.4 from the real releaseDates (8 days old)")

    with tempfile.TemporaryDirectory() as td:
        p = Path(td)
        # 2b. Kubelet skew + complete node coverage + schedulableCount
        nodes_f = p / "nodes.json"
        nodes_f.write_text(
            json.dumps({
                "items": [
                    {"metadata": {"name": "master-1", "labels": {"node-role.kubernetes.io/control-plane": ""}}, "status": {"nodeInfo": {"kubeletVersion": "v1.35.7"}}},
                    {"metadata": {"name": "worker-1", "labels": {}}, "status": {"nodeInfo": {"kubeletVersion": "v1.35.7"}}},
                ]
            }),
            encoding="utf-8",
        )
        sk_inc = mod.check_kubelet_skew(nodes_f, "v1.35.7", "v1.35.8", "master-1")
        if sk_inc["result"] != "FAIL" or "worker-1" not in sk_inc["reason"]:
            errs.append(f"kubelet_skew must FAIL when CLI list omits cluster node worker-1: {sk_inc}")
        sk_ok = mod.check_kubelet_skew(nodes_f, "v1.35.7", "v1.35.8", "master-1,worker-1")
        if sk_ok["result"] != "PASS" or sk_ok.get("schedulableCount") != 2:
            errs.append(f"kubelet_skew valid multi-node check failed: {sk_ok}")

        # 2b-ii. Taint-aware schedulableCount & can_drain_node (L4)
        tainted_f = p / "nodes-tainted.json"
        tainted_f.write_text(
            json.dumps({
                "items": [
                    {
                        "metadata": {"name": "master-1", "labels": {"node-role.kubernetes.io/control-plane": ""}},
                        "spec": {"taints": [{"key": "node-role.kubernetes.io/control-plane", "effect": "NoSchedule"}]},
                        "status": {"nodeInfo": {"kubeletVersion": "v1.35.7"}},
                    },
                    {
                        "metadata": {"name": "worker-1", "labels": {}},
                        "spec": {},
                        "status": {"nodeInfo": {"kubeletVersion": "v1.35.7"}},
                    },
                ]
            }),
            encoding="utf-8",
        )
        sk_taint = mod.check_kubelet_skew(tainted_f, "v1.35.7", "v1.35.8", "master-1,worker-1")
        if sk_taint.get("schedulableCount") != 1:
            errs.append(f"kubelet_skew must exclude NoSchedule tainted node from schedulableCount: {sk_taint}")
        if not mod.can_drain_node(tainted_f, "master-1").get("canDrain"):
            errs.append("can_drain_node(master-1) should allow drain when worker-1 is schedulable")
        if mod.can_drain_node(tainted_f, "worker-1").get("canDrain"):
            errs.append("can_drain_node(worker-1) must skip drain when draining leaves 0 schedulable nodes")

        # 2b-iii. Mirror pod image tag & apiserver static manifest image tag (H1)
        mp_good = p / "mp-good.json"
        mp_bad = p / "mp-bad.json"
        mp_good.write_text(json.dumps({
            "items": [{
                "metadata": {"name": "kube-apiserver-master-1"},
                "spec": {"containers": [{"name": "kube-apiserver", "image": "registry.k8s.io/kube-apiserver:v1.35.8"}]},
                "status": {"conditions": [{"type": "Ready", "status": "True"}]},
            }]
        }), encoding="utf-8")
        mp_bad.write_text(json.dumps({
            "items": [{
                "metadata": {"name": "kube-apiserver-master-1"},
                "spec": {"containers": [{"name": "kube-apiserver", "image": "registry.k8s.io/kube-apiserver:v1.35.7"}]},
                "status": {"conditions": [{"type": "Ready", "status": "True"}]},
            }]
        }), encoding="utf-8")
        if mod.check_mirror_pods(mp_good, 1, "v1.35.8")["result"] != "PASS":
            errs.append("check_mirror_pods should PASS when image tag matches expected_ver")
        if mod.check_mirror_pods(mp_bad, 1, "v1.35.8")["result"] != "FAIL":
            errs.append("check_mirror_pods must FAIL when image tag != expected_ver")
        ap_mf = p / "apiserver.yaml"
        ap_mf.write_text("apiVersion: v1\nkind: Pod\nspec:\n  containers:\n  - name: kube-apiserver\n    image: registry.k8s.io/kube-apiserver:v1.35.7\n", encoding="utf-8")
        if mod.check_apiserver_image(ap_mf, "v1.35.8")["result"] != "FAIL":
            errs.append("check_apiserver_image must FAIL on image tag mismatch")
        if mod.check_apiserver_image(ap_mf, "v1.35.7")["result"] != "PASS":
            errs.append("check_apiserver_image should PASS on image tag match")

        # 2c. 7-day cooling gate (D-K8SUP-COOLING)
        today = date(2026, 12, 9)
        m_skip = p / "matrix-empty.json"
        m_skip.write_text(json.dumps({"schemaVersion": 1, "supportedRows": {}, "pinned": {}}), encoding="utf-8")
        if mod.check_compat_matrix(m_skip, "v1.36.0")["result"] != "SKIP":
            errs.append("compat_matrix with empty supportedRows must SKIP")

        if mod.check_cooling("v1.35.8", "", m_skip, False, "", today=today)["result"] != "FAIL":
            errs.append("cooling must FAIL when release date is unknown")
        c_skip = mod.check_cooling("v1.35.8", "", m_skip, True, "emergency CVE", today=today)
        if c_skip["result"] != "SKIP" or "emergency CVE" not in c_skip["reason"]:
            errs.append(f"cooling --skip-cooling must SKIP with reason: {c_skip}")
        if mod.check_cooling("v1.35.8", (today - timedelta(days=3)).isoformat(), m_skip, False, "", today=today)["result"] != "FAIL":
            errs.append("cooling must FAIL for release < 7 days old")
        if mod.check_cooling("v1.35.8", (today - timedelta(days=10)).isoformat(), m_skip, False, "", today=today)["result"] != "PASS":
            errs.append("cooling must PASS for release >= 7 days old")
        m_dates = p / "matrix-dates.json"
        m_dates.write_text(
            json.dumps({"schemaVersion": 1, "supportedRows": {}, "pinned": {}, "releaseDates": {"1.35.8": (today - timedelta(days=8)).isoformat()}}),
            encoding="utf-8",
        )
        if mod.check_cooling("v1.35.8", "", m_dates, False, "", today=today)["result"] != "PASS":
            errs.append("cooling should read releaseDates from matrix when present")

        # D-K8SUP-COOLING-OWNER: per-exact-version exception; exact version passes with a reason, everything else fails closed.
        fresh = date(2026, 12, 17)
        reason = "owner decision: no cooling window for OSS upgrades"
        dates = {"v1.38.0": "2026-12-16", "v1.38.1": "2026-12-16"}
        def exc_matrix(name, exceptions):
            path = p / name
            path.write_text(json.dumps({"schemaVersion": 2, "supportedRows": {}, "pinned": {}, "releaseDates": dates, "coolingExceptions": exceptions}), encoding="utf-8")
            return path
        m_exc = exc_matrix("matrix-exc.json", {"v1.38.0": {"decidedOn": "2026-12-17", "reason": reason}})
        c_exc = mod.check_cooling("v1.38.0", "", m_exc, False, "", today=fresh)
        if c_exc["result"] != "PASS" or "COOLING EXCEPTION" not in c_exc["reason"] or reason not in c_exc["reason"]:
            errs.append(f"cooling exception: exact version must PASS and log the reason: {c_exc}")
        if mod.check_cooling("v1.38.1", "", m_exc, False, "", today=fresh)["result"] != "FAIL":
            errs.append("cooling exception must not cover another fresh version")
        if mod.check_cooling("v1.38.2", "2026-12-16", m_exc, False, "", today=fresh)["result"] != "FAIL":
            errs.append("cooling exception must not cover an unlisted patch")
        if mod.check_cooling("v1.38.2", "", m_exc, False, "", today=fresh)["result"] != "FAIL":
            errs.append("cooling exception must not cover an unknown release date")
        for bad_name, bad_exc in (
            ("empty-reason", {"v1.38.0": {"decidedOn": "2026-12-17", "reason": "  "}}),
            ("missing-reason", {"v1.38.0": {"decidedOn": "2026-12-17"}}),
            ("missing-decided", {"v1.38.0": {"reason": reason}}),
            ("non-object", {"v1.38.0": reason}),
            ("decided-soon", {"v1.38.0": {"decidedOn": "soon", "reason": reason}}),
            ("decided-empty", {"v1.38.0": {"decidedOn": "", "reason": reason}}),
            ("decided-bad-calendar", {"v1.38.0": {"decidedOn": "2026-13-45", "reason": reason}}),
            ("decided-compact", {"v1.38.0": {"decidedOn": "20261217", "reason": reason}}),
            ("decided-future", {"v1.38.0": {"decidedOn": "2026-12-18", "reason": reason}}),
            ("minor-key", {"v1.38": {"decidedOn": "2026-12-17", "reason": reason}}),
            ("wildcard-key", {"v1.38.*": {"decidedOn": "2026-12-17", "reason": reason}}),
            ("unprefixed-key", {"1.38.0": {"decidedOn": "2026-12-17", "reason": reason}}),
        ):
            if mod.check_cooling("v1.38.0", "", exc_matrix(f"matrix-{bad_name}.json", bad_exc), False, "", today=fresh)["result"] != "FAIL":
                errs.append(f"cooling exception {bad_name} must fail closed")
        if mod.check_cooling("v1.38.0", "", m_exc, False, "", today=date(2026, 12, 24))["result"] != "PASS":
            errs.append("cooling exception: a matured version must PASS through the normal window")

        # Out-of-range pinned component -> FAIL
        m_bad = p / "matrix-bad.json"
        m_bad.write_text(
            json.dumps({
                "schemaVersion": 1,
                "supportedRows": {"1.36": {"istio": {"min": "1.31", "max": "1.32"}}},
                "pinned": {"istio": "1.30.1"},
            }),
            encoding="utf-8",
        )
        if mod.check_compat_matrix(m_bad, "v1.36.0")["result"] != "FAIL":
            errs.append("compat_matrix must FAIL when pinned component is below min")

        # 3. Deprecated metrics
        met = p / "metrics.txt"
        met.write_text(
            '# TYPE apiserver_requested_deprecated_apis gauge\n'
            'apiserver_requested_deprecated_apis{group="flowcontrol.apiserver.k8s.io",removed_release="1.36",resource="flowschemas",subresource="",version="v1beta3"} 4\n'
            'apiserver_requested_deprecated_apis{group="batch",removed_release="1.35",resource="cronjobs",subresource="",version="v1beta1"} 0\n',
            encoding="utf-8",
        )
        r36 = mod.parse_deprecated_metrics(met, "v1.36.0")
        if r36["result"] != "FAIL" or "flowschemas" not in r36["reason"]:
            errs.append(f"deprecated_apis v1.36.0 unexpected: {r36}")
        if mod.parse_deprecated_metrics(met, "v1.35.8")["result"] != "PASS":
            errs.append("deprecated_apis v1.35.8 should PASS when only removed_release=1.36 has count>0")

        # 4. OIDC ClusterConfiguration (v1beta4 list + v1beta3 map)
        cc4 = p / "cc-v1beta4.yaml"
        cc4.write_text(
            "apiVersion: kubeadm.k8s.io/v1beta4\nkind: ClusterConfiguration\napiServer:\n  extraArgs:\n"
            "  - {name: oidc-issuer-url, value: 'https://keycloak.local.narwhal.internal/realms/narwhal'}\n"
            "  - {name: oidc-client-id, value: kubernetes}\n"
            "  - {name: oidc-username-claim, value: preferred_username}\n"
            "  - {name: oidc-groups-claim, value: groups}\n"
            "  - {name: oidc-username-prefix, value: 'oidc:'}\n"
            "  - {name: oidc-groups-prefix, value: 'oidc:'}\n"
            "  - {name: oidc-ca-file, value: /etc/kubernetes/pki/oidc-ca.crt}\n",
            encoding="utf-8",
        )
        if mod.check_oidc_cluster_config(cc4)["result"] != "PASS":
            errs.append("oidc_config v1beta4 valid sample should PASS")

        cc3 = p / "cc-v1beta3.yaml"
        cc3.write_text(
            "apiVersion: kubeadm.k8s.io/v1beta3\nkind: ClusterConfiguration\napiServer:\n  extraArgs:\n"
            "    oidc-issuer-url: https://keycloak.local.narwhal.internal/realms/narwhal\n"
            "    oidc-client-id: kubernetes\n"
            "    oidc-username-claim: preferred_username\n"
            "    oidc-groups-claim: groups\n"
            "    oidc-username-prefix: 'oidc:'\n"
            "    oidc-groups-prefix: 'oidc:'\n"
            "    oidc-ca-file: /etc/kubernetes/pki/oidc-ca.crt\n",
            encoding="utf-8",
        )
        if mod.check_oidc_cluster_config(cc3)["result"] != "PASS":
            errs.append("oidc_config v1beta3 valid sample should PASS")
        if mod.check_oidc_cluster_config(cc3, "v1.36.8")["result"] != "PASS":
            errs.append("oidc_config v1beta3 should PASS on v1.36.8")
        cc3_137 = mod.check_oidc_cluster_config(cc3, "v1.37.0")
        if cc3_137["result"] != "FAIL" or "v1beta3" not in cc3_137["reason"]:
            errs.append(f"oidc_config v1beta3 must FAIL for v1.37.0+, got: {cc3_137}")
        if mod.check_oidc_cluster_config(cc4, "v1.37.0")["result"] != "PASS":
            errs.append("oidc_config v1beta4 should PASS on v1.37.0")

        cc_miss = p / "cc-miss.yaml"
        cc_miss.write_text(cc4.read_text(encoding="utf-8").replace("oidc-groups-claim", "other-flag"), encoding="utf-8")
        if mod.check_oidc_cluster_config(cc_miss)["result"] != "FAIL":
            errs.append("oidc_config missing flag should FAIL")

        # 5. Hardening persistence diff
        hdir = p / "hardening/master-1/manifests"
        pdir = p / "hardening/master-1/patches"
        hdir.mkdir(parents=True)
        pdir.mkdir(parents=True)
        (hdir / "kube-controller-manager.yaml").write_text(
            "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n  - name: kube-controller-manager\n    command:\n"
            "    - kube-controller-manager\n    - --terminated-pod-gc-threshold=12500\n",
            encoding="utf-8",
        )
        h_fail = mod.check_hardening_persistence(cc4, p / "hardening")
        if h_fail["result"] != "FAIL" or "--terminated-pod-gc-threshold=12500" not in h_fail["reason"]:
            errs.append(f"hardening_persistence should FAIL naming unpersisted flag, got: {h_fail}")
        (pdir / "kube-controller-manager+strategic.yaml").write_text(
            "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n  - name: kube-controller-manager\n    command:\n"
            "    - --terminated-pod-gc-threshold=12500\n",
            encoding="utf-8",
        )
        if mod.check_hardening_persistence(cc4, p / "hardening")["result"] != "PASS":
            errs.append("hardening_persistence should PASS once flag is present in /etc/kubernetes/patches")

        # 6. kube-bench record comparison (D-K8SUP-KUBE-BENCH)
        kb_before = p / "kb-before.json"
        kb_after_ok = p / "kb-after-ok.json"
        kb_after_reg = p / "kb-after-reg.json"
        kb_before.write_text(json.dumps({
            "node": "master-1", "status": "complete", "kubernetesVersion": "v1.35.7",
            "totals": {"pass": 10, "fail": 1}, "results": [{"controlId": "1.1.1", "status": "FAIL"}],
        }), encoding="utf-8")
        kb_after_ok.write_text(json.dumps({
            "node": "master-1", "status": "complete", "kubernetesVersion": "v1.35.8",
            "totals": {"pass": 10, "fail": 1}, "results": [{"controlId": "1.1.1", "status": "FAIL"}],
        }), encoding="utf-8")
        kb_after_reg.write_text(json.dumps({
            "node": "master-1", "status": "complete", "kubernetesVersion": "v1.35.8",
            "totals": {"pass": 9, "fail": 2}, "results": [{"controlId": "1.1.1", "status": "FAIL"}, {"controlId": "1.2.1", "status": "FAIL"}],
        }), encoding="utf-8")
        if mod.compare_kube_bench_records(kb_before, kb_after_ok, "v1.35.8")["result"] != "PASS":
            errs.append("kube_bench_compare should PASS when no new FAIL controls appear")
        kb_reg = mod.compare_kube_bench_records(kb_before, kb_after_reg, "v1.35.8")
        if kb_reg["result"] != "FAIL" or "1.2.1" not in kb_reg["reason"]:
            errs.append(f"kube_bench_compare must FAIL naming regressed control 1.2.1: {kb_reg}")

        # 7. Report build + 512 KiB size cap + last<Phase> preservation
        spec_apply = p / "spec-apply.json"
        spec_apply.write_text(
            json.dumps({
                "phase": "apply",
                "result": "PASS",
                "startedAt": "2026-12-09T01:00:00Z",
                "finishedAt": "2026-12-09T01:05:00Z",
                "currentVersion": "v1.35.7",
                "targetVersion": "v1.35.8",
                "controlPlaneCount": 1,
                "nodes": [],
                "gates": [{"id": "apply_m1", "result": "PASS", "reason": "ok"}],
                "backupDir": "/var/lib/narwhal/k8s-upgrade/run.1",
            }),
            encoding="utf-8",
        )
        r_apply, c_apply, p_apply = p / "rep-a.json", p / "cm-ca.json", p / "cm-pa.json"
        mod.build_report(spec_apply, r_apply, c_apply, p_apply, "1")

        spec_p = p / "spec.json"
        spec_p.write_text(
            json.dumps({
                "phase": "preflight",
                "result": "FAIL",
                "startedAt": "2026-12-09T02:00:00Z",
                "finishedAt": "2026-12-09T02:00:01Z",
                "currentVersion": "v1.35.8",
                "targetVersion": "v1.36.0",
                "controlPlaneCount": 1,
                "nodes": [],
                "gates": [{"id": "huge", "result": "FAIL", "reason": "x" * (600 * 1024)}],
                "backupDir": "",
            }),
            encoding="utf-8",
        )
        r_out, c_out, p_out = p / "rep.json", p / "cm-c.json", p / "cm-p.json"
        mod.build_report(spec_p, r_out, c_out, p_out, "42", c_apply)
        if len(r_out.read_bytes()) > 512 * 1024:
            errs.append("build_report failed to enforce 512 KiB size cap")
        rep_obj = json.loads(r_out.read_text(encoding="utf-8"))
        if (rep_obj.get("lastApply") or {}).get("backupDir") != "/var/lib/narwhal/k8s-upgrade/run.1":
            errs.append("build_report failed to preserve lastApply when preflight ran afterwards")
        cm_obj = json.loads(c_out.read_text(encoding="utf-8"))
        if cm_obj["metadata"]["name"] != "narwhal-k8s-upgrade-report":
            errs.append("build_report ConfigMap name mismatch")
        patch_obj = json.loads(p_out.read_text(encoding="utf-8"))
        if patch_obj["metadata"].get("resourceVersion") != "42":
            errs.append("build_report patch missing resourceVersion")

        # 8. Cluster-keyed state isolation + per-node step tracking
        st_path = p / "state.json"
        k1 = mod.cluster_key_for_url("https://192.168.56.100:6443")
        k2 = mod.cluster_key_for_url("https://10.0.0.10:6443")
        if k1 == k2:
            errs.append("cluster_key_for_url collided for distinct server URLs")
        mod.state_cmd("init", st_path, [k1, "run.1", "/var/lib/narwhal/k8s-upgrade/run.1", "v1.35.7", "v1.35.8", "https://192.168.56.100:6443"])
        mod.state_cmd("init", st_path, [k2, "run.2", "/var/lib/narwhal/k8s-upgrade/run.2", "v1.34.1", "v1.35.0", "https://10.0.0.10:6443"])
        mod.state_cmd("mark-step", st_path, [k1, "master-1", "packages", "done"])
        st_root = json.loads(st_path.read_text(encoding="utf-8"))
        if st_root["clusters"][k1]["nodeSteps"]["master-1"]["completed"] != ["packages"] or st_root["clusters"][k2]["nodeSteps"] != {}:
            errs.append("state_cmd failed to isolate per-cluster state or record node step")
        # N1: per-node rollbacks accumulate and close the run once they cover the recorded node set.
        k3 = mod.cluster_key_for_url("https://10.9.9.9:6443")
        mod.state_cmd("init", st_path, [k3, "run.3", "/b/run.3", "v1.35.7", "v1.35.8", "https://10.9.9.9:6443", "1", "master-1,worker-1"])
        mod.state_cmd("mark-rolled-back", st_path, [k3, "worker-1"])
        if k3 not in json.loads(st_path.read_text(encoding="utf-8"))["clusters"]:
            errs.append("mark-rolled-back must keep the run while a node of allNodes is not restored")
        mod.state_cmd("mark-rolled-back", st_path, [k3, "master-1"])
        if k3 in json.loads(st_path.read_text(encoding="utf-8"))["clusters"]:
            errs.append("mark-rolled-back must clear the run once rolledBackNodes covers allNodes")
        mod.state_cmd("clear", st_path, [k1])
        st_after_clear = json.loads(st_path.read_text(encoding="utf-8"))
        if k1 in st_after_clear["clusters"] or k2 not in st_after_clear["clusters"]:
            errs.append("state_cmd clear must delete only the target cluster entry")
    return errs


# Behavioural mutations applied to temporary copies of k8s-upgrade.py / k8s-upgrade-state.py
BEHAVIOR_MUTATIONS = [
    ("one-minor allows +2 skip", HELPER, "if tgt[1] == cur[1] + 1:", "if tgt[1] >= cur[1] + 1:"),
    ("kubelet_skew allows missing CLI nodes", HELPER, "if missing_from_cli:\n        problems.append", "if False:\n        problems.append"),
    ("cooling accepts unknown date", HELPER, 'if not raw_date:\n        return {\n            "result": "FAIL",', 'if not raw_date:\n        return {\n            "result": "PASS",'),
    ("cooling threshold weakened", HELPER, "COOLING_DAYS = 7", "COOLING_DAYS = 1"),
    ("cooling exception ignored", HELPER, "if exc is not None:", "if False:"),
    ("cooling exception accepts empty reason", HELPER, "if not exc_reason or not decided_on:", "if False:"),
    ("cooling exception accepts non-date decidedOn", HELPER, "if decided_date is None or decided_date > now_date:", "if False:"),
    ("cooling exception accepts future decidedOn", HELPER, "if decided_date is None or decided_date > now_date:", "if decided_date is None:"),
    ("cooling exception matches by prefix", HELPER, "exc = exceptions.get(target) if isinstance(exceptions, dict) else None", "exc = next((v for k, v in exceptions.items() if target.startswith(k)), None) if isinstance(exceptions, dict) else None"),
    ("deprecated_apis skips metric check", HELPER, "if rem is not None and rem <= tgt_mm:", "if False:"),
    ("oidc_config accepts missing oidc key", HELPER, "if set(oidc_keys) != set(OIDC_ALL_KEYS):", "if False:"),
    ("oidc_config accepts removed v1beta3 on v1.37+", HELPER, "and tgt_ver >= (1, 37, 0)", "and False"),
    ("hardening_persistence ignores unpersisted flag", HELPER, "if not in_cc and not in_patch:", "if False:"),
    ("kube_bench_compare ignores regression", HELPER, "if regressions or after_fail_cnt > before_fail_cnt:", "if False:"),
    ("report ConfigMap name changed", STATE_HELPER, '"name": "narwhal-k8s-upgrade-report"', '"name": "other-cm"'),
    ("report 512 KiB cap removed", STATE_HELPER, "512 * 1024", "10 * 1024 * 1024"),
    ("report loses lastApply on preflight", STATE_HELPER, "history = _extract_existing_history(existing_cm_path)", "history = {}"),
    ("state cluster key constant", STATE_HELPER, "return hashlib.sha256(norm.encode(\"utf-8\")).hexdigest()[:16]", "return \"shared\""),
    ("state clear no-op", STATE_HELPER, "if ckey in root_st[\"clusters\"]:\n                del root_st[\"clusters\"][ckey]", "if ckey in root_st[\"clusters\"]:\n                pass"),
    ("per-node rollbacks never close the run", STATE_HELPER, "if run_nodes and run_nodes <= set(rolled) | set(rest):", "if False:"),
    ("mirror_pods ignores image tag", HELPER, "if not tag or tag != expected_ver:", "if False:"),
    ("apiserver_image ignores tag", HELPER, "if not tag or tag != target:", "if False:"),
    ("schedulable ignores taints", HELPER, 'if isinstance(taint, dict) and taint.get("effect") in ("NoSchedule", "NoExecute"):', "if False:"),
]

STATIC_MUTATIONS = [
    ("entry set -euo pipefail removed", ENTRY, "set -euo pipefail", "set -e"),
    ("node set -euo pipefail removed", NODE, "set -euo pipefail", "set -e"),
    ("D-K8SUP-NOCONTROLLER removed", ENTRY, "D-K8SUP-NOCONTROLLER", "D-OTHER"),
    ("D-K8SUP-ONE-MINOR removed", ENTRY, "D-K8SUP-ONE-MINOR", "D-OTHER"),
    ("D-K8SUP-COOLING removed", ENTRY, "D-K8SUP-COOLING", "D-OTHER"),
    ("D-K8SUP-IMAGES removed", ENTRY, "D-K8SUP-IMAGES", "D-OTHER"),
    ("D-K8SUP-REPORT removed", ENTRY, "D-K8SUP-REPORT", "D-OTHER"),
    ("D-K8SUP-DEPRECATED removed", ENTRY, "D-K8SUP-DEPRECATED", "D-OTHER"),
    ("D-K8SUP-SINGLE removed", ENTRY, "D-K8SUP-SINGLE", "D-OTHER"),
    ("D-K8SUP-KUBE-BENCH removed", ENTRY, "D-K8SUP-KUBE-BENCH", "D-OTHER"),
    ("D-K8SUP-ROLLBACK removed", ENTRY, "D-K8SUP-ROLLBACK", "D-OTHER"),
    ("real exit code masked", LIB, 'exit "$real_rc"', "exit 0"),
    ("ssh printf %q quoting removed", LIB, "printf -v q '%q' \"$item\"", "q=\"$item\""),
    ("strict --target validation removed", ENTRY, "^v[0-9]+\\.[0-9]+\\.[0-9]+$", ".*"),
    ("single-CP guard removed", ENTRY, "CONTROL_PLANE_COUNT == 1", "CONTROL_PLANE_COUNT == 99"),
    ("deprecated /metrics check removed", ENTRY, "get --raw /metrics", "get pods"),
    ("preflight writes apt source", NODE, "check-packages)", "check-packages)\n    echo x > /etc/apt/sources.list.d/k.list"),
    ("preflight pulls images", NODE, "check-images)", "check-images)\n    crictl pull foo"),
    ("apply drops --patches", NODE, 'patch_flag=(--patches "$PATCHES_DIR")', "patch_flag=()"),
    ("rollback auto-runs etcdutl", NODE, 'echo "  2. sudo etcdutl snapshot restore', 'sudo etcdutl snapshot restore'),
    ("check-images mixes stderr via 2>&1", NODE, '2>"$img_err_file"', '2>&1'),
    ("instance-config backup removed", NODE, "instance-config.yaml", "other-cfg.yaml"),
    ("state lock removed", LIB, "state.json.lock", "state.nolock"),
    ("drain uses --request-timeout kube", ENTRY, "kube_long drain", "kube drain"),
    ("verify drops post_server_version", VERIFY, "post_server_version", "post_other_gate"),
    ("verify drops post_kubelet_skew", VERIFY, "post_kubelet_skew", "post_other_gate"),
    ("verify drops kube-bench cleanup", VERIFY, "--cascade=background", "--cascade=orphan"),
    ("rollback drops state clear", VERIFY, "state clear", "state noop"),
    ("dir safety back to uid-only mode check", NODE, "stat -c '%u %g %a'", "stat -c '%u %a'"),
    ("rollback preflight call removed", NODE, 'rollback_preflight "$bdir" || exit 1', 'true'),
    ("D-K8SUP-DIRSAFE removed", NODE, "D-K8SUP-DIRSAFE", "D-OTHER"),
    ("D-K8SUP-HARDEN removed", NODE, "D-K8SUP-HARDEN", "D-OTHER"),
    ("D-K8SUP-KUBEADM-RETRY removed", NODE, "D-K8SUP-KUBEADM-RETRY", "D-OTHER"),
    ("hardening after package install removed", NODE, "harden_node_files || exit 1", "true"),
    ("hardening after rollback package restore removed", NODE, "&& harden_node_files", "&& true"),
    ("kubeadm apply retry removed", NODE, "kubeadm_upgrade_retry_once kubeadm upgrade apply", "kubeadm upgrade apply"),
    ("kubeadm node retry removed", NODE, "kubeadm_upgrade_retry_once kubeadm upgrade node", "kubeadm upgrade node"),
    ("post_node_file_modes gate removed", VERIFY, "post_node_file_modes", "post_other_gate"),
    ("rollback_node_file_modes gate removed", VERIFY, "rollback_node_file_modes", "rollback_other_gate"),
    ("retry wait not passed to node", LIB, "K8S_RETRY_WAIT_SECS", "K8S_OTHER"),
    ("unpublished report save removed", LIB, "unpublished-report-", "other-report-"),
    ("D-K8SUP-LOCK removed", NODE, "D-K8SUP-LOCK", "D-OTHER"),
    ("D-K8SUP-FINISHED removed", ENTRY, "D-K8SUP-FINISHED", "D-OTHER"),
    ("node flock removed", LIB, "flock -n -E 75", "env"),
    ("setsid fallback removed", LIB, "setsid -w", "env"),
    ("noninteractive apt removed", NODE, "export DEBIAN_FRONTEND=noninteractive", "true"),
    ("dpkg audit preflight action removed", NODE, "check-pkg-audit)", "check-other)"),
    ("dpkg audit rollback gate removed", NODE, 'out=$(dpkg_audit_problems)\n', 'out=""\n'),
    ("harden unit preflight gate removed", ENTRY, "add_gate harden_unit PASS", "add_gate other_unit PASS"),
    ("version consistency gate removed", ENTRY, "add_gate version_consistency FAIL", "add_gate version_other FAIL"),
    ("stale wording on any absent node", ENTRY, "if ((${#NODES[@]} > 0 && absent == ${#NODES[@]})); then", "if ((present == 0 && absent > 0)); then"),
    ("empty node list called stale", ENTRY, "if ((${#NODES[@]} > 0 && absent == ${#NODES[@]})); then", "if ((absent == ${#NODES[@]})); then"),
    ("unreachable nodes not counted", ENTRY, "else unreachable=$((unreachable + 1)); fi", "fi"),
    ("unreachable count dropped from gate", ENTRY, "${unreach_note}; use", "; use"),
    ("unfinished run guard removed", ENTRY, "refuse_unfinished_run; then", "true; then"),
    ("finished mark removed", ENTRY, "state mark-finished", "state mark-other"),
    ("etcd staging space check removed", NODE, "/var/lib/etcd; do", "; do"),
    ("rollback clears state before restoring", VERIFY, "  local ok_nodes=() cross_minor=0", "  python3 \"$HELPER\" state clear \"$STATE_DIR/state.json\" \"$CLUSTER_STATE_KEY\" || true\n  local ok_nodes=() cross_minor=0"),
    ("signal hint only current node", ENTRY, "    print_applied_rollback_hints \"$BACKUP_DIR\"\n  fi\n  exit \"$code\"", "  fi\n  exit \"$code\""),
    ("mark-step failure ignored", ENTRY, "cannot record step", "ignored step"),
    ("cluster key failure ignored in preflight", ENTRY, "if ! cluster_state_key; then\n    add_gate cluster_state_key FAIL \"cannot derive the cluster state key (python3 helper failed)\"\n    return 1\n  fi\n  for m in", "cluster_state_key\n  for m in"),
    ("conformance first-*.sh restored", VERIFY, '[[ -f "$CONFORMANCE_DIR/$CONFORMANCE_RUNNER" ]]', 'for cand in "$CONFORMANCE_DIR"/*.sh; do [[ -f "$cand" ]]; done && [[ -f "$CONFORMANCE_DIR/$CONFORMANCE_RUNNER" ]]'),
    ("cross-minor note removed", VERIFY, "cross-minor rollback", "same-minor rollback"),
    ("state dir chmod removed", LIB, "chmod 700 \"$STATE_DIR\"", "true"),
    ("all-nodes rollback hint removed", LIB, "ROLLBACK ALL-NODES COMMAND:", "ROLLBACK COMMAND:"),
    ("run node set not recorded", ENTRY, '"$drain_flag" "$(cluster_node_names_csv)"', '"$drain_flag"'),
    ("subset rollback marks whole cluster", VERIFY, "state mark-rolled-back", "state clear"),
    ("patches .absent handling removed", NODE, ".absent", ".ignored"),
    ("runbook schema field removed", DOC_RUNBOOK, "`lastApply`", "`applyReport`"),
    ("operations.md drops script call", DOC_OPS, "scripts/ops/upgrade-k8s.sh", "manual-steps"),
    ("operations.md reintroduces manual apply", DOC_OPS, "scripts/ops/upgrade-k8s.sh", "scripts/ops/upgrade-k8s.sh\nsudo kubeadm upgrade apply v1.36.0"),
    ("operations.md drops OIDC rationale", DOC_OPS, "D-KUBEADM-CONFIG-OIDC", "D-OTHER"),
    ("upgrade-orchestration Wave 0 pointer removed", DOC_ORCH, "scripts/ops/upgrade-k8s.sh", "manual-k8s"),
    ("R471b registration removed", REG, "check R471b ", "# check R471b "),
    ("1.36 matrix row removed", MATRIX, '    "1.36": {\n      "cilium"', '    "1.35x": {\n      "cilium"'),
    ("1.36 kubeadm etcd row removed", KUBEADM_IMAGES, "1.36\tregistry.k8s.io/etcd:", "1.35\tregistry.k8s.io/etcd:"),
    ("1.37 matrix row removed", MATRIX, '    "1.37": {\n      "cilium"', '    "1.35y": {\n      "cilium"'),
    ("1.37 kubeadm etcd row removed", KUBEADM_IMAGES, "1.37\tregistry.k8s.io/etcd:", "1.35\tregistry.k8s.io/etcd:"),
    ("1.38 matrix row removed", MATRIX, '    "1.38": {\n      "cilium"', '    "1.35z": {\n      "cilium"'),
    ("1.38 kubeadm etcd row removed", KUBEADM_IMAGES, "1.38\tregistry.k8s.io/etcd:", "1.35\tregistry.k8s.io/etcd:"),
    ("APT path no longer per target minor", NODE, "core:/stable:/v${target_minor}/deb/Release.key", "core:/stable:/v1.35/deb/Release.key"),
]


def run_behavior_mutations(texts: dict[str, str]) -> str | None:
    for label, key, old, new in BEHAVIOR_MUTATIONS:
        if old not in texts[key]:
            return f"FAIL: R471 behavior mutation setup missing {old!r} in {key} ({label})"
        with tempfile.TemporaryDirectory() as td:
            tdir = Path(td)
            shutil.copy2(ROOT / HELPER, tdir / "k8s-upgrade.py")
            shutil.copy2(ROOT / STATE_HELPER, tdir / "k8s-upgrade-state.py")
            target_name = "k8s-upgrade.py" if key == HELPER else "k8s-upgrade-state.py"
            (tdir / target_name).write_text(texts[key].replace(old, new, 1), encoding="utf-8")
            mutated_mod = load_helper(tdir / "k8s-upgrade.py")
            if not check_pure_logic(mutated_mod):
                return f"FAIL: R471 behavior mutation not rejected: {label}"
    return None


def main() -> int:
    texts = load_texts(ROOT)
    errs = check_static(texts) + check_pure_logic()
    if errs:
        print("FAIL: R471 k8s upgrade static/unit checks:", file=sys.stderr)
        for e in errs:
            print(f"  - {e}", file=sys.stderr)
        return 1
    if "--mutation-verify" in sys.argv:
        for label, key, old, new in STATIC_MUTATIONS:
            mutated = copy.deepcopy(texts)
            if old not in mutated[key]:
                print(f"FAIL: R471 mutation setup missing {old!r} in {key} ({label})", file=sys.stderr)
                return 1
            mutated[key] = mutated[key].replace(old, new)
            if not check_static(mutated):
                print(f"FAIL: R471 static mutation not rejected: {label}", file=sys.stderr)
                return 1
        berr = run_behavior_mutations(texts)
        if berr:
            print(berr, file=sys.stderr)
            return 1
        total = len(STATIC_MUTATIONS) + len(BEHAVIOR_MUTATIONS)
        print(f"PASS: R471 k8s upgrade static contract + pure logic ({len(STATIC_MUTATIONS)} static + {len(BEHAVIOR_MUTATIONS)} behavioural = {total} mutations rejected)")
    else:
        print("PASS: R471 k8s upgrade static contract + pure logic")
    return 0


if __name__ == "__main__":
    sys.exit(main())
