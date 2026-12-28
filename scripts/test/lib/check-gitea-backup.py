#!/usr/bin/env python3
"""R521 (#1207): daily encrypted backup of Gitea persistent storage (devtools/gitea-backup).

Verifies:
  1. Static contract of Argo CD Application, CronJob devtools/gitea-backup, isolation labels, ambient mesh
     posture (no dataplane-mode opt-out), Velero exclusions, resource limits, pinned images & RECIPIENT_FPR,
     S3 identity without Read/Tagging, bucket creation, storage-ingress-policy, devtools-egress, quota
     headroom, upgrade-waves registration, recipient sync & activation helpers, Phase 2 & verify scripts,
     and runbook/README/policy docs (with every required runtime tool verified present).
  2. Prometheus alerts (GiteaBackupStale 26h, GiteaBackupJobFailed, GiteaBackupAbsent): pinned expressions
     always checked (for runners without promtool) plus promtool unit test cases when promtool is available.
  3. Real execution of the manifest's extracted `archive` and `encrypt` scripts against a temp PVC tree
     with a real bare git repository and an on-the-fly 3072-bit RSA recipient certificate:
     - happy path -> CMS decrypt -> verify manifest (UTC, counts, per-file sha256), modes preserved (0600),
       real `git fsck --full` passes on restored repo, excluded paths absent, plaintext removed from `work`
     - retries up to 3 times on torn copy/concurrent repo change and fails after 3 bad attempts
     - fails cleanly on missing gitea/conf/app.ini or zero *.git repositories
     - encrypt fails cleanly (leaving zero plaintext) on corrupt gzip, mismatched/bad handover sha256,
       private key in recipient, RSA < 3072, EC key, expiring cert, wrong RECIPIENT_FPR
  4. Real execution of `upload` script against stubbed aws: happy upload, SHA-256 logged before retention,
     14-day / KEEP_MIN=14 retention (old deleted only past 14, young preserved, foreign untouched), ETag mismatch
     and missing listing fail before deletion/OK log.
  5. Stateful fake-kubectl behavioral checks for `openbao_backup_sync_recipient`, `openbao_backup_check_activation`,
     Phase 2 snippet, `verify-backup.sh --section=gitea`, and `verify-cluster.sh`.
  6. `--mutation-verify` rejecting mutations across every enforced invariant.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import atexit
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
from typing import Callable
import yaml

from hang_timeout import HANG_TIMEOUT

ROOT = Path(__file__).resolve().parents[3]
MANIFEST = "gitops/resources/gitea-backup.yaml"
APP = "gitops/charts/narwhal-apps/templates/gitea-backup.yaml"
OPENBAO = "gitops/resources/openbao-backup.yaml"
ETCD_BK = "gitops/resources/etcd-backup.yaml"
ALERTS = "gitops/resources/prometheus-alerts.yaml"
NETPOL = "gitops/resources/storage-ingress-policy.yaml"
DEVTOOLS_NP = "gitops/resources/network-policies.yaml"
QUOTAS = "gitops/resources/namespace-quotas.yaml"
WAVES = "docs/common/upgrade-waves.json"
LIB = "scripts/common/lib.sh"
LIB_ACT = "scripts/common/lib-openbao-backup.sh"
STORAGE = "scripts/cluster/08-4-storage.sh"
PHASE2 = "scripts/cluster/06-phase2-start.sh"
GITEA_SH = "scripts/cluster/12-gitea.sh"
VERIFY_BACKUP = "scripts/test/verify-backup.sh"
VERIFY_CLUSTER = "scripts/test/verify-cluster.sh"
IMAGES = "scripts/airgap/images.txt"
RUNBOOK = "docs/runbooks/gitea-backup.md"
DR_DOC = "docs/vagrant/disaster-recovery.md"
POLICY = "docs/common/storage-protection-policy.md"
README = "README.md"
README_KO = "README-ko.md"

CHECK_FILES = (
    MANIFEST, APP, OPENBAO, ETCD_BK, ALERTS, NETPOL, DEVTOOLS_NP, QUOTAS,
    WAVES, LIB, LIB_ACT, STORAGE, PHASE2, GITEA_SH, VERIFY_BACKUP,
    VERIFY_CLUSTER, IMAGES, RUNBOOK, DR_DOC, POLICY, README, README_KO,
)

JOB_SEL = '{namespace="devtools",cronjob="gitea-backup"}'
STALE_EXPR = (
    f"( ( (time() - max by (namespace, cronjob) (kube_cronjob_status_last_successful_time{JOB_SEL}) > 93600) "
    f"and on (namespace, cronjob) (max by (namespace, cronjob) (kube_cronjob_status_last_successful_time{JOB_SEL}) > 0) ) "
    f"or ( (time() - max by (namespace, cronjob) (kube_cronjob_created{JOB_SEL}) > 93600) "
    f"unless on (namespace, cronjob) (max by (namespace, cronjob) (kube_cronjob_status_last_successful_time{JOB_SEL}) > 0) ) )"
)
FAILED_EXPR = (
    f"( max by (namespace, cronjob) (kube_cronjob_status_last_schedule_time{JOB_SEL}) "
    f"> max by (namespace, cronjob) (kube_cronjob_status_last_successful_time{JOB_SEL}) ) "
    f"or ( max by (namespace, cronjob) (kube_cronjob_status_last_schedule_time{JOB_SEL}) > 0 "
    f"unless on (namespace, cronjob) (max by (namespace, cronjob) (kube_cronjob_status_last_successful_time{JOB_SEL}) > 0) )"
)
ABSENT_EXPR = f"absent(kube_cronjob_created{JOB_SEL})"

REQUIRED_TOOLS = ("git", "openssl", "tar", "gzip", "sha256sum", "md5sum", "jq")


def ensure_tools() -> None:
    missing = [t for t in REQUIRED_TOOLS if not shutil.which(t)]
    assert not missing, f"missing required runtime tool(s): {', '.join(missing)}"


def container_by(cj: dict, name: str, init: bool = True) -> dict:
    spec = cj["spec"]["jobTemplate"]["spec"]["template"]["spec"]
    for c in spec["initContainers" if init else "containers"]:
        if c["name"] == name:
            return c
    raise AssertionError(f"missing container {name}")


def container_script(cj: dict, name: str, init: bool = True) -> str:
    cmd = container_by(cj, name, init=init)["command"]
    assert cmd[:2] == ["/bin/sh", "-ec"], f"{name} unexpected command {cmd[:2]}"
    return cmd[2]


def check_static(root: Path) -> None:
    app = (root / APP).read_text(encoding="utf-8")
    app_doc = yaml.safe_load(app.replace("{{ .Values.repoURL }}", "https://example.invalid/repo.git"))
    assert app_doc["kind"] == "Application"
    assert app_doc["metadata"]["name"] == "gitea-backup"
    assert app_doc["metadata"]["namespace"] == "devtools"
    assert app_doc["metadata"]["annotations"]["argocd.argoproj.io/sync-wave"] == "5"
    assert app_doc["spec"]["project"] == "platform"
    assert app_doc["spec"]["destination"]["namespace"] == "devtools"
    assert app_doc["spec"]["source"]["path"] == "resources"
    assert app_doc["spec"]["source"]["directory"]["include"] == "gitea-backup.yaml"
    sync_opts = set(app_doc["spec"]["syncPolicy"]["syncOptions"])
    assert {"CreateNamespace=true", "ServerSideApply=true"} <= sync_opts
    assert app_doc["spec"]["syncPolicy"]["automated"] == {"prune": True, "selfHeal": True}

    cj = yaml.safe_load((root / MANIFEST).read_text(encoding="utf-8"))
    assert cj["kind"] == "CronJob"
    assert cj["metadata"]["name"] == "gitea-backup" and cj["metadata"]["namespace"] == "devtools"
    spec = cj["spec"]
    assert spec["schedule"] == "40 2 * * *"
    assert spec["timeZone"] == "Etc/UTC"
    assert spec["concurrencyPolicy"] == "Replace"
    assert spec["startingDeadlineSeconds"] == 1200
    assert spec["successfulJobsHistoryLimit"] == 1
    assert spec["failedJobsHistoryLimit"] == 3

    job_spec = spec["jobTemplate"]["spec"]
    assert job_spec["backoffLimit"] == 1
    assert job_spec["activeDeadlineSeconds"] == 1200
    assert job_spec["ttlSecondsAfterFinished"] == 86400
    manifest_txt = (root / MANIFEST).read_text(encoding="utf-8")
    assert "backoffLimit" in manifest_txt and "second upload" in manifest_txt.lower() and "accepted" in manifest_txt.lower(), \
        "manifest must document in a comment that backoffLimit: 1 causing a second upload on degraded same-day run is accepted"

    arch_sc = container_script(cj, "archive")
    for inc in ("lfs", "custom", "gitea/lfs", "gitea/public", "gitea/templates"):
        assert re.search(rf"(?:^|[\s\"']){re.escape(inc)}(?:[\s\"']|$)", arch_sc), f"archive missing include {inc!r}"
    for exc in ("queues", "tmp", "home", "repo-archive", "indexers", "sessions", "log"):
        assert re.search(rf"(?:^|[\s\"'|]){re.escape(exc)}(?:[\s\"'|)]|$)", arch_sc), f"archive missing exclude {exc!r}"
    assert "for-each-ref" in arch_sc, "archive must check git for-each-ref before/after/copy"
    assert "not_included=" in arch_sc and "fsck_failed=" in arch_sc, "archive must emit not_included= and fsck_failed="

    tpl_meta = job_spec["template"]["metadata"]
    tpl_labels = tpl_meta.get("labels", {})
    cj_labels = cj["metadata"].get("labels", {})
    for lbls in (cj_labels, tpl_labels):
        assert lbls.get("app") != "gitea" and lbls.get("app.kubernetes.io/name") != "gitea", lbls
    assert tpl_labels.get("app.kubernetes.io/name") == "gitea-backup"
    assert tpl_labels.get("velero.io/exclude-from-backup") == "true"
    assert "istio.io/dataplane-mode" not in tpl_labels, "must join devtools ambient mesh (STRICT mTLS)"
    assert tpl_meta.get("annotations", {}).get("backup.velero.io/backup-volumes-excludes") == "work,out"

    ps = job_spec["template"]["spec"]
    assert ps["restartPolicy"] == "Never" and ps["automountServiceAccountToken"] is False
    assert ps["securityContext"] == {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}}
    assert "fsGroup" not in ps["securityContext"]

    # Images & parity with 12-gitea.sh, openbao-backup.yaml, etcd-backup.yaml, and images.txt
    listed = {l.strip() for l in (root / IMAGES).read_text(encoding="utf-8").splitlines()
              if l.strip() and not l.startswith("#")}
    gitea_sh = (root / GITEA_SH).read_text(encoding="utf-8")
    m_ver = re.search(r'^GITEA_VERSION="\$\{GITEA_VERSION:-v([^"}]+)\}"', gitea_sh, re.M)
    assert m_ver, "GITEA_VERSION default missing in 12-gitea.sh"
    want_gitea_img = f"docker.gitea.com/gitea:{m_ver.group(1)}-rootless"

    openbao = next(d for d in yaml.safe_load_all((root / OPENBAO).read_text(encoding="utf-8"))
                   if isinstance(d, dict) and d.get("kind") == "CronJob")
    etcd = yaml.safe_load((root / ETCD_BK).read_text(encoding="utf-8"))
    openbao_ps = openbao["spec"]["jobTemplate"]["spec"]["template"]["spec"]
    openbao_c = next(c for c in openbao_ps.get("initContainers", []) + openbao_ps["containers"]
                     if any(e.get("name") == "RECIPIENT_FPR" for e in c.get("env", [])))
    openbao_fpr = next(e["value"] for e in openbao_c["env"] if e["name"] == "RECIPIENT_FPR")
    etcd_enc = container_by(etcd, "encrypt")
    etcd_up = container_by(etcd, "upload", init=False)

    arch = container_by(cj, "archive")
    enc = container_by(cj, "encrypt")
    up = container_by(cj, "upload", init=False)

    assert arch["image"] == want_gitea_img, f"{arch['image']} != {want_gitea_img}"
    assert enc["image"] == openbao_c["image"] == etcd_enc["image"]
    assert up["image"] == etcd_up["image"]
    for c in (arch, enc, up):
        assert c["image"] in listed, f"{c['image']} missing from images.txt"
        sc = c["securityContext"]
        assert sc["allowPrivilegeEscalation"] is False
        assert sc["readOnlyRootFilesystem"] is True
        assert sc["runAsNonRoot"] is True
        assert sc["capabilities"]["drop"] == ["ALL"]
        env_map = {e["name"]: e.get("value") for e in c.get("env", [])}
        assert str(env_map.get("HOME", "")).startswith("/tmp"), f"{c['name']} needs writable HOME under /tmp"

    assert arch["securityContext"]["runAsUser"] == 1000 and arch["securityContext"]["runAsGroup"] == 1000
    assert enc["securityContext"]["runAsUser"] == 1000 and enc["securityContext"]["runAsGroup"] == 1000
    assert up["securityContext"]["runAsUser"] == 10100 and up["securityContext"]["runAsGroup"] == 10100

    enc_fpr = next(e["value"] for e in enc["env"] if e["name"] == "RECIPIENT_FPR")
    assert enc_fpr == openbao_fpr, "RECIPIENT_FPR must match openbao-backup.yaml"

    up_env = {e["name"]: e["value"] for e in up["env"]}
    assert up_env["S3_ENDPOINT"] == "http://seaweedfs-s3.storage.svc.cluster.local:8333"
    assert up_env["BUCKET"] == "gitea-backup"
    assert up_env["KEEP_DAYS"] == "14" and up_env["KEEP_MIN"] == "14"

    # Volumes & mounts isolation
    vols = {v["name"]: v for v in ps["volumes"]}
    assert vols["gitea-data"]["persistentVolumeClaim"]["claimName"] == "gitea-shared-storage"
    assert vols["work"]["emptyDir"] == {"medium": "Memory", "sizeLimit": "512Mi"}
    assert vols["out"]["emptyDir"].get("medium") is None and vols["out"]["emptyDir"]["sizeLimit"] == "512Mi"
    assert vols["recipient"]["configMap"]["name"] == "openbao-backup-recipient"
    assert vols["s3-credentials"]["secret"]["secretName"] == "gitea-backup-s3-credentials"
    # The files belong to root and the pod has no fsGroup: 0400 would hide the keys from uid 10100.
    assert "defaultMode" not in vols["s3-credentials"]["secret"], "upload (uid 10100) must be able to read the S3 keys"
    assert "ensure_s3_identities; s3_sync_server_config" in (root / RUNBOOK).read_text(encoding="utf-8"), "activation must load the new identity into S3"

    arch_m = {m["name"]: m for m in arch["volumeMounts"]}
    enc_m = {m["name"]: m for m in enc["volumeMounts"]}
    up_m = {m["name"]: m for m in up["volumeMounts"]}
    assert arch_m["gitea-data"]["readOnly"] is True and arch_m["gitea-data"]["mountPath"] == "/src"
    assert "gitea-data" not in enc_m and "gitea-data" not in up_m
    assert "s3-credentials" not in arch_m and "s3-credentials" not in enc_m
    assert "work" not in up_m and "recipient" not in up_m
    assert enc_m["recipient"]["readOnly"] is True
    assert up_m["out"]["readOnly"] is True and up_m["s3-credentials"]["readOnly"] is True

    # Wiring across lib.sh, 08-4-storage.sh, NetPols, quotas, upgrade-waves, lib-openbao-backup, Phase 2, verify
    lib = (root / LIB).read_text(encoding="utf-8")
    assert 'gitea)  echo "devtools gitea-backup-s3-credentials ACCESS_KEY_ID ACCESS_SECRET_KEY gitea-backup"' in lib
    assert re.search(r"names=\([^)]*\bgitea\b[^)]*\)", lib), "gitea missing from ensure_s3_identities names"
    assert 'if [ "${names[$i]}" != gitea ]; then' in lib, "gitea must be excluded from Read/Tagging like etcd"
    assert re.search(r"^for bucket in [^\n]*\bgitea-backup\b", (root / STORAGE).read_text(encoding="utf-8"), re.M)

    s3_np = next(d for d in yaml.safe_load_all((root / NETPOL).read_text(encoding="utf-8"))
                 if d and d["metadata"]["name"] == "seaweedfs-s3-ingress-policy")
    assert any(
        f.get("namespaceSelector", {}).get("matchLabels", {}).get("kubernetes.io/metadata.name") == "devtools"
        and f.get("podSelector", {}).get("matchLabels") == {"app.kubernetes.io/name": "gitea-backup"}
        and {p["port"] for p in r["ports"]} == {8333, 15008}
        for r in s3_np["spec"]["ingress"] for f in r.get("from", [])
    ), "seaweedfs-s3-ingress-policy must allow devtools app.kubernetes.io/name=gitea-backup on 8333 and 15008"

    dev_egress = next((d for d in yaml.safe_load_all((root / DEVTOOLS_NP).read_text(encoding="utf-8"))
                       if d and d["metadata"]["name"] == "devtools-egress"), None)
    assert dev_egress is not None and dev_egress["spec"]["podSelector"] == {} and dev_egress["spec"]["egress"] == [{}]

    dq = next(d for d in yaml.safe_load_all((root / QUOTAS).read_text(encoding="utf-8"))
              if d and d.get("kind") == "ResourceQuota" and d["metadata"]["namespace"] == "devtools")
    assert int(dq["spec"]["hard"]["limits.cpu"]) >= 109
    assert dq["spec"]["hard"]["limits.memory"] == "47Gi" or int(dq["spec"]["hard"]["limits.memory"].rstrip("Gi")) >= 47

    waves = json.loads((root / WAVES).read_text(encoding="utf-8"))
    assert "gitea-backup" in waves["NOT_YET_MODELLED"]

    act = (root / LIB_ACT).read_text(encoding="utf-8")
    assert "openbao_backup_sync_recipient()" in act and "gitea-backup" in act
    p2 = (root / PHASE2).read_text(encoding="utf-8")
    assert "openbao_backup_sync_recipient devtools" in p2
    assert "openbao_backup_check_activation gitea-backup" in p2
    assert "openbao_backup_check_activation gitea-backup" in (root / VERIFY_BACKUP).read_text(encoding="utf-8")
    assert "openbao_backup_check_activation gitea-backup" in (root / VERIFY_CLUSTER).read_text(encoding="utf-8")

    # Docs & runbook contract
    rb = (root / RUNBOOK).read_text(encoding="utf-8")
    for tok in ("## 4. 정기 점검", "## 5. 복원", "시험하지 않음", "gitea-backup-manifest.txt",
                "app.ini", "openbao_backup_sync_recipient", "1000:1000", "packages",
                "backup DEGRADED"):
        assert tok in rb, f"{RUNBOOK} missing {tok!r}"

    # Section 2: sync scripts/ and gitops/ to master-1 BEFORE ensure_s3_identities
    sec2 = rb[rb.index("## 2. 기존 클러스터 활성화 절차"):rb.index("## 3. 수동 실행과 확인")]
    assert "scripts/" in sec2 and "gitops/" in sec2 and "master-1" in sec2, "runbook section 2 must sync scripts/ and gitops/ to master-1"
    assert sec2.index("master-1") < sec2.index("ensure_s3_identities"), "runbook section 2 must sync scripts/ and gitops/ before lib.sh ensure_s3_identities"

    # Section 3: named job, wait for complete OR failed, no || true
    sec3 = rb[rb.index("## 3. 수동 실행과 확인"):rb.index("## 4. 정기 점검")]
    assert "-l job-name" not in sec3, "runbook section 3 must wait on the named job, not -l job-name"
    assert "|| true" not in sec3, "runbook section 3 must not swallow failures with || true"
    assert "condition=complete" in sec3 and "condition=failed" in sec3 and 'job/${JOB}' in sec3, \
        "runbook section 3 must wait on named job/${JOB} for condition=complete or condition=failed"

    # Section 5.1: sha256sum -c ignores fsck_failed= and not_included= too
    sec51 = rb[rb.index("### 5.1 "):rb.index("### 5.2 ")]
    assert "fsck_failed" in sec51 and "not_included" in sec51, "runbook 5.1 manifest check must filter fsck_failed and not_included"

    # Section 5.2 & 5.3 & DR scenario 3 step 10 / scenario 4 restore ordering (R521 blocking gate)
    sec52 = rb[rb.index("### 5.2 "):rb.index("### 5.3 ")]
    assert "rollout status" not in sec52, "runbook 5.2 must use pod delete wait gate instead of rollout status"
    assert "scale deployment gitea --replicas=0" in sec52
    assert "wait --for=delete pod -l app.kubernetes.io/name=gitea --timeout=180s" in sec52
    assert "no matching resources" in sec52
    assert "get pod -l app.kubernetes.io/name=gitea" in sec52 and "exit 1" in sec52
    assert "bash -s <<'EOF'" in sec52 and "set -euo pipefail" in sec52
    assert "시나리오 4" in sec52 and "올리지" in sec52 and "gitea" in sec52, "runbook 5.2 must state not to scale gitea up during scenario 4"

    sec53 = rb[rb.index("### 5.3 "):rb.index("## 6. 업그레이드 참고")]
    for tok in (
        "scale deployment gitea --replicas=0",
        "wait --for=delete pod -l app.kubernetes.io/name=gitea --timeout=180s",
        "no matching resources",
        "get pod -l app.kubernetes.io/name=gitea",
        "exit 1",
        "bash -s <<'EOF'",
        "set -euo pipefail",
        ".before-restore-",
        ".restore-verify-marker",
        "scale deployment gitea --replicas=1",
        "rollout status deployment/gitea",
    ):
        assert tok in sec53, f"runbook 5.3 missing {tok!r}"
    # Exact order in 5.3: gate (scale 0 + wait delete + get pod stop) < mv TARGET < marker write < scale 1 < pod marker read < marker remove < unsuspend
    idx_gate_scale0 = sec53.index("scale deployment gitea --replicas=0")
    idx_gate_wait = sec53.index("wait --for=delete pod -l app.kubernetes.io/name=gitea --timeout=180s")
    idx_gate_check = sec53.index("get pod -l app.kubernetes.io/name=gitea")
    idx_mv = sec53.index('mv "${TARGET}"')
    idx_marker_write = sec53.index('> "${TARGET}/.restore-verify-marker"')
    idx_scale1 = sec53.index("scale deployment gitea --replicas=1")
    idx_rollout1 = sec53.index("rollout status deployment/gitea")
    idx_pod_read = sec53.index("cat /data/.restore-verify-marker")
    idx_pod_rm = sec53.index("rm -f /data/.restore-verify-marker")
    idx_unsuspend = sec53.index('"spec":{"suspend":false}')
    assert (
        idx_gate_scale0 < idx_gate_wait < idx_gate_check < idx_mv
        < idx_marker_write < idx_scale1 < idx_rollout1 < idx_pod_read < idx_pod_rm < idx_unsuspend
    ), "runbook 5.3 restore sequence order violated"

    check_runbook_syntax(root)
    for tok in ("ssh -F ~/gitea-restore/ssh.cfg master-1", "find ~/gitea-restore -depth -delete", "두 곳 모두"):
        assert tok in rb, f"runbook must move the plaintext safely and remove it on both hosts: missing {tok!r}"

    dr = (root / DR_DOC).read_text(encoding="utf-8")
    dr_step10 = dr[dr.index("#### Step 10: 앱 시작과 뒷정리"):dr.index("#### 검증 범위")]
    assert "gitea-backup.md#53-" in dr_step10 and "gitea" in dr_step10, \
        "disaster-recovery.md scenario 3 step 10 must note not scaling gitea up and point to gitea-backup.md 5.3 when restoring volume"
    dr_scen4 = dr[dr.index("### 시나리오 4: CNPG Backup에서 PITR 복원"):dr.index("### 이전 아카이브 정리 (#1130)")]
    assert "5.3" in dr_scen4 and "gitea" in dr_scen4, \
        "disaster-recovery.md scenario 4 must note not scaling gitea up in step 10 when restoring volume"

    for doc in (README, README_KO):
        txt = (root / doc).read_text(encoding="utf-8")
        assert "Gitea, Harbor job-logs" not in txt, f"{doc} still claims Gitea has no other backup"
        assert "gitea-backup" in txt, f"{doc} missing gitea-backup summary"
    pol = (root / POLICY).read_text(encoding="utf-8")
    assert "gitea-backup" in pol and "시험하지 않음" in pol


def check_alerts(root: Path) -> None:
    doc = yaml.safe_load((root / ALERTS).read_text(encoding="utf-8"))
    groups = [g for g in doc["spec"]["groups"] if g["name"] == "gitea-backup"]
    assert len(groups) == 1, "exactly one gitea-backup alert group required"
    by_name = {r["alert"]: r for r in groups[0]["rules"]}
    assert set(by_name) == {"GiteaBackupStale", "GiteaBackupJobFailed", "GiteaBackupAbsent"}, set(by_name)

    stale, failed, gone = by_name["GiteaBackupStale"], by_name["GiteaBackupJobFailed"], by_name["GiteaBackupAbsent"]
    assert stale["for"] == "15m" and stale["labels"]["severity"] == "critical"
    assert failed["for"] == "30m" and failed["labels"]["severity"] == "warning"
    assert gone["for"] == "15m" and gone["labels"]["severity"] == "critical"
    assert "suspend" not in stale["expr"]

    assert "".join(stale["expr"].split()) == "".join(STALE_EXPR.split()), "GiteaBackupStale expr drifted"
    assert "".join(failed["expr"].split()) == "".join(FAILED_EXPR.split()), "GiteaBackupJobFailed expr drifted"
    assert "".join(gone["expr"].split()) == "".join(ABSENT_EXPR.split()), "GiteaBackupAbsent expr drifted"

    for name, rule in by_name.items():
        assert rule["annotations"]["runbook_url"].endswith("docs/runbooks/gitea-backup.md#4-정기-점검"), name

    if not shutil.which("promtool"):
        print("SKIP: promtool unavailable; pinned alert expressions verified (promtool cases skipped)")
        return

    fire = {
        r["alert"]: [{"exp_labels": {"severity": r["labels"]["severity"], "namespace": "devtools", "cronjob": "gitea-backup"},
                      "exp_annotations": r["annotations"]}]
        for r in (stale, failed)
    }
    fire["GiteaBackupAbsent"] = [{"exp_labels": {"severity": "critical", "namespace": "devtools", "cronjob": "gitea-backup"},
                                  "exp_annotations": gone["annotations"]}]
    # Wait: absent(kube_cronjob_created{namespace="devtools",cronjob="gitea-backup"}) only emits selector labels!
    fire["GiteaBackupAbsent"][0]["exp_labels"] = {"severity": "critical", "namespace": "devtools", "cronjob": "gitea-backup"}

    def series(metric: str, values: str) -> dict:
        return {"series": f"{metric}{JOB_SEL}", "values": values}

    cases = []

    def add_case(name: str, items: list[dict], at: str, alert_name: str, firing: bool) -> None:
        cases.append({
            "name": name,
            "interval": "1m",
            "input_series": items,
            "alert_rule_test": [{"eval_time": at, "alertname": alert_name,
                                 "exp_alerts": fire[alert_name] if firing else []}],
        })

    last = "kube_cronjob_status_last_successful_time"
    created = "kube_cronjob_created"
    sched = "kube_cronjob_status_last_schedule_time"
    susp = "kube_cronjob_spec_suspend"

    add_case("stale fresh 25h", [series(last, "100+0x1600"), series(created, "100+0x1600")], "25h", "GiteaBackupStale", False)
    add_case("stale after 26h+15m", [series(last, "100+0x1600"), series(created, "100+0x1600")], "26h20m", "GiteaBackupStale", True)
    add_case("never-succeeded within 26h grace", [series(created, "100+0x1600")], "25h", "GiteaBackupStale", False)
    add_case("never-succeeded past 26h+15m", [series(created, "100+0x1600")], "26h20m", "GiteaBackupStale", True)
    add_case("suspended past 26h still alerts",
             [series(last, "100+0x1600"), series(created, "100+0x1600"), series(susp, "1+0x1600")],
             "26h20m", "GiteaBackupStale", True)

    add_case("job healthy", [series(sched, "600+0x60"), series(last, "600+0x60")], "35m", "GiteaBackupJobFailed", False)
    add_case("job failed after prior success", [series(sched, "600+0x60"), series(last, "100+0x60")], "35m", "GiteaBackupJobFailed", True)
    add_case("job failed on first run", [series(sched, "600+0x60")], "35m", "GiteaBackupJobFailed", True)

    add_case("absent when deleted", [series(created, "100+0x10 stale")], "30m", "GiteaBackupAbsent", True)
    add_case("absent when metrics missing", [], "20m", "GiteaBackupAbsent", True)

    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        (t / "rules.yaml").write_text(yaml.safe_dump({"groups": [{"name": "g", "rules": [stale, failed, gone]}]}))
        (t / "test.yaml").write_text(yaml.safe_dump({"rule_files": ["rules.yaml"], "tests": cases}))
        p = subprocess.run(["promtool", "test", "rules", "test.yaml"], cwd=t,
                           capture_output=True, text=True, timeout=HANG_TIMEOUT)
        assert p.returncode == 0, f"promtool failed:\n{p.stdout}\n{p.stderr}"


_CERT_DIR = tempfile.TemporaryDirectory()
atexit.register(_CERT_DIR.cleanup)
_CERT_CACHE: dict[tuple[str, tuple[str, ...], str], tuple[Path, str, str]] = {}


def make_cert(_unused_dir: Path, label: str, newkey: tuple[str, ...] = ("rsa:3072",), days: str = "30") -> tuple[Path, str, str]:
    cache_key = (label, newkey, days)
    if cache_key in _CERT_CACHE:
        return _CERT_CACHE[cache_key]
    tmp_dir = Path(_CERT_DIR.name)
    key_file = tmp_dir / f"{label}.key"
    cert_file = tmp_dir / f"{label}.pem"
    cmd = ["openssl", "req", "-x509", "-nodes", "-subj", f"/CN={label}",
           "-newkey", *newkey, "-days", days, "-keyout", str(key_file), "-out", str(cert_file)]
    if "ec" in newkey[0]:
        cmd = ["openssl", "req", "-x509", "-nodes", "-subj", f"/CN={label}",
               "-newkey", "ec", "-pkeyopt", f"ec_paramgen_curve:{newkey[1]}",
               "-days", days, "-keyout", str(key_file), "-out", str(cert_file)]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=HANG_TIMEOUT)
    assert p.returncode == 0, p.stderr
    fp = subprocess.run(["openssl", "x509", "-in", str(cert_file), "-noout", "-fingerprint", "-sha256"],
                        capture_output=True, text=True, timeout=HANG_TIMEOUT)
    assert fp.returncode == 0, fp.stderr
    fpr = fp.stdout.strip().split("=", 1)[1].replace(":", "").upper()
    res = (key_file, cert_file.read_text(encoding="utf-8"), fpr)
    _CERT_CACHE[cache_key] = res
    return res


_SEED_SRC: Path | None = None


def _ensure_seed_src() -> Path:
    global _SEED_SRC
    if _SEED_SRC is not None:
        return _SEED_SRC
    base = Path(_CERT_DIR.name) / "seed_base"
    base.mkdir(exist_ok=True)
    src = base / "src"
    repos_root = src / "git" / "repositories" / "org"
    repos_root.mkdir(parents=True)
    bare = repos_root / "app.git"
    subprocess.run(["git", "init", "--bare", str(bare)], check=True, capture_output=True)
    work = base / "seed_clone"
    subprocess.run(["git", "clone", str(bare), str(work)], check=True, capture_output=True)
    (work / "README.md").write_text("# gitea-backup test\n", encoding="utf-8")
    (work / "hello.txt").write_text("narwhal-1207\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(work), "config", "user.name", "Test"], check=True)
    subprocess.run(["git", "-C", str(work), "config", "user.email", "test@narwhal.local"], check=True)
    subprocess.run(["git", "-C", str(work), "add", "."], check=True)
    subprocess.run(["git", "-C", str(work), "commit", "-m", "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(work), "push", "origin", "HEAD"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(bare), "gc", "--prune=now"], check=True, capture_output=True)

    (src / "gitea" / "conf").mkdir(parents=True)
    ini = src / "gitea" / "conf" / "app.ini"
    ini.write_text("[security]\nSECRET_KEY = dummy-secret\n", encoding="utf-8")
    ini.chmod(0o600)

    for rel in (
        "jwt/private.pem",
        "ssh/gitea.rsa",
        "packages/pkg.bin",
        "attachments/att1",
        "avatars/av1",
        "repo-avatars/rav1",
        "actions_artifacts/art1",
        "actions_log/log1",
        "lfs/lfs1",
        "custom/custom.css",
        "gitea/packages/nested-pkg.bin",
        "gitea/lfs/nested-lfs1",
        "gitea/public/custom.js",
        "gitea/templates/custom.tmpl",
    ):
        p = src / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(f"data:{rel}\n", encoding="utf-8")

    # Transient/chart paths that MUST NEVER be included and must not trigger degraded
    for transient in (
        "queues/q1", "tmp/t1", "home/h1", "repo-archive/ra1", "indexers/i1", "sessions/s1", "log/l1",
        "gitea/queues/gq1", "gitea/tmp/gt1", "gitea/home/gh1", "gitea/repo-archive/gra1",
        "gitea/indexers/gi1", "gitea/sessions/gs1", "gitea/log/gl1", "gitea/git/.gitconfig",
    ):
        p = src / transient
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("do-not-backup\n", encoding="utf-8")

    (src / ".nfs000000000000abcd").write_text("deleted but open\n", encoding="utf-8")
    # Empty unknown entries MUST NOT trigger degraded
    (src / "empty_unknown_dir").mkdir(exist_ok=True)
    (src / "empty_unknown_file").write_bytes(b"")
    (src / "gitea" / "empty_sub").mkdir(exist_ok=True)
    _SEED_SRC = src
    return src


def make_fixture_gitea_src(base: Path) -> Path:
    seed = _ensure_seed_src()
    src = base / "src"
    shutil.copytree(seed, src, symlinks=True, copy_function=shutil.copy2)
    return src


def run_archive_script(script: str, src: Path, work: Path, extra_path: Path | None = None,
                       max_attempts: int = 3) -> subprocess.CompletedProcess[str]:
    home = work.parent / "arch_home"
    tmpd = work.parent / "arch_tmp"
    home.mkdir(exist_ok=True)
    tmpd.mkdir(exist_ok=True)
    env = {
        "PATH": f"{extra_path}:{os.environ['PATH']}" if extra_path else os.environ["PATH"],
        "HOME": str(home),
        "TMPDIR": str(tmpd),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": str(home / ".gitconfig"),
        "SRC_DIR": str(src),
        "WORK_DIR": str(work),
        "MAX_ATTEMPTS": str(max_attempts),
    }
    return subprocess.run(["/bin/sh", "-ec", script], env=env, capture_output=True, text=True, timeout=HANG_TIMEOUT)


def run_encrypt_script(script: str, work: Path, out: Path, cert_path: Path, fpr: str) -> subprocess.CompletedProcess[str]:
    home = work.parent / "enc_home"
    home.mkdir(exist_ok=True)
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(home),
        "CERT_FILE": str(cert_path),
        "WORK_DIR": str(work),
        "OUT_DIR": str(out),
        "RECIPIENT_FPR": fpr,
    }
    return subprocess.run(["/bin/sh", "-ec", script], env=env, capture_output=True, text=True, timeout=HANG_TIMEOUT)


def check_archive(root: Path) -> None:
    cj = yaml.safe_load((root / MANIFEST).read_text(encoding="utf-8"))
    arch_sc = container_script(cj, "archive")

    def corrupt_repo(bare: Path) -> None:
        obj_dir = bare / "objects" / "de"
        obj_dir.mkdir(parents=True, exist_ok=True)
        (obj_dir / ("ad" * 19)).write_bytes(b"corrupt-object-bytes")

    def add_repo(src: Path, name: str, corrupt: bool = False) -> Path:
        bare = src / "git" / "repositories" / "org" / name
        shutil.copytree(src / "git" / "repositories" / "org" / "app.git", bare)
        if corrupt:
            corrupt_repo(bare)
        return bare

    # 0. Clean fixture with chart HOME (gitea/git/.gitconfig), log/, and empty unknown entries produces clean archive with no degraded
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        src = make_fixture_gitea_src(base)
        work = base / "work"
        work.mkdir()
        cp = run_archive_script(arch_sc, src, work)
        assert cp.returncode == 0, cp.stderr
        assert not (work / "degraded").exists(), f"clean fixture must not trigger degraded: {cp.stderr}"
        assert "not_included=" not in cp.stderr

    # 1. One bad repository among two: retries 3 times, keeps copy, emits fsck_failed= and work/degraded (no secrets!)
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        src = make_fixture_gitea_src(base)
        work = base / "work"
        work.mkdir()
        add_repo(src, "healthy.git", corrupt=False)
        add_repo(src, "bad2.git", corrupt=True)
        corrupt_repo(src / "git" / "repositories" / "org" / "app.git")
        cp = run_archive_script(arch_sc, src, work)
        assert cp.returncode == 0, f"bad repo must produce degraded copy, not abort whole backup:\n{cp.stdout}\n{cp.stderr}"
        assert "attempt 1/3" in cp.stderr and "attempt 3/3" in cp.stderr, cp.stderr
        assert (work / "gitea.tar.gz").is_file() and (work / "gitea.tar.gz.sha256").is_file()
        assert (work / "degraded").is_file(), "work/degraded marker must be created"
        assert not (work / "stage").exists()
        deg_txt = (work / "degraded").read_text(encoding="utf-8")
        assert "fsck_failed=git/repositories/org/app.git" in deg_txt, deg_txt
        assert "fsck_failed=git/repositories/org/bad2.git" in deg_txt, f"last attempt must inspect all repos: {deg_txt}"
        assert "healthy.git" not in deg_txt
        assert "dummy-secret" not in deg_txt and "SECRET_KEY" not in deg_txt, "degraded marker must never hold secrets"
        unpack = base / "unpack"
        unpack.mkdir()
        subprocess.run(["tar", "-xzpf", str(work / "gitea.tar.gz"), "-C", str(unpack)], check=True)
        mtxt = (unpack / "gitea-backup-manifest.txt").read_text(encoding="utf-8")
        assert "fsck_failed=git/repositories/org/app.git" in mtxt and "fsck_failed=git/repositories/org/bad2.git" in mtxt, mtxt
        assert "fsck_failed=git/repositories/org/healthy.git" not in mtxt
        subprocess.run(["git", "-c", "safe.directory=*", "-C", str(unpack / "git/repositories/org/healthy.git"),
                        "fsck", "--full"], check=True, capture_output=True)

    # 2. Missing app.ini, zero *.git repos, and copy error stay fatal
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        src = make_fixture_gitea_src(base)
        (src / "gitea" / "conf" / "app.ini").unlink()
        work = base / "work"
        work.mkdir()
        cp = run_archive_script(arch_sc, src, work)
        assert cp.returncode != 0 and "app.ini" in cp.stderr, cp.stderr
        assert not (work / "gitea.tar.gz").exists() and not (work / "degraded").exists()

    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        src = make_fixture_gitea_src(base)
        shutil.rmtree(src / "git")
        (src / "git").mkdir()
        work = base / "work"
        work.mkdir()
        cp = run_archive_script(arch_sc, src, work)
        assert cp.returncode != 0 and "no *.git" in cp.stderr, cp.stderr
        assert not (work / "gitea.tar.gz").exists() and not (work / "degraded").exists()

    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        src = make_fixture_gitea_src(base)
        work = base / "work"
        work.mkdir()
        shim_dir = base / "shim_cp_fail"
        shim_dir.mkdir()
        real_cp = shutil.which("cp")
        cp_shim = shim_dir / "cp"
        cp_shim.write_text(
            f"#!/bin/sh\n"
            f"case \"$*\" in\n"
            f"  */stage/packages*) echo 'simulated copy I/O error' >&2; exit 1 ;;\n"
            f"esac\n"
            f"exec {real_cp} \"$@\"\n",
            encoding="utf-8",
        )
        cp_shim.chmod(0o755)
        cp = run_archive_script(arch_sc, src, work, extra_path=shim_dir)
        assert cp.returncode != 0, "copy error must stay fatal"
        assert not (work / "gitea.tar.gz").exists() and not (work / "degraded").exists()

    # 3. Unknown non-empty persistent paths in $SRC and $SRC/gitea warn, emit not_included=, and set degraded
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        src = make_fixture_gitea_src(base)
        (src / "extra_root_dir").mkdir()
        (src / "extra_root_dir" / "item.bin").write_text("data", encoding="utf-8")
        (src / "gitea" / "plugins").mkdir()
        (src / "gitea" / "plugins" / "p.txt").write_text("plugin", encoding="utf-8")
        work = base / "work"
        work.mkdir()
        cp = run_archive_script(arch_sc, src, work)
        assert cp.returncode == 0, cp.stderr
        assert "WARN:" in cp.stderr and "extra_root_dir" in cp.stderr and "gitea/plugins" in cp.stderr, cp.stderr
        assert (work / "degraded").is_file()
        deg = (work / "degraded").read_text(encoding="utf-8")
        assert "not_included=extra_root_dir" in deg and "not_included=gitea/plugins" in deg, deg
        assert "empty_unknown_dir" not in deg and "empty_unknown_file" not in deg and "empty_sub" not in deg
        unpack = base / "unpack"
        unpack.mkdir()
        subprocess.run(["tar", "-xzpf", str(work / "gitea.tar.gz"), "-C", str(unpack)], check=True)
        mtxt = (unpack / "gitea-backup-manifest.txt").read_text(encoding="utf-8")
        assert "not_included=extra_root_dir" in mtxt and "not_included=gitea/plugins" in mtxt, mtxt

    # 4. Concurrent repo modification (corrupt object on attempt 1 -> fsck fails -> retry attempt 2 succeeds)
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        src = make_fixture_gitea_src(base)
        work = base / "work"
        work.mkdir()
        shim_dir = base / "shim"
        shim_dir.mkdir()
        real_cp = shutil.which("cp")
        marker = base / "corrupt_once.flag"
        cp_shim = shim_dir / "cp"
        cp_shim.write_text(
            f"#!/bin/sh\n"
            f"{real_cp} \"$@\" || exit $?\n"
            f"case \"$*\" in\n"
            f"  */stage/git*)\n"
            f"    if [ ! -f \"{marker}\" ]; then\n"
            f"      touch \"{marker}\"\n"
            f"      mkdir -p \"{work}/stage/git/repositories/org/app.git/objects/de\"\n"
            f"      printf 'bad' > \"{work}/stage/git/repositories/org/app.git/objects/de/{'ad' * 19}\"\n"
            f"    fi ;;\n"
            f"esac\n",
            encoding="utf-8",
        )
        cp_shim.chmod(0o755)
        cp = run_archive_script(arch_sc, src, work, extra_path=shim_dir)
        assert cp.returncode == 0, f"retry should succeed:\n{cp.stdout}\n{cp.stderr}"
        assert marker.exists() and "attempt 1/3" in cp.stderr
        assert (work / "gitea.tar.gz").is_file() and (work / "gitea.tar.gz.sha256").is_file()
        assert not (work / "degraded").exists() and not (work / "stage").exists()

    # 5. git for-each-ref mismatch:
    #    (a) transient ref change during copy on attempt 1 -> retry attempt 2 passes cleanly
    #    (b) persistent ref mismatch on all attempts -> keeps copy, lists fsck_failed= and work/degraded
    for persistent in (False, True):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            src = make_fixture_gitea_src(base)
            work = base / "work"
            work.mkdir()
            shim_dir = base / "shim_ref"
            shim_dir.mkdir()
            real_cp = shutil.which("cp")
            once_flag = base / "ref_mutated_once.flag"
            head_oid = subprocess.run(
                ["git", "-C", str(src / "git/repositories/org/app.git"), "rev-parse", "HEAD"],
                check=True, capture_output=True, text=True,
            ).stdout.strip()
            cp_shim = shim_dir / "cp"
            # On copy of git/, advance a branch ref in SRC *after* cp so SRC post-copy refs differ from pre-copy & stage
            # (leaving valid objects so fsck still passes — isolating the for-each-ref check!).
            cp_shim.write_text(
                f"#!/bin/sh\n"
                f"{real_cp} \"$@\" || exit $?\n"
                f"case \"$*\" in\n"
                f"  */stage/git*)\n"
                f"    if [ {1 if persistent else 0} -eq 1 ] || [ ! -f \"{once_flag}\" ]; then\n"
                f"      touch \"{once_flag}\"\n"
                f"      n=1; [ -f \"{base}/cnt\" ] && n=$(( $(cat \"{base}/cnt\") + 1 ))\n"
                f"      printf '%s' \"$n\" > \"{base}/cnt\"\n"
                f"      git -c safe.directory='*' -C \"{src}/git/repositories/org/app.git\" update-ref \"refs/heads/live-$n\" \"{head_oid}\"\n"
                f"    fi ;;\n"
                f"esac\n",
                encoding="utf-8",
            )
            cp_shim.chmod(0o755)
            cp = run_archive_script(arch_sc, src, work, extra_path=shim_dir)
            assert cp.returncode == 0, f"persistent={persistent}: {cp.stderr}"
            assert "attempt 1/3" in cp.stderr and "for-each-ref" in cp.stderr, cp.stderr
            if persistent:
                assert "attempt 3/3" in cp.stderr, cp.stderr
                assert (work / "degraded").is_file()
                assert "fsck_failed=git/repositories/org/app.git" in (work / "degraded").read_text(encoding="utf-8")
            else:
                assert not (work / "degraded").exists(), "transient ref mismatch must recover cleanly on retry"


def runbook_fences(root: Path) -> list[str]:
    """The bash blocks of the runbook as an operator copies them from the rendered page."""
    text = (root / RUNBOOK).read_text(encoding="utf-8")
    return [textwrap.dedent(m.group(2)) for m in re.finditer(r"^( *)```bash\n(.*?)^\1```", text, re.S | re.M)]


def check_runbook_syntax(root: Path) -> None:
    fences = runbook_fences(root)
    assert len(fences) >= 8, f"expected the runbook's bash blocks, found {len(fences)}"
    for fence in fences:
        code = fence.replace("<UTC>", "20260101T000000Z").replace("<backup-name>", "x")
        assert "bash -c '\n" not in code, "use bash -s <<'EOF': nested quotes hid a syntax error once"
        parts = [code] + re.findall(r"<<'EOF'\n(.*?)^EOF$", code, re.S | re.M)
        assert len(parts) - 1 == code.count("<<'EOF'"), f"heredoc without its end:\n{code[:200]}"
        for part in parts:
            cp = subprocess.run(["/bin/bash", "-n"], input=part, capture_output=True, text=True, timeout=HANG_TIMEOUT)
            assert cp.returncode == 0 and not cp.stderr, f"runbook block does not parse: {cp.stderr}\n{part[:300]}"


def check_runbook_restore(root: Path, base: Path, cms: Path, key: Path, cert: Path) -> None:
    """Run the decrypt block and the file-restore block of the runbook as they are written."""
    fences = runbook_fences(root)
    decrypt = next(f for f in fences if "openssl cms -decrypt" in f)
    restore = next(f for f in fences if 'mv "${TARGET}"' in f)
    home, bin_dir, target = base / "op", base / "opbin", base / "nfs" / "gitea-shared-storage"
    work = home / "gitea-restore"
    for d in (work, bin_dir, target):
        d.mkdir(parents=True)
    shutil.copy(cms, work / "gitea-X.tar.gz.cms")
    (target / "old-data").write_text("before\n", encoding="utf-8")
    log = base / "chown.log"
    (bin_dir / "chown").write_text(f'#!/bin/sh\necho "$*" >> "{log}"\n', encoding="utf-8")
    (bin_dir / "sudo").write_text('#!/bin/sh\nSUDO_UID=501 SUDO_GID=20 exec env "$@"\n', encoding="utf-8")
    for stub in ("chown", "sudo"):
        (bin_dir / stub).chmod(0o755)
    env = {"PATH": f"{bin_dir}:{os.environ['PATH']}", "HOME": str(home)}

    def run(code: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["/bin/bash", "-c", code], env=env, capture_output=True, text=True, timeout=HANG_TIMEOUT)

    decrypt = (decrypt.replace("<UTC>", "X").replace("/path/to/openbao-backup-key.pem", str(key))
               .replace("/path/to/recipient.pem", str(cert)))
    cp = run(decrypt)
    assert cp.returncode == 0 and ": OK" in cp.stdout and "created_utc=" in cp.stdout, f"runbook 5.1: {cp.stdout[-300:]}{cp.stderr}"
    verify = next(l for l in decrypt.splitlines() if "sha256sum -c" in l)
    damaged = work / "unpacked/jwt/private.pem"
    good = damaged.read_bytes()
    damaged.write_bytes(good + b"x")
    assert run(f"set -euo pipefail\ncd ~/gitea-restore\n{verify}").returncode != 0, "runbook 5.1 accepts a changed file"
    damaged.write_bytes(good)

    # The transfer block with a node that is only another home directory. An AppleDouble file on the operator's
    # side must not travel, and an archive that differs from its manifest must not pass on the node.
    transfer = next(f for f in fences if "ssh.cfg master-1" in f)
    node = base / "node"
    node.mkdir()
    (bin_dir / "vagrant").write_text("#!/bin/sh\necho Host master-1\n", encoding="utf-8")
    (bin_dir / "ssh").write_text(f'#!/bin/bash\nfor last; do :; done\n[ "$1" = -n ] && exec </dev/null\nHOME="{node}" exec bash -c "$last"\n', encoding="utf-8")
    for stub in ("vagrant", "ssh"):
        (bin_dir / stub).chmod(0o755)
    (work / "unpacked/._git").write_text("AppleDouble", encoding="utf-8")
    cp = run(transfer)
    assert cp.returncode == 0 and "verified on master-1" in cp.stdout, f"runbook 5.1 transfer: {cp.stdout}{cp.stderr}"
    arrived = node / "gitea-restore/unpacked"
    assert (arrived / "gitea/conf/app.ini").is_file() and not list(arrived.rglob("._*")), "AppleDouble files reached the node"
    assert stat.S_IMODE((node / "gitea-restore").stat().st_mode) == 0o700
    (work / "unpacked/._git").unlink()
    archive = work / "gitea.tar.gz"
    whole = archive.read_bytes()
    with tempfile.TemporaryDirectory() as other:
        shutil.copytree(work / "unpacked", f"{other}/t", symlinks=True)
        with open(f"{other}/t/jwt/private.pem", "ab") as changed:
            changed.write(b"x")
        subprocess.run(["tar", "-czf", str(archive), "-C", f"{other}/t", "."], check=True, capture_output=True)
    assert run(transfer).returncode != 0, "the node accepts files that differ from the manifest"
    archive.write_bytes(whole)

    real = "/srv/nfs/k8s/devtools/gitea-shared-storage"
    assert real in restore
    cp = run(restore.replace(real, str(target)))
    assert cp.returncode == 0, f"runbook 5.3 item 2: {cp.stdout}{cp.stderr}"
    saved = list(target.parent.glob("gitea-shared-storage.before-restore-*"))
    assert len(saved) == 1 and (saved[0] / "old-data").is_file() and not (target / "old-data").exists()
    assert (target / "gitea/conf/app.ini").is_file() and not (target / "gitea-backup-manifest.txt").exists()
    marker = work / ".restore-verify-marker"
    assert marker.read_text() == (target / ".restore-verify-marker").read_text() and len(marker.read_text()) == 33
    assert f"501:20 {marker}" in log.read_text(), "the marker must belong to the user who runs the next item"


def check_encrypt_and_roundtrip(root: Path) -> None:
    cj = yaml.safe_load((root / MANIFEST).read_text(encoding="utf-8"))
    arch_sc = container_script(cj, "archive")
    enc_sc = container_script(cj, "encrypt")

    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        certs_dir = base / "certs"
        certs_dir.mkdir()
        priv_key, cert_pem, fpr = make_cert(certs_dir, "good")
        _, weak_pem, weak_fpr = make_cert(certs_dir, "weak", newkey=("rsa:2048",))
        _, ec_pem, ec_fpr = make_cert(certs_dir, "ec", newkey=("ec", "prime256v1"))
        _, short_pem, short_fpr = make_cert(certs_dir, "expiring", days="1")

        src = make_fixture_gitea_src(base)
        work = base / "work"
        out = base / "out"
        work.mkdir()
        out.mkdir()

        cp_arch = run_archive_script(arch_sc, src, work)
        assert cp_arch.returncode == 0, f"{cp_arch.stdout}\n{cp_arch.stderr}"
        orig_tar = (work / "gitea.tar.gz").read_bytes()
        orig_sum = (work / "gitea.tar.gz.sha256").read_text(encoding="utf-8")
        assert (stat.S_IMODE((work / "gitea.tar.gz").stat().st_mode)) == 0o600

        cert_file = certs_dir / "recipient.pem"
        cert_file.write_text(cert_pem, encoding="utf-8")
        cp_enc = run_encrypt_script(enc_sc, work, out, cert_file, fpr)
        assert cp_enc.returncode == 0, f"{cp_enc.stdout}\n{cp_enc.stderr}"
        assert not (work / "gitea.tar.gz").exists() and not (work / "gitea.tar.gz.sha256").exists(), "plaintext must be deleted"

        cms_files = list(out.glob("gitea-*.tar.gz.cms"))
        assert len(cms_files) == 1
        cms_file = cms_files[0]
        assert stat.S_IMODE(cms_file.stat().st_mode) == 0o644

        # Decrypt on host and verify restored data, manifest, permissions, and git fsck
        dec_tar = base / "decrypted.tar.gz"
        subprocess.run(
            ["openssl", "cms", "-decrypt", "-binary", "-inform", "DER",
             "-in", str(cms_file), "-inkey", str(priv_key), "-recip", str(cert_file),
             "-out", str(dec_tar)],
            check=True, capture_output=True, timeout=HANG_TIMEOUT,
        )
        subprocess.run(["gzip", "-t", str(dec_tar)], check=True)
        restored = base / "restored"
        restored.mkdir()
        subprocess.run(["tar", "-xzpf", str(dec_tar), "-C", str(restored)], check=True)

        assert (restored / "gitea/conf/app.ini").is_file()
        assert stat.S_IMODE((restored / "gitea/conf/app.ini").stat().st_mode) == 0o600
        for rel in ("jwt/private.pem", "ssh/gitea.rsa", "packages/pkg.bin", "attachments/att1",
                    "avatars/av1", "repo-avatars/rav1", "actions_artifacts/art1", "actions_log/log1",
                    "lfs/lfs1", "custom/custom.css", "gitea/packages/nested-pkg.bin",
                    "gitea/lfs/nested-lfs1", "gitea/public/custom.js", "gitea/templates/custom.tmpl"):
            assert (restored / rel).is_file(), f"missing restored file {rel}"
        for excluded in ("queues", "tmp", "home", "repo-archive", "indexers", "sessions", "log",
                         "gitea/queues", "gitea/tmp", "gitea/home", "gitea/repo-archive",
                         "gitea/indexers", "gitea/sessions", "gitea/log", "gitea/git"):
            assert not (restored / excluded).exists(), f"transient path leaked into archive: {excluded}"

        check_runbook_restore(root, base, cms_file, priv_key, cert_file)
        assert not (work / "degraded").exists() and not (out / "degraded").exists()
        manifest_text = (restored / "gitea-backup-manifest.txt").read_text(encoding="utf-8")
        assert "fsck_failed=" not in manifest_text and "not_included=" not in manifest_text
        assert "created_utc=" in manifest_text and "repo_count=1" in manifest_text
        assert "gitea_image=docker.gitea.com/gitea:28.4.0-rootless" in manifest_text
        # Verify every listed sha256 line matches extracted file
        lines = [l for l in manifest_text.splitlines() if l and not l.startswith("#") and "=" not in l]
        assert len(lines) >= 10
        for line in lines:
            digest, relp = line.split("  ", 1)
            got = subprocess.run(["sha256sum", str(restored / relp)], check=True, capture_output=True, text=True).stdout.split()[0]
            assert got == digest, f"manifest mismatch for {relp}"

        restored_repo = restored / "git" / "repositories" / "org" / "app.git"
        subprocess.run(["git", "-c", "safe.directory=*", "-C", str(restored_repo), "fsck", "--full"],
                       check=True, capture_output=True)
        log = subprocess.run(["git", "-c", "safe.directory=*", "-C", str(restored_repo), "log", "--oneline"],
                             check=True, capture_output=True, text=True).stdout
        assert "init" in log

        # Negative encrypt tests: EVERY bad input must fail non-zero and leave work empty of plaintext!
        def reset_work(tar_bytes: bytes = orig_tar, sum_text: str | None = orig_sum) -> None:
            for item in out.iterdir():
                item.unlink()
            (work / "gitea.tar.gz").write_bytes(tar_bytes)
            if sum_text is None:
                (work / "gitea.tar.gz.sha256").unlink(missing_ok=True)
            else:
                (work / "gitea.tar.gz.sha256").write_text(sum_text, encoding="utf-8")

        def assert_enc_fails(reason: str, want_err: str, c_text: str = cert_pem, use_fpr: str = fpr) -> None:
            cert_file.write_text(c_text, encoding="utf-8")
            p = run_encrypt_script(enc_sc, work, out, cert_file, use_fpr)
            assert p.returncode != 0, f"encrypt must reject {reason}"
            assert want_err in p.stderr, f"encrypt {reason} wrong error: {p.stderr}"
            assert not (work / "gitea.tar.gz").exists() and not (work / "gitea.tar.gz.sha256").exists(), f"plaintext leaked after {reason}"
            assert not list(out.glob("gitea-*.tar.gz.cms")), f"ciphertext emitted after {reason}"

        reset_work(sum_text=None)
        assert_enc_fails("missing sha256 handover", "handover")

        flipped = bytearray(orig_tar)
        flipped[len(flipped) // 2] ^= 0xFF
        reset_work(tar_bytes=bytes(flipped), sum_text=orig_sum)
        assert_enc_fails("bit-flipped archive vs handover sha256", "SHA-256")

        corrupt_gz = b"not-a-valid-gzip-stream"
        corrupt_sum = subprocess.run(["sha256sum"], input=corrupt_gz, capture_output=True, check=True).stdout.decode()
        reset_work(tar_bytes=corrupt_gz, sum_text=corrupt_sum)
        assert_enc_fails("corrupt gzip matching sha256", "gzip")

        reset_work()
        assert_enc_fails("private key in recipient", "private key", c_text=cert_pem + "\n" + priv_key.read_text(encoding="utf-8"))
        reset_work()
        assert_enc_fails("RSA < 3072 bits", ">= 3072", c_text=weak_pem, use_fpr=weak_fpr)
        reset_work()
        assert_enc_fails("EC key recipient", "must be RSA", c_text=ec_pem, use_fpr=ec_fpr)
        reset_work()
        assert_enc_fails("expiring/expired cert", "expired", c_text=short_pem, use_fpr=short_fpr)
        reset_work()
        assert_enc_fails("wrong RECIPIENT_FPR", "fingerprint", c_text=cert_pem, use_fpr="00" * 32)

        # Degraded marker handover: encrypt copies work/degraded -> out/degraded (0644) and removes work/degraded;
        # on failure, work/degraded is cleaned up and out/degraded is not emitted.
        reset_work()
        (work / "degraded").write_text("fsck_failed=git/repositories/org/bad.git\n", encoding="utf-8")
        (work / "degraded").chmod(0o600)
        cp_enc_deg = run_encrypt_script(enc_sc, work, out, cert_file, fpr)
        assert cp_enc_deg.returncode == 0, cp_enc_deg.stderr
        assert not (work / "degraded").exists(), "work/degraded must be removed"
        assert (out / "degraded").is_file(), "encrypt must copy work/degraded to out/degraded"
        assert stat.S_IMODE((out / "degraded").stat().st_mode) == 0o644, "out/degraded must be readable by upload uid 10100"
        assert "fsck_failed=git/repositories/org/bad.git" in (out / "degraded").read_text(encoding="utf-8")

        reset_work()
        (work / "degraded").write_text("fsck_failed=git/repositories/org/bad.git\n", encoding="utf-8")
        assert_enc_fails("wrong FPR with work/degraded", "fingerprint", c_text=cert_pem, use_fpr="00" * 32)
        assert not (work / "degraded").exists() and not (out / "degraded").exists()


def check_upload(root: Path) -> None:
    cj = yaml.safe_load((root / MANIFEST).read_text(encoding="utf-8"))
    up_sc = container_script(cj, "upload", init=False)

    def run_up(mode_young: bool = False, fail_mode: str = "", degraded_text: str = "") -> tuple[int, str, list[str], set[str], str]:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            out = base / "out"
            s3d = base / "s3"
            bin_d = base / "bin"
            st = base / "st"
            for d in (out, s3d, bin_d, st):
                d.mkdir()
            (s3d / "ACCESS_KEY_ID").write_text("AK1234", encoding="utf-8")
            (s3d / "ACCESS_SECRET_KEY").write_text("SK5678", encoding="utf-8")
            now = datetime.now(timezone.utc)
            new_key = f"gitea-{now.strftime('%Y%m%dT%H%M%SZ')}.tar.gz.cms"
            cms = out / new_key
            cms.write_bytes(b"mock-cms-payload")
            if degraded_text:
                (out / "degraded").write_text(degraded_text, encoding="utf-8")

            objs: dict[str, tuple[int, str]] = {}
            for i in range(20):
                if mode_young:
                    delta = timedelta(hours=6 * (i + 1)) if i < 18 else timedelta(days=20 + i)
                else:
                    delta = timedelta(days=20 + i)
                ts = (now - delta).strftime("%Y%m%dT%H%M%SZ")
                objs[f"gitea-{ts}.tar.gz.cms"] = (100, '"abc"')
            objs["foreign-20190101T000000Z.tar.gz.cms"] = (50, '"def"')
            objs["gitea-readme.txt"] = (10, '"123"')

            (st / "objects.json").write_text(json.dumps(objs), encoding="utf-8")
            aws_shim = bin_d / "aws"
            aws_shim.write_text(
                "#!/usr/bin/env python3\n"
                "import hashlib, json, os, sys\n"
                f"st = {str(st)!r}\n"
                "args = sys.argv[1:]\n"
                "with open(f'{st}/calls', 'a') as f: f.write(' '.join(args) + '\\n')\n"
                "op = args[args.index('s3api') + 1]\n"
                "objs = json.load(open(f'{st}/objects.json'))\n"
                "fail = os.environ.get('FAIL_MODE', '')\n"
                "if op == 'put-object':\n"
                "  key = args[args.index('--key') + 1]\n"
                "  body = open(args[args.index('--body') + 1], 'rb').read()\n"
                "  md5 = hashlib.md5(body).hexdigest()\n"
                "  if fail == 'etag':\n"
                "    objs[key] = [len(body), f'\"{md5}\"']\n"
                "    json.dump(objs, open(f'{st}/objects.json', 'w'))\n"
                "    print('\"deadbeef\"'); sys.exit(0)\n"
                "  if fail != 'missing_list': objs[key] = [len(body), f'\"{md5}\"']\n"
                "  json.dump(objs, open(f'{st}/objects.json', 'w'))\n"
                "  print(f'\"{md5}\"')\n"
                "elif op == 'list-objects-v2':\n"
                "  pref = args[args.index('--prefix') + 1]\n"
                "  for k, (sz, et) in sorted(objs.items()):\n"
                "    if k.startswith(pref): print(f'{k}\\t{sz}\\t{et}')\n"
                "elif op == 'delete-object':\n"
                "  if fail == 'del_fail': sys.exit(1)\n"
                "  key = args[args.index('--key') + 1]\n"
                "  objs.pop(key, None)\n"
                "  json.dump(objs, open(f'{st}/objects.json', 'w'))\n",
                encoding="utf-8",
            )
            aws_shim.chmod(0o755)
            env = {
                "PATH": f"{bin_d}:{os.environ['PATH']}",
                "HOME": str(base),
                "OUT_DIR": str(out),
                "S3_DIR": str(s3d),
                "S3_ENDPOINT": "http://s3.invalid",
                "BUCKET": "gitea-backup",
                "KEEP_DAYS": "14",
                "KEEP_MIN": "14",
                "FAIL_MODE": fail_mode,
            }
            p = subprocess.run(["/bin/sh", "-ec", up_sc], env=env, capture_output=True, text=True, timeout=HANG_TIMEOUT)
            calls = (st / "calls").read_text().splitlines() if (st / "calls").exists() else []
            rem = set(json.loads((st / "objects.json").read_text()).keys())
            return p.returncode, p.stdout + p.stderr, calls, rem, new_key

    # 1. All 20 existing are >14d old + 1 new = 21 total -> keeps newest 14 (new + 13), deletes 7 oldest, keeps foreign
    rc, out, calls, rem, new_key = run_up(mode_young=False)
    assert rc == 0, out
    assert f"backup OK: s3://gitea-backup/{new_key}" in out and "sha256=" in out, out
    gitea_objs = {k for k in rem if re.fullmatch(r"gitea-\d{8}T\d{6}Z\.tar\.gz\.cms", k)}
    assert len(gitea_objs) == 14, len(gitea_objs)
    assert new_key in gitea_objs
    assert {"foreign-20190101T000000Z.tar.gz.cms", "gitea-readme.txt"} <= rem

    # 2. 18 young (<14d) + 2 old (>14d) + 1 new = 21 -> deletes ONLY the 2 old ones (>14d AND outside newest 14), keeps all 19 young!
    rc, out, _, rem, _ = run_up(mode_young=True)
    assert rc == 0, out
    gitea_objs = {k for k in rem if re.fullmatch(r"gitea-\d{8}T\d{6}Z\.tar\.gz\.cms", k)}
    assert len(gitea_objs) == 19, f"young objects must never be expired: {len(gitea_objs)}"

    # 3. ETag mismatch and missing listing fail BEFORE any delete-object or OK log
    for mode in ("etag", "missing_list"):
        rc, out, calls, _, _ = run_up(fail_mode=mode)
        assert rc != 0 and "backup OK:" not in out
        assert not any("delete-object" in c for c in calls), calls

    # 4. Failing delete-object still prints backup OK: (logged before retention)
    rc, out, _, _, new_key = run_up(fail_mode="del_fail")
    assert rc != 0 and f"backup OK: s3://gitea-backup/{new_key}" in out and "sha256=" in out, out

    # 5. Degraded marker: uploads, verifies listing, runs retention, THEN prints backup DEGRADED: ... and exits 1
    rc, out, calls, rem, new_key = run_up(degraded_text="fsck_failed=git/repositories/org/bad.git\n")
    assert rc == 1, f"degraded upload must exit 1 (so JobFailed fires), got {rc}: {out}"
    assert "backup OK:" not in out and f"backup DEGRADED: s3://gitea-backup/{new_key}" in out and "sha256=" in out, out
    assert "fsck_failed=git/repositories/org/bad.git" in out, out
    assert new_key in rem, "degraded archive must be uploaded and kept"
    gitea_objs = {k for k in rem if re.fullmatch(r"gitea-\d{8}T\d{6}Z\.tar\.gz\.cms", k)}
    assert len(gitea_objs) == 14, f"retention must run even when degraded, got {len(gitea_objs)}"
    assert any("delete-object" in c for c in calls), calls


def check_recipient_sync_and_scripts(root: Path) -> None:
    lib_act = root / LIB_ACT
    p2_txt = (root / PHASE2).read_text(encoding="utf-8")
    p2_snip = p2_txt[p2_txt.index("# Gitea backup (#1207):"):p2_txt.index('\nif [[ "${#DEGRADED_REASONS[@]}"')]

    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        good_key_path, good_pem, good_fpr = make_cert(base, "good")
        good_key = good_key_path.read_text(encoding="utf-8")
        _, rot_pem, _ = make_cert(base, "rotated")
        st = base / "st"
        bin_d = base / "bin"
        st.mkdir()
        bin_d.mkdir()
        kctl = bin_d / "kubectl"
        kctl.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            f"st = {str(st)!r}\n"
            "args = sys.argv[1:]\n"
            "with open(f'{st}/kcalls', 'a') as f: f.write(' '.join(args) + '\\n')\n"
            "ns = args[args.index('-n') + 1] if '-n' in args else ''\n"
            "if args[:2] == ['get', 'cronjob']:\n"
            "  val = os.environ.get('CJ', '')\n"
            "  if val == 'FAIL': sys.exit(1)\n"
            "  if val: print(val)\n"
            "elif args[:2] == ['get', 'configmap']:\n"
            "  key = 'CM_DST' if ns == 'devtools' else 'CM_SRC'\n"
            "  if key == 'CM_DST' and os.path.exists(f'{st}/dst_cm.json'): print(open(f'{st}/dst_cm.json').read())\n"
            "  else:\n"
            "    val = os.environ.get(key, '')\n"
            "    if val == 'FAIL': sys.exit(1)\n"
            "    if val: print(val)\n"
            "elif args[:2] == ['get', 'secret']:\n"
            "  val = os.environ.get('S3SECRET', '')\n"
            "  if val == 'FAIL': sys.exit(1)\n"
            "  if val: print(val)\n"
            "elif args[:2] in (['apply', '-f'], ['replace', '-f'], ['create', '-f']):\n"
            "  op = args[0]\n"
            "  doc = json.load(sys.stdin)\n"
            "  with open(f'{st}/applies', 'a') as f: f.write(doc['metadata']['namespace'] + '\\n')\n"
            "  if op == 'apply':\n"
            "    prev = None\n"
            "    if os.path.exists(f'{st}/dst_cm.json'): prev = json.load(open(f'{st}/dst_cm.json'))\n"
            "    elif doc['metadata'].get('namespace') == 'devtools' and os.environ.get('CM_DST', ''): prev = json.loads(os.environ['CM_DST'])\n"
            "    if prev:\n"
            "      merged = dict(prev.get('data') or {})\n"
            "      merged.update(doc.get('data') or {})\n"
            "      doc['data'] = merged\n"
            "      if prev.get('binaryData'): doc['binaryData'] = prev['binaryData']\n"
            "  open(f'{st}/dst_cm.json', 'w').write(json.dumps(doc))\n"
            "elif args[:2] == ['get', '--raw']:\n"
            "  sys.exit(0)\n",
            encoding="utf-8",
        )
        kctl.chmod(0o755)

        def cm_json(pem: str | None, extra: dict | None = None) -> str:
            if pem is None:
                return ""
            data = {"recipient.pem": pem}
            if extra:
                data.update(extra)
            return json.dumps({"kind": "ConfigMap", "data": data})

        def cj_json(last_success: str = "", last_sched: str = "", suspended: bool = False) -> str:
            cj = {
                "kind": "CronJob",
                "spec": {
                    "suspend": suspended,
                    "jobTemplate": {"spec": {"template": {"spec": {
                        "initContainers": [{"name": "encrypt", "env": [{"name": "RECIPIENT_FPR", "value": good_fpr}]}],
                        "containers": [],
                    }}}},
                },
                "status": {},
            }
            if last_success:
                cj["status"]["lastSuccessfulTime"] = last_success
            if last_sched:
                cj["status"]["lastScheduleTime"] = last_sched
            return json.dumps(cj)

        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        old_iso = (datetime.now(timezone.utc) - timedelta(hours=27)).strftime("%Y-%m-%dT%H:%M:%SZ")

        def run_bash(body: str, **envs: str) -> tuple[int, str, int]:
            for f in ("kcalls", "applies", "dst_cm.json"):
                (st / f).unlink(missing_ok=True)
            env = {"PATH": f"{bin_d}:{os.environ['PATH']}", **envs}
            p = subprocess.run(["/bin/bash", "-c", f"source '{lib_act}';\n{body}"],
                               env=env, capture_output=True, text=True, timeout=HANG_TIMEOUT)
            applies = len((st / "applies").read_text().splitlines()) if (st / "applies").exists() else 0
            return p.returncode, p.stdout + p.stderr, applies

        # Recipient sync tests
        rc, out, ap = run_bash('openbao_backup_sync_recipient devtools; rc=$?; echo "STATE=$OPENBAO_RECIPIENT_SYNC_STATE"; exit $rc', CM_SRC="")
        assert rc == 3 and "STATE=absent" in out and ap == 0, out

        rc, out, ap = run_bash('openbao_backup_sync_recipient devtools; rc=$?; echo "STATE=$OPENBAO_RECIPIENT_SYNC_STATE"; exit $rc',
                               CM_SRC=cm_json(good_pem + "\n" + good_key), CM_DST="")
        assert rc == 1 and "STATE=invalid" in out and ap == 0, "private key must be refused"

        rc, out, ap = run_bash('openbao_backup_sync_recipient devtools; rc=$?; echo "STATE=$OPENBAO_RECIPIENT_SYNC_STATE"; exit $rc',
                               CM_SRC=cm_json(good_pem, {"leak": good_key}), CM_DST="")
        assert rc == 1 and "STATE=invalid" in out and ap == 0, "private key in second key must be refused"

        rc, out, ap = run_bash('openbao_backup_sync_recipient devtools; rc=$?; echo "STATE=$OPENBAO_RECIPIENT_SYNC_STATE"; exit $rc',
                               CM_SRC=cm_json("not-a-cert"), CM_DST="")
        assert rc == 1 and "STATE=invalid" in out and ap == 0, out

        # Created -> rerun unchanged (0 applies) -> source rotated updates
        body = (
            'openbao_backup_sync_recipient devtools || exit $?\n'
            'echo "FIRST=$OPENBAO_RECIPIENT_SYNC_STATE"\n'
            'openbao_backup_sync_recipient devtools || exit $?\n'
            'echo "SECOND=$OPENBAO_RECIPIENT_SYNC_STATE"\n'
            'export CM_SRC="$CM_ROT"\n'
            'openbao_backup_sync_recipient devtools || exit $?\n'
            'echo "THIRD=$OPENBAO_RECIPIENT_SYNC_STATE"\n'
        )
        rc, out, ap = run_bash(body, CM_SRC=cm_json(good_pem), CM_ROT=cm_json(rot_pem), CM_DST="")
        assert rc == 0 and "FIRST=created" in out and "SECOND=unchanged" in out and "THIRD=updated" in out and ap == 2, out

        # Target with extra keys or binaryData: replace removes extras; second run MUST report unchanged with 0 writes
        extra_body = (
            'openbao_backup_sync_recipient devtools || exit $?\n'
            'echo "FIRST=$OPENBAO_RECIPIENT_SYNC_STATE"\n'
            'openbao_backup_sync_recipient devtools || exit $?\n'
            'echo "SECOND=$OPENBAO_RECIPIENT_SYNC_STATE"\n'
        )
        rc, out, ap = run_bash(extra_body, CM_SRC=cm_json(good_pem), CM_DST=cm_json(good_pem, {"extra_key": "junk"}))
        assert rc == 0 and "FIRST=updated" in out and "SECOND=unchanged" in out and ap == 1, out
        extra_bin = json.dumps({"kind": "ConfigMap", "data": {"recipient.pem": good_pem}, "binaryData": {"raw": "YWI="}})
        rc, out, ap = run_bash(extra_body, CM_SRC=cm_json(good_pem), CM_DST=extra_bin)
        assert rc == 0 and "FIRST=updated" in out and "SECOND=unchanged" in out and ap == 1, out

        # Activation states for devtools/gitea-backup
        act_body = 'rc=0; openbao_backup_check_activation gitea-backup devtools || rc=$?; echo "RC=$rc STATE=$OPENBAO_BACKUP_STATE MSG=$OPENBAO_BACKUP_MSG"'
        rc, out, _ = run_bash(act_body, CJ=cj_json(last_success=now_iso), CM_DST=cm_json(good_pem), S3SECRET="")
        assert "RC=1 STATE=degraded" in out and "gitea-backup-s3-credentials is missing" in out, out
        rc, out, _ = run_bash(act_body, CJ=cj_json(last_success=now_iso), CM_DST=cm_json(good_pem), S3SECRET="FAIL")
        assert "RC=2" in out and "unable to query Secret devtools/gitea-backup-s3-credentials" in out, out
        rc, out, _ = run_bash(act_body, CJ=cj_json(last_success=""), CM_DST=cm_json(good_pem), S3SECRET="secret/gitea-backup-s3-credentials")
        assert "RC=0 STATE=pending" in out, out
        rc, out, _ = run_bash(act_body, CJ=cj_json(last_success=old_iso), CM_DST=cm_json(good_pem), S3SECRET="secret/gitea-backup-s3-credentials")
        assert "RC=1 STATE=degraded" in out and "more than 26h ago" in out, out
        rc, out, _ = run_bash(act_body, CJ=cj_json(last_success=now_iso), CM_DST=cm_json(good_pem), S3SECRET="secret/gitea-backup-s3-credentials")
        assert "RC=0 STATE=ok" in out, out

        # Phase 2 snippet
        p2_wrap = (
            f'OPENBAO_BK_LIB="{lib_act}"\n'
            'ob_wait_attempts=2; ob_wait_interval=0; DEGRADED_REASONS=()\n'
            f'{p2_snip}\n'
            'for r in "${DEGRADED_REASONS[@]}"; do echo "DEGRADED:$r"; done\n'
        )
        rc, out, ap = run_bash(p2_wrap, CM_SRC=cm_json(good_pem), CM_DST="", CJ=cj_json(last_success=now_iso), S3SECRET="secret/gitea-backup-s3-credentials")
        assert rc == 0 and "DEGRADED:" not in out and ap == 1, out
        rc, out, ap = run_bash(p2_wrap, CM_SRC=cm_json(good_pem), CM_DST=cm_json(good_pem), CJ=cj_json(last_success=""), S3SECRET="")
        assert "DEGRADED:gitea-backup:" in out and ap == 0, out

        # verify-backup.sh --section=gitea & verify-cluster.sh snippet
        for cj_v, s3_v, want_rc, want_sub in (
            (cj_json(last_success=now_iso), "secret/gitea-backup-s3-credentials", 0, "gitea-backup lastSuccessfulTime"),
            (cj_json(last_success="", last_sched=now_iso), "secret/gitea-backup-s3-credentials", 1, "has never succeeded"),
            (cj_json(last_success=old_iso), "secret/gitea-backup-s3-credentials", 1, "more than 26h ago"),
        ):
            env = {"PATH": f"{bin_d}:{os.environ['PATH']}", "CJ": cj_v, "CM_DST": cm_json(good_pem), "S3SECRET": s3_v}
            pv = subprocess.run(["/bin/bash", str(root / VERIFY_BACKUP), "--section=gitea"],
                                env=env, cwd=root, capture_output=True, text=True, timeout=HANG_TIMEOUT)
            assert pv.returncode == want_rc and want_sub in pv.stdout, f"want rc={want_rc} ({want_sub}), got {pv.returncode}:\n{pv.stdout}\n{pv.stderr}"


def rep_once(old: str, new: str) -> Callable[[str], str]:
    def fn(s: str) -> str:
        assert old in s, f"mutator target not found: {old!r}"
        return s.replace(old, new, 1)
    return fn


MUTATIONS: list[tuple[str, str, Callable[[str], str], str]] = [
    ("Application deploys nothing", APP, rep_once('include: "gitea-backup.yaml"', 'include: "none.yaml"'), "static"),
    ("Application wrong namespace", APP, rep_once("  namespace: devtools\n  annotations:", "  namespace: storage\n  annotations:"), "static"),
    ("CronJob wrong schedule", MANIFEST, rep_once('schedule: "40 2 * * *"', 'schedule: "0 2 * * *"'), "static"),
    ("CronJob wrong timeZone", MANIFEST, rep_once('timeZone: "Etc/UTC"', 'timeZone: "Asia/Seoul"'), "static"),
    ("CronJob uses Forbid instead of Replace", MANIFEST, rep_once("concurrencyPolicy: Replace", "concurrencyPolicy: Forbid"), "static"),
    ("Pod gets gitea label", MANIFEST, rep_once("          labels:\n            app.kubernetes.io/name: gitea-backup", "          labels:\n            app.kubernetes.io/name: gitea"), "static"),
    ("Pod gets app=gitea label", MANIFEST, rep_once("          labels:\n            app.kubernetes.io/name: gitea-backup\n            app.kubernetes.io/part-of: gitea-backup", "          labels:\n            app.kubernetes.io/name: gitea-backup\n            app: gitea"), "static"),
    ("Pod drops Velero exclude label", MANIFEST, rep_once('            velero.io/exclude-from-backup: "true"', '            velero.io/exclude-from-backup: "false"'), "static"),
    ("Pod drops Velero volumes exclude", MANIFEST, rep_once("            backup.velero.io/backup-volumes-excludes: work,out", "            backup.velero.io/backup-volumes-excludes: out"), "static"),
    ("Pod opts out of Istio ambient mesh", MANIFEST, rep_once('            velero.io/exclude-from-backup: "true"', '            velero.io/exclude-from-backup: "true"\n            istio.io/dataplane-mode: none'), "static"),
    ("archive uses wrong Gitea image tag", MANIFEST, rep_once("              image: docker.gitea.com/gitea:28.4.0-rootless", "              image: docker.gitea.com/gitea:28.3.0-rootless"), "static"),
    ("archive mounts PVC rw", MANIFEST, rep_once("- name: gitea-data\n                  mountPath: /src\n                  readOnly: true", "- name: gitea-data\n                  mountPath: /src\n                  readOnly: false"), "static"),
    ("encrypt mounts PVC directly", MANIFEST, rep_once("volumeMounts:\n                - name: work\n                  mountPath: /work\n                - name: out", "volumeMounts:\n                - name: gitea-data\n                  mountPath: /src\n                  readOnly: true\n                - name: work\n                  mountPath: /work\n                - name: out"), "static"),
    ("work volume not Memory", MANIFEST, rep_once("emptyDir:\n                medium: Memory\n                sizeLimit: 512Mi", "emptyDir:\n                sizeLimit: 512Mi"), "static"),
    ("S3 identity grants Read", LIB, rep_once('if [ "${names[$i]}" != gitea ]; then', "if true; then"), "static"),
    ("08-4 omits gitea-backup bucket", STORAGE, rep_once("tempo gitea-backup", "tempo"), "static"),
    ("storage ingress policy omits gitea-backup", NETPOL, rep_once("app.kubernetes.io/name: gitea-backup", "app.kubernetes.io/name: wrong-backup"), "static"),
    ("quota shrunk below burst", QUOTAS, rep_once('limits.cpu: "109"', 'limits.cpu: "108"'), "static"),
    ("upgrade-waves drops gitea-backup", WAVES, rep_once('    "gitea-backup": "Daily encrypted Gitea persistent-volume backup CronJob; image tag follows the Gitea chart (#1207).",\n', ""), "static"),
    ("S3 keys unreadable for the upload user", MANIFEST, rep_once("                secretName: gitea-backup-s3-credentials\n", "                secretName: gitea-backup-s3-credentials\n                defaultMode: 0400\n"), "static"),
    ("runbook does not load the S3 identity", RUNBOOK, rep_once("ensure_s3_identities; s3_sync_server_config", "ensure_s3_identities"), "static"),
    ("runbook omits untested note", RUNBOOK, lambda s: s.replace("시험하지 않음", "검증 완료"), "static"),
    ("README reintroduces no-other-backup claim", README, rep_once("Harbor job-logs and SeaweedFS master data have\nno other backup either", "Gitea, Harbor job-logs and SeaweedFS master\ndata have no other backup either"), "static"),
    ("GiteaBackupStale exempts suspend", ALERTS, rep_once('            unless on (namespace, cronjob) (max by (namespace, cronjob) (kube_cronjob_status_last_successful_time{namespace="devtools",cronjob="gitea-backup"}) > 0)\n              )\n            )\n          for: 15m', '            unless on (namespace, cronjob) (max by (namespace, cronjob) (kube_cronjob_status_last_successful_time{namespace="devtools",cronjob="gitea-backup"}) > 0)\n              )\n            )\n            unless on (namespace, cronjob) (max by (namespace, cronjob) (kube_cronjob_spec_suspend{namespace="devtools",cronjob="gitea-backup"}) == 1)\n          for: 15m'), "alerts"),
    ("GiteaBackupStale too slow", ALERTS, rep_once('cronjob="gitea-backup"}) > 93600)\n                and', 'cronjob="gitea-backup"}) > 9360000)\n                and'), "alerts"),
    ("GiteaBackupAbsent dropped", ALERTS, rep_once('absent(kube_cronjob_created{namespace="devtools",cronjob="gitea-backup"})', 'vector(0) > 1'), "alerts"),
    ("GiteaBackupJobFailed dropped", ALERTS, rep_once("alert: GiteaBackupJobFailed", "alert: GiteaBackupJobWrong"), "alerts"),
    ("archive skips git fsck", MANIFEST, rep_once('if ! git -c safe.directory=\'*\' -C "${STAGE}/${rel}" fsck --full >/dev/null; then', "if false; then"), "archive"),
    ("archive retries only once", MANIFEST, rep_once('MAX_ATTEMPTS="${MAX_ATTEMPTS:-3}"', 'MAX_ATTEMPTS="1"'), "archive"),
    ("archive copies transient queues", MANIFEST, rep_once("gitea/conf jwt ssh", "gitea/conf queues jwt ssh"), "encrypt"),
    ("archive allows missing app.ini", MANIFEST, lambda s: s.replace('[ -f "${SRC}/gitea/conf/app.ini" ] || fail', "true || fail", 1).replace('[ -f "${STAGE}/gitea/conf/app.ini" ] || fail', "true || fail", 1), "archive"),
    ("archive allows zero repos", MANIFEST, rep_once('[ "${REPO_COUNT}" -gt 0 ] || fail', "true || fail"), "archive"),
    ("degraded: archive fails fatally on fsck instead of degraded", MANIFEST, rep_once('if [ "${fsck_ok}" -eq 0 ] && [ -s "${BAD_REPOS}" ]; then', 'if [ "${fsck_ok}" -eq 0 ]; then fail "bad repo"; fi\n                  if false; then'), "archive"),
    ("degraded: archive stops on first bad repo on last attempt", MANIFEST, rep_once('if [ "${attempt}" -lt "${MAX_ATTEMPTS}" ]; then\n                            break\n                          fi', "break"), "archive"),
    ("degraded: archive ignores copy error instead of fatal", MANIFEST, rep_once('[ "${copy_ok}" -eq 1 ] || fail "Gitea volume copy failed after ${MAX_ATTEMPTS} attempts"', "true"), "archive"),
    ("degraded: encrypt skips copying work/degraded", MANIFEST, rep_once('if [ -s "${DEGRADED_IN}" ]; then', "if false; then"), "encrypt"),
    ("degraded: encrypt keeps out/degraded 0600", MANIFEST, rep_once('chmod 0644 "${TMP_DEG}"', 'chmod 0600 "${TMP_DEG}"'), "encrypt"),
    ("degraded: encrypt leaks work/degraded in trap", MANIFEST, rep_once('rm -f "${PLAIN}" "${PLAIN_SUM}" "${DEGRADED_IN}" "${TMP}" "${TMP_DEG}"', 'rm -f "${PLAIN}" "${PLAIN_SUM}" "${TMP}" "${TMP_DEG}"'), "encrypt"),
    ("degraded: upload exits 0 on degraded", MANIFEST, rep_once('echo "backup DEGRADED: s3://${BUCKET}/${NAME} (${SIZE} bytes, CMS/AES-256-CBC, sha256=${SHA}; ${REASONS:-degraded})"\n                    exit 1', 'echo "backup DEGRADED: s3://${BUCKET}/${NAME} (${SIZE} bytes, CMS/AES-256-CBC, sha256=${SHA}; ${REASONS:-degraded})"\n                    exit 0'), "upload"),
    ("degraded: upload skips degraded check", MANIFEST, rep_once('if [ -f "${DEGRADED}" ]; then\n                    REASONS=', 'if false; then\n                    REASONS='), "upload"),
    ("degraded: manifest drops backoffLimit 1 accepted comment", MANIFEST, lambda s: s.replace("second upload", "retry").replace("Second upload", "retry"), "static"),
    ("unknown paths: archive drops lfs include", MANIFEST, rep_once("actions_log lfs custom", "actions_log custom"), "encrypt"),
    ("unknown paths: archive drops gitea/public include", MANIFEST, rep_once("gitea/lfs gitea/public gitea/templates", "gitea/lfs gitea/templates"), "encrypt"),
    ("unknown paths: archive skips $SRC/gitea unknown check", MANIFEST, rep_once('check_unknown_in_dir "${SRC}/gitea" "gitea/" "gitea"', "# skip gitea unknown check"), "archive"),
    ("unknown paths: archive forgets gitea/git exclude", MANIFEST, rep_once("templates|queues|tmp|home|repo-archive|indexers|sessions|log|git|.nfs*)", "templates|queues|tmp|home|repo-archive|indexers|sessions|log|.nfs*)"), "archive"),
    ("unknown paths: NFS leftovers count as unknown", MANIFEST, rep_once("|repo-archive|indexers|sessions|log|.nfs*)\n                            known=1", "|repo-archive|indexers|sessions|log)\n                            known=1"), "archive"),
    ("runbook 5.1 hash check does not parse", RUNBOOK, rep_once("fsck_failed|not_included)=' |", "fsck_failed|not_included)='' |"), "static"),
    ("runbook 5.1 hash check drops the comparison", RUNBOOK, rep_once("| sha256sum -c -)", "| cat)"), "encrypt"),
    ("runbook transfer re-packs on the operator's host", RUNBOOK, rep_once("gitea-restore/gitea.tar.gz' < ~/gitea-restore/gitea.tar.gz", "gitea-restore/gitea.tar.gz' < <(tar -czf - -C ~/gitea-restore/unpacked .)"), "encrypt"),
    ("runbook transfer is not verified on the node", RUNBOOK, rep_once("| sha256sum --quiet -c -", "| cat >/dev/null"), "encrypt"),
    ("runbook 5.3 leaves the marker to root", RUNBOOK, rep_once('   chown "${SUDO_UID}:${SUDO_GID}" "${MARKER_OUT}"', "   : "), "encrypt"),
    ("runbook keeps plaintext", RUNBOOK, rep_once("find ~/gitea-restore -depth -delete", "ls ~/gitea-restore"), "static"),
    ("unknown paths: archive treats empty dir as degraded", MANIFEST, rep_once('[ -n "$(ls -A "$1" 2>/dev/null)" ]', "return 0"), "archive"),
    ("refs: archive skips git for-each-ref comparison", MANIFEST, rep_once('[ "${d_pre}" != "${d_post}" ] || [ "${d_post}" != "${d_copy}" ]', "false"), "archive"),
    ("sync_recipient: uses kubectl apply instead of replace", LIB_ACT, rep_once('apply_cmd="replace"', 'apply_cmd="apply"'), "scripts"),
    ("restore 5.2 keeps rollout status", RUNBOOK, rep_once('left=$(kubectl -n devtools get pod -l app.kubernetes.io/name=gitea -o name)', 'kubectl -n devtools rollout status deployment/gitea --timeout=120s'), "static"),
    ("restore 5.2/5.3 drops no-matching-resources guard", RUNBOOK, lambda s: s.replace('*"no matching resources"*|*"No matching resources"*) ;;', '*"never_match"*) ;;'), "static"),
    ("restore 5.3 drops scale-to-0 gate", RUNBOOK, lambda s: s[:s.index("### 5.3 ")] + s[s.index("### 5.3 "):].replace("kubectl -n devtools scale deployment gitea --replicas=0\n", "", 1), "static"),
    ("restore 5.3 moves marker write after start", RUNBOOK, rep_once('printf "%s\\n" "${MARKER_VAL}" > "${TARGET}/.restore-verify-marker"', "# marker moved"), "static"),
    ("restore 5.3 drops pod marker remove", RUNBOOK, rep_once('kubectl exec -n devtools "${GITEA_POD}" -c gitea -- rm -f /data/.restore-verify-marker', "# skip rm"), "static"),
    ("restore 5.3 drops .before-restore-* explanation", RUNBOOK, lambda s: s.replace(".before-restore-", ".old-backup-"), "static"),
    ("restore 5.2 omits not scaling gitea in scenario 4", RUNBOOK, rep_once("시나리오 4(시나리오 3 Step 2–10)를 진행할 때 **Step 10에서 `gitea`는 `--replicas=1`로 올리지 마십시오**", "시나리오 4를 진행합니다"), "static"),
    ("DR scenario 3 step 10 drops 5.3 note", DR_DOC, rep_once("gitea-backup.md#53-pvc-파일-복원-및-확인", "gitea-backup.md#other"), "static"),
    ("runbook section 2 drops master-1 sync before lib.sh", RUNBOOK, lambda s: s.replace("master-1", "cluster"), "static"),
    ("runbook section 3 reintroduces || true", RUNBOOK, rep_once('kubectl -n devtools get "job/${JOB}"\nif [ "${state}" != "complete" ]; then', 'kubectl -n devtools get "job/${JOB}" || true\n  if [ "${state}" != "complete" ]; then'), "static"),
    ("runbook section 3 drops condition=failed", RUNBOOK, rep_once("--for=condition=failed", "--for=condition=complete"), "static"),
    ("runbook symptoms table drops backup DEGRADED", RUNBOOK, lambda s: s.replace("backup DEGRADED", "backup WARN"), "static"),
    ("encrypt skips gzip -t", MANIFEST, rep_once('gzip -t "${PLAIN}" || fail', "true || fail"), "encrypt"),
    ("encrypt skips sha256 handover verification", MANIFEST, rep_once('[ "${GOT_SUM}" = "${WANT_SUM}" ] || fail', "true || fail"), "encrypt"),
    ("encrypt accepts private key", MANIFEST, rep_once("if grep -q 'PRIVATE KEY' \"${CERT}\"; then fail", "if false; then fail"), "encrypt"),
    ("encrypt accepts weak 2048 RSA key", MANIFEST, rep_once('[ "${BITS:-0}" -ge 3072 ] || fail', "true || fail"), "encrypt"),
    ("encrypt accepts EC key", MANIFEST, rep_once("grep -q 'Public Key Algorithm: rsaEncryption' || fail", "cat >/dev/null || fail"), "encrypt"),
    ("encrypt skips recipient fingerprint pin", MANIFEST, rep_once('[ "${FPR}" = "${WANT}" ] || fail', "true || fail"), "encrypt"),
    ("encrypt leaks plaintext in trap", MANIFEST, rep_once('trap \'rm -f "${PLAIN}" "${PLAIN_SUM}" "${DEGRADED_IN}" "${TMP}" "${TMP_DEG}"\' EXIT', "trap '' EXIT"), "encrypt"),
    ("upload drops KEEP_MIN floor", MANIFEST, rep_once("NR > keep && $1 != new && $1 < cut", "$1 != new && $1 < cut"), "upload"),
    ("upload expires young objects", MANIFEST, rep_once("NR > keep && $1 != new && $1 < cut", "NR > keep && $1 != new"), "upload"),
    ("upload deletes foreign files", MANIFEST, rep_once("| grep -E '^gitea-[0-9]{8}T[0-9]{6}Z\\.tar\\.gz\\.cms$'", "| cat"), "upload"),
    ("upload ignores ETag mismatch", MANIFEST, rep_once('[ "${ETAG}" = "\\"${MD5}\\"" ] || fail', "true || fail"), "upload"),
    ("upload deletes before logging OK", MANIFEST, rep_once('echo "backup OK: s3://${BUCKET}/${NAME} (${SIZE} bytes, CMS/AES-256-CBC, sha256=${SHA})"\n', ''), "upload"),
    ("recipient sync copies private key", LIB_ACT, rep_once('if "PRIVATE KEY" in str(val):\n        sys.exit(10)', "if False:\n        sys.exit(10)"), "scripts"),
    ("activation ignores missing S3 secret", LIB_ACT, rep_once(
        's3_secret=$(kubectl get secret gitea-backup-s3-credentials -n "${ns}" --ignore-not-found -o name 2>/dev/null) || rc=$?\n'
        '    if [ "${rc}" -ne 0 ]; then\n'
        '      OPENBAO_BACKUP_MSG="unable to query Secret ${ns}/gitea-backup-s3-credentials"\n'
        '      return 2\n'
        '    fi\n'
        '    if [ -z "${s3_secret}" ]; then',
        's3_secret="secret/gitea-backup-s3-credentials"\n    if false; then',
    ), "scripts"),
    ("activation skips 26h staleness check", LIB_ACT, rep_once('[ "${success_age}" -gt 93600 ]', '[ "${success_age}" -gt 99999999 ]'), "scripts"),
    ("Phase 2 ignores degraded gitea-backup", PHASE2, rep_once('DEGRADED_REASONS+=("gitea-backup: ${OPENBAO_BACKUP_MSG}', 'echo "ignore: ${OPENBAO_BACKUP_MSG}'), "scripts"),
]


def run_suite(root: Path, suite: str) -> None:
    if suite == "static":
        check_static(root)
    elif suite == "alerts":
        check_alerts(root)
    elif suite == "archive":
        check_archive(root)
    elif suite == "encrypt":
        check_encrypt_and_roundtrip(root)
    elif suite == "upload":
        check_upload(root)
    elif suite == "scripts":
        check_recipient_sync_and_scripts(root)
    else:
        raise ValueError(suite)


def run_one_mutation(item: tuple[int, tuple[str, str, Callable[[str], str], str], dict[str, str]]) -> str:
    idx, (desc, target, mutator, suite), baseline = item
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        for rel, content in baseline.items():
            p = tmp / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(mutator(content) if rel == target else content, encoding="utf-8")
        try:
            run_suite(tmp, suite)
        except (AssertionError, subprocess.CalledProcessError, yaml.YAMLError, ValueError):
            return desc
    raise AssertionError(f"Mutation #{idx} {desc!r} SURVIVED in suite {suite}!")


def mutation_verify(root: Path) -> int:
    _ensure_seed_src()
    dummy = Path(_CERT_DIR.name)
    make_cert(dummy, "good")
    make_cert(dummy, "weak", newkey=("rsa:2048",))
    make_cert(dummy, "ec", newkey=("ec", "prime256v1"))
    make_cert(dummy, "expiring", days="1")
    make_cert(dummy, "rotated")
    baseline = {rel: (root / rel).read_text(encoding="utf-8") for rel in CHECK_FILES}
    tasks = [(i, item, baseline) for i, item in enumerate(MUTATIONS)]
    with ThreadPoolExecutor(max_workers=4) as pool:
        for desc in pool.map(run_one_mutation, tasks):
            print(f"REJECTED: {desc}")
    print(f"PASS: R521 rejected all {len(MUTATIONS)} mutations")
    return len(MUTATIONS)


def main() -> int:
    ensure_tools()
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", type=Path, default=ROOT)
    ap.add_argument("--mutation-verify", action="store_true")
    args = ap.parse_args()

    check_static(args.root)
    check_alerts(args.root)
    check_archive(args.root)
    check_encrypt_and_roundtrip(args.root)
    check_upload(args.root)
    check_recipient_sync_and_scripts(args.root)

    if args.mutation_verify:
        mutation_verify(args.root)

    print("R521 gitea-backup: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
