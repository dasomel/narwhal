#!/usr/bin/env python3
"""R520 (#1206): Velero schedule labelSelector non-empty values, Restore spec allowlist, and behavioral restore/velero gates."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Tuple

import yaml

ROOT = Path(__file__).resolve().parents[3]
VELERO_YAML = "gitops/charts/narwhal-apps/templates/velero.yaml"
VELERO_CRDS = "gitops/resources/velero-crds.yaml"
STORAGE_SH = "scripts/cluster/08-4-storage.sh"
VERIFY_BACKUP = "scripts/test/verify-backup.sh"
VELERO_DOCS = (
    "docs/vagrant/disaster-recovery.md",
    "docs/vagrant/operations.md",
    "docs/common/storage-protection-policy.md",
    "docs/runbooks/seaweedfs-s3-auth.md",
    "README.md",
    "README-ko.md",
)
INSTALL_MARKER = "cat > /tmp/velero-values.yaml << EOF\n"

# Complete Restore.spec fields verified against gitops/resources/velero-crds.yaml (Velero v1.19.0).
RESTORE_SPEC_ALLOWLIST = frozenset({
    "allowExistingVolumeMismatch",
    "backupName",
    "csiSnapshotTimeout",
    "excludedNamespaces",
    "excludedResources",
    "existingResourcePolicy",
    "existingVolumeDataPolicy",
    "hooks",
    "includeClusterResources",
    "includedNamespaces",
    "includedResources",
    "itemOperationTimeout",
    "labelSelector",
    "namespaceMapping",
    "orLabelSelectors",
    "preserveNodePorts",
    "resourceModifier",
    "resourcePolicy",
    "restorePVs",
    "restoreStatus",
    "scheduleName",
    "skipDefaultResourceModifier",
    "uploaderConfig",
})

STUB_KUBECTL = r"""#!/bin/sh
set -eu
calls_file="${FAKE_CALLS}"
state_dir="${FAKE_STATE_DIR}"
mode="${FAKE_MODE}"
ns_file="${state_dir}/restore_test_ns.purpose"
pv_polls_file="${state_dir}/pv_polls.txt"

cmd="${1:-}"
res="${2:-}"
stdin_data=""
for a in "$@"; do
  if [ "$a" = "-" ]; then
    stdin_data=$(cat)
    break
  fi
done

# Record invocation (args + stdin) for assertions
printf 'CALL:' >> "${calls_file}"
for a in "$@"; do
  printf ' %s' "$a" >> "${calls_file}"
done
printf '\n' >> "${calls_file}"
if [ -n "${stdin_data}" ]; then
  printf '%s\n---END-STDIN---\n' "${stdin_data}" >> "${calls_file}"
fi

case "${cmd}:${res}" in
  get:pods)
    echo "velero-0 1/1 Running 0 1d"
    ;;
  get:daemonset)
    echo "3"
    ;;
  get:backupstoragelocations.velero.io)
    echo "Available"
    ;;
  get:schedules.velero.io)
    names="velero-daily-full velero-daily-gitea velero-daily-harbor velero-daily-openbao"
    if [ "${mode}" = "zero_items" ]; then
      names="${names} velero-daily-databases"
    fi
    case "$*" in
      *jsonpath=*)
        for n in ${names}; do echo "${n}"; done
        ;;
      *)
        for n in ${names}; do echo "${n}  0 2 * * *  2026-12-28T00:00:00Z  1d"; done
        ;;
    esac
    ;;
  get:backups.velero.io)
    case "$*" in
      *schedule-name*)
        echo "velero-daily-full|velero-daily-full-20261228020000|Completed|1774"
        echo "velero-daily-gitea|velero-daily-gitea-20261228030000|Completed|512"
        echo "velero-daily-harbor|velero-daily-harbor-20261228040000|Completed|320"
        if [ "${mode}" = "missing_items" ]; then
          echo "velero-daily-openbao|velero-daily-openbao-20261228050000|Completed|"
        else
          echo "velero-daily-openbao|velero-daily-openbao-20261228050000|Completed|42"
        fi
        if [ "${mode}" = "zero_items" ]; then
          echo "velero-daily-databases|velero-daily-databases-20261228010000|Completed|0"
        fi
        ;;
      *"items[-1:]"*)
        echo "velero-daily-openbao-20261228050000"
        ;;
      *"range .items"*)
        echo "velero-daily-openbao-20261228050000 Completed"
        ;;
      *startTimestamp*)
        date -u '+%Y-%m-%dT%H:%M:%SZ'
        ;;
      *"{.status.phase}"*)
        echo "Completed"
        ;;
    esac
    ;;
  get:namespace|get:ns)
    if [ "${mode}" = "foreign_ns" ]; then
      case "$*" in
        *purpose*) echo "" ;;
        *) echo "restore-test   Active   1d" ;;
      esac
      exit 0
    fi
    if [ -f "${ns_file}" ]; then
      case "$*" in
        *purpose*) cat "${ns_file}" ;;
        *) echo "restore-test   Active   1m" ;;
      esac
      exit 0
    fi
    echo 'Error from server (NotFound): namespaces "restore-test" not found' >&2
    exit 1
    ;;
  create:namespace|create:ns)
    printf '' > "${ns_file}"
    echo "namespace/${3:-restore-test} created"
    ;;
  create:-f)
    if printf '%s\n' "${stdin_data}" | grep -q '^kind: Namespace'; then
      purpose=$(printf '%s\n' "${stdin_data}" | awk -F': ' '/narwhal\.io\/purpose:/ {print $2; exit}' | tr -d " '\"")
      printf '%s' "${purpose}" > "${ns_file}"
      echo "namespace/restore-test created"
    elif printf '%s\n' "${stdin_data}" | grep -q '^kind: Restore'; then
      echo "restore.velero.io/verify-restore created"
    fi
    ;;
  apply:*)
    if [ "${mode}" = "policy_fail" ]; then
      echo "Error from server (Forbidden): networkpolicies.networking.k8s.io forbidden" >&2
      exit 1
    fi
    ;;
  get:restores.velero.io)
    if [ "${mode}" = "timeout" ]; then
      case "$*" in
        *phase*) echo "InProgress" ;;
        *warnings*|*errors*) echo "0" ;;
        *) echo "" ;;
      esac
    else
      case "$*" in
        *phase*) echo "Completed" ;;
        *) echo "0" ;;
      esac
    fi
    ;;
  get:podvolumerestores.velero.io)
    rname=$(printf '%s' "$*" | sed -n 's/.*velero\.io\/restore-name=\([^ ]*\).*/\1/p')
    echo "{\"items\":[{\"metadata\":{\"name\":\"pvr-1\",\"labels\":{\"velero.io/restore-name\":\"${rname}\"}},\"status\":{\"phase\":\"Completed\",\"progress\":{\"bytesDone\":263412,\"totalBytes\":263412}}}]}"
    ;;
  delete:namespace|delete:ns)
    rm -f "${ns_file}"
    echo 'namespace "restore-test" deleted'
    ;;
  get:pv)
    count=0
    [ -f "${pv_polls_file}" ] && count=$(cat "${pv_polls_file}")
    count=$((count + 1))
    printf '%s' "${count}" > "${pv_polls_file}"
    if [ "${mode}" = "happy" ] && [ "${count}" -ge 2 ]; then
      echo "Released restore-test pvc-verify-123"
    fi
    ;;
  delete:pv)
    echo "persistentvolume \"${3:-}\" deleted"
    ;;
esac
exit 0
"""



def _check_selector(selector: Any, context: str, errors: List[str]) -> None:
    if selector is None:
        return
    if not isinstance(selector, dict):
        errors.append(f"{context}: labelSelector must be a mapping")
        return
    match_labels = selector.get("matchLabels")
    if match_labels is not None:
        if not isinstance(match_labels, dict) or not match_labels:
            errors.append(f"{context}: matchLabels must be a non-empty mapping")
        else:
            for key, val in match_labels.items():
                if not isinstance(val, str) or not val.strip():
                    errors.append(f"{context}: matchLabels[{key!r}] must have a non-empty value, got {val!r}")
    match_exprs = selector.get("matchExpressions")
    if match_exprs is not None:
        if not isinstance(match_exprs, list) or not match_exprs:
            errors.append(f"{context}: matchExpressions must be a non-empty list")
        else:
            for idx, expr in enumerate(match_exprs):
                if not isinstance(expr, dict):
                    errors.append(f"{context}: matchExpressions[{idx}] must be a mapping")
                    continue
                op = expr.get("operator")
                vals = expr.get("values")
                if op in ("In", "NotIn"):
                    if not isinstance(vals, list) or not vals:
                        errors.append(f"{context}: matchExpressions[{idx}] ({op}) requires non-empty values")
                    elif any(not isinstance(v, str) or not v.strip() for v in vals):
                        errors.append(f"{context}: matchExpressions[{idx}] has empty value in {vals!r}")


def _check_schedules_doc(values: Any, source_name: str, errors: List[str]) -> None:
    if not isinstance(values, dict):
        errors.append(f"{source_name}: Helm values must be a mapping")
        return
    schedules = values.get("schedules")
    if not isinstance(schedules, dict) or not schedules:
        errors.append(f"{source_name}: no Velero schedules found")
        return
    for name, cfg in schedules.items():
        if not isinstance(cfg, dict):
            errors.append(f"{source_name}: schedule {name} must be a mapping")
            continue
        tmpl = cfg.get("template")
        if not isinstance(tmpl, dict):
            errors.append(f"{source_name}: schedule {name} missing template")
            continue
        if "labelSelector" in tmpl:
            _check_selector(tmpl["labelSelector"], f"{source_name} schedule {name}", errors)
        if "orLabelSelectors" in tmpl:
            ors = tmpl["orLabelSelectors"]
            if not isinstance(ors, list):
                errors.append(f"{source_name} schedule {name}: orLabelSelectors must be a list")
            else:
                for i, sel in enumerate(ors):
                    _check_selector(sel, f"{source_name} schedule {name} orLabelSelectors[{i}]", errors)


def _extract_heredocs(script_text: str) -> List[Tuple[int, str, str]]:
    """Return list of (start_offset, header_line, body) for EOF heredocs in shell script."""
    results: List[Tuple[int, str, str]] = []
    pattern = re.compile(r"^([^\n]*<<-?\s*['\"]?EOF['\"]?[^\n]*)\n(.*?)\nEOF\b", re.M | re.S)
    for m in pattern.finditer(script_text):
        results.append((m.start(), m.group(1), m.group(2)))
    return results


def _run_behavioral_checks(verify_text: str, errors: List[str]) -> None:
    """Run verify-backup.sh under /bin/bash against a stubbed kubectl across all gate scenarios."""
    with tempfile.TemporaryDirectory() as tmp:
        root_tmp = Path(tmp)
        script_path = root_tmp / "scripts/test/verify-backup.sh"
        script_path.parent.mkdir(parents=True, exist_ok=True)
        script_path.write_text(verify_text, encoding="utf-8")

        bin_dir = root_tmp / "bin"
        bin_dir.mkdir()
        kubectl_bin = bin_dir / "kubectl"
        kubectl_bin.write_text(STUB_KUBECTL, encoding="utf-8")
        kubectl_bin.chmod(0o755)
        sleep_bin = bin_dir / "sleep"
        sleep_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        sleep_bin.chmod(0o755)

        def run_case(mode: str, args: List[str]) -> Tuple[int, str, List[Dict[str, Any]]]:
            calls_file = root_tmp / f"calls-{mode}-{len(args)}.log"
            state_dir = root_tmp / f"state-{mode}-{len(args)}"
            state_dir.mkdir(parents=True, exist_ok=True)
            if calls_file.exists():
                calls_file.unlink()
            env = {
                "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                "HOME": str(root_tmp),
                "FAKE_MODE": mode,
                "FAKE_CALLS": str(calls_file),
                "FAKE_STATE_DIR": str(state_dir),
            }
            proc = subprocess.run(
                ["/bin/bash", str(script_path), *args],
                cwd=str(root_tmp),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=15,
            )
            calls: List[Dict[str, Any]] = []
            if calls_file.is_file():
                lines = calls_file.read_text(encoding="utf-8").splitlines()
                i = 0
                while i < len(lines):
                    if lines[i].startswith("CALL: "):
                        cargs = lines[i][6:].split()
                        stdin_lines: List[str] = []
                        i += 1
                        if "-f" in cargs and "-" in cargs:
                            while i < len(lines) and lines[i] != "---END-STDIN---":
                                stdin_lines.append(lines[i])
                                i += 1
                            if i < len(lines) and lines[i] == "---END-STDIN---":
                                i += 1
                        calls.append({"args": cargs, "stdin": "\n".join(stdin_lines)})
                    else:
                        i += 1
            return proc.returncode, proc.stdout, calls

        def has_restore_create(calls: List[Dict[str, Any]]) -> bool:
            for c in calls:
                if c["args"][:1] == ["create"] and c["stdin"]:
                    if any(isinstance(d, dict) and d.get("kind") == "Restore" for d in yaml.safe_load_all(c["stdin"])):
                        return True
            return False

        # 1. Happy path: --section=velero
        rc, out, _ = run_case("happy", ["--section=velero"])
        if rc != 0 or "[FAIL]" in out or "[WARN]" in out:
            errors.append(f"{VERIFY_BACKUP}: behavioral happy --section=velero failed (rc={rc}): {out.strip()}")

        # 2. Happy path: --section=restore --restore
        rc, out, calls = run_case("happy", ["--section=restore", "--restore"])
        if rc != 0 or "[FAIL]" in out:
            errors.append(f"{VERIFY_BACKUP}: behavioral happy --section=restore failed (rc={rc}): {out.strip()}")
        else:
            ns_labeled = False
            for c in calls:
                if c["args"][:1] == ["create"] and c["stdin"]:
                    for d in yaml.safe_load_all(c["stdin"]):
                        if isinstance(d, dict) and d.get("kind") == "Namespace":
                            labels = (d.get("metadata") or {}).get("labels") or {}
                            if labels.get("narwhal.io/purpose") == "verify-backup-restore":
                                ns_labeled = True
            if not ns_labeled:
                errors.append(f"{VERIFY_BACKUP}: behavioral happy path did not label restore-test with narwhal.io/purpose=verify-backup-restore at creation")
            if not has_restore_create(calls):
                errors.append(f"{VERIFY_BACKUP}: behavioral happy path did not create Restore CR")
            if not any(c["args"][:2] == ["delete", "namespace"] for c in calls):
                errors.append(f"{VERIFY_BACKUP}: behavioral happy path did not delete restore-test namespace")
            pv_gets = sum(1 for c in calls if c["args"][:2] == ["get", "pv"])
            if pv_gets < 2 or not any(c["args"][:3] == ["delete", "pv", "pvc-verify-123"] for c in calls):
                errors.append(f"{VERIFY_BACKUP}: behavioral happy path did not retry Released PV cleanup (get pv={pv_gets})")
            if "[WARN]" in out:
                errors.append(f"{VERIFY_BACKUP}: behavioral happy --section=restore produced unexpected warning: {out.strip()}")

        # 3. Policy apply fails -> fail and NO Restore created
        rc, out, calls = run_case("policy_fail", ["--section=restore", "--restore"])
        if rc == 0:
            errors.append(f"{VERIFY_BACKUP}: behavioral policy_fail must exit non-zero")
        if has_restore_create(calls):
            errors.append(f"{VERIFY_BACKUP}: behavioral policy_fail created a Restore CR after NetworkPolicy apply failed")

        # 4. Foreign namespace (missing label) -> fail and touch NOTHING
        rc, out, calls = run_case("foreign_ns", ["--section=restore", "--restore"])
        if rc == 0:
            errors.append(f"{VERIFY_BACKUP}: behavioral foreign_ns must exit non-zero")
        touched = [
            c["args"] for c in calls
            if c["args"][:1] in (["delete"], ["apply"], ["create"], ["label"], ["patch"])
            or c["args"][:2] == ["get", "pv"]
        ]
        if touched:
            errors.append(f"{VERIFY_BACKUP}: behavioral foreign_ns touched cluster objects: {touched}")

        # 5. Timeout -> fail, keep namespace, print still-running notice + cleanup commands
        rc, out, calls = run_case("timeout", ["--section=restore", "--restore"])
        if rc == 0:
            errors.append(f"{VERIFY_BACKUP}: behavioral timeout must exit non-zero")
        if any(c["args"][:1] == ["delete"] for c in calls):
            errors.append(f"{VERIFY_BACKUP}: behavioral timeout deleted namespace or PVs while Restore was non-terminal")
        for required_cmd in ("get restores.velero.io", "kubectl delete namespace restore-test", "kubectl delete pv"):
            if required_cmd not in out:
                errors.append(f"{VERIFY_BACKUP}: behavioral timeout output missing cleanup command {required_cmd!r}")

        # 6. 0 itemsBackedUp and missing itemsBackedUp -> fail in --section=velero
        for zmode in ("zero_items", "missing_items"):
            rc, out, _ = run_case(zmode, ["--section=velero"])
            if rc == 0 or "[FAIL]" not in out:
                errors.append(f"{VERIFY_BACKUP}: behavioral {zmode} in --section=velero must fail")

        # 7. PV never becomes Released -> retries 6 times and warns
        rc, out, calls = run_case("pv_none", ["--section=restore", "--restore"])
        pv_gets = sum(1 for c in calls if c["args"][:2] == ["get", "pv"])
        if rc != 0 or pv_gets != 6 or "[WARN]" not in out:
            errors.append(f"{VERIFY_BACKUP}: behavioral pv_none expected 6 PV polls and WARN (rc={rc}, polls={pv_gets})")


@lru_cache(maxsize=4)
def _extract_restore_crd_fields(crds_text: str) -> Optional[FrozenSet[str]]:
    for d in yaml.safe_load_all(crds_text):
        if isinstance(d, dict) and (d.get("metadata") or {}).get("name") == "restores.velero.io":
            return frozenset(
                d["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"].keys()
            )
    return None


def check_repo(root: Path = ROOT, overrides: Optional[Dict[str, str]] = None) -> List[str]:
    def read(rel: str) -> str:
        if overrides is not None:
            if rel not in overrides:
                raise FileNotFoundError(rel)
            return overrides[rel]
        return (root / rel).read_text(encoding="utf-8")

    errors: List[str] = []

    # 0. Verify RESTORE_SPEC_ALLOWLIST matches the v1.19.0 restores.velero.io CRD in this repo
    try:
        crds_text = read(VELERO_CRDS) if (overrides is None or VELERO_CRDS in overrides) else (root / VELERO_CRDS).read_text(encoding="utf-8")
        crd_props = _extract_restore_crd_fields(crds_text)
        if crd_props is None:
            errors.append(f"{VELERO_CRDS}: missing restores.velero.io CRD")
        elif crd_props != RESTORE_SPEC_ALLOWLIST:
            errors.append(
                f"{VELERO_CRDS}: RESTORE_SPEC_ALLOWLIST drifted from CRD spec "
                f"(missing={sorted(crd_props - RESTORE_SPEC_ALLOWLIST)}, extra={sorted(RESTORE_SPEC_ALLOWLIST - crd_props)})"
            )
    except (OSError, KeyError, IndexError, TypeError, yaml.YAMLError) as exc:
        errors.append(f"{VELERO_CRDS}: failed to inspect restores.velero.io CRD: {exc}")

    # 0b. The image has /velero and nothing in PATH, and `-c velero` fails when kubectl picks the node-agent pod,
    # which carries the labels of the Deployment's selector too.
    for rel in VELERO_DOCS:
        text = read(rel) if (overrides is None or rel in overrides) else (root / rel).read_text(encoding="utf-8")
        text = text.replace("\\\n", " ")
        if not re.search(r"-- +/velero ", text):
            errors.append(f"{rel}: no Velero command found")
        for line in text.splitlines():
            for call in re.findall(r"\bkubectl\b[^|;&]*?\bexec\b[^|;&]*?deploy(?:ment)?/velero(?![-\w])[^|;&]*", line):
                if not re.search(r"deploy(?:ment)?/velero +-- +/velero(?![-\w])", call) or re.search(r" (-c|--container)[ =]", call.split(" -- ")[0]):
                    errors.append(f"{rel}: Velero command must be 'deployment/velero -- /velero', got '{call[:90]}'")
            if re.search(r"(^|[^/\w-])velero (backup|restore|schedule) [a-z]", line):
                errors.append(f"{rel}: bare velero command: '{line.strip()[:90]}'")
        if re.search(r"velero backup delete[^\n]*--older-than", text):
            errors.append(f"{rel}: velero backup delete has no --older-than")

    # 1. Check Velero schedules in GitOps velero.yaml
    try:
        velero_doc = yaml.safe_load(read(VELERO_YAML))
        velero_values = velero_doc["spec"]["source"]["helm"]["valuesObject"]
        _check_schedules_doc(velero_values, VELERO_YAML, errors)
    except (OSError, KeyError, TypeError, yaml.YAMLError) as exc:
        errors.append(f"{VELERO_YAML}: failed to parse Velero values: {exc}")

    # 2. Check Velero schedules in 08-4-storage.sh
    try:
        storage_text = read(STORAGE_SH)
        if INSTALL_MARKER not in storage_text:
            errors.append(f"{STORAGE_SH}: missing Velero values heredoc marker")
        else:
            body = storage_text.split(INSTALL_MARKER, 1)[1].split("\nEOF\n", 1)[0]
            install_values = yaml.safe_load(body)
            _check_schedules_doc(install_values, STORAGE_SH, errors)
    except (OSError, yaml.YAMLError) as exc:
        errors.append(f"{STORAGE_SH}: failed to parse Velero values: {exc}")

    # 3. Check Restore manifest and deny-all NetworkPolicy order in verify-backup.sh
    try:
        verify_text = read(VERIFY_BACKUP)
    except OSError as exc:
        errors.append(f"{VERIFY_BACKUP}: missing: {exc}")
        return errors

    heredocs = _extract_heredocs(verify_text)
    restore_docs: List[Tuple[int, str, Dict[str, Any]]] = []
    netpol_docs: List[Tuple[int, str, Dict[str, Any]]] = []

    for offset, header, body in heredocs:
        try:
            doc = yaml.safe_load(body)
        except yaml.YAMLError:
            continue
        if not isinstance(doc, dict):
            continue
        kind = doc.get("kind")
        if kind == "Restore":
            restore_docs.append((offset, header, doc))
        elif kind == "NetworkPolicy":
            netpol_docs.append((offset, header, doc))

    if len(restore_docs) != 1:
        errors.append(f"{VERIFY_BACKUP}: expected exactly 1 Restore manifest heredoc, found {len(restore_docs)}")
    else:
        r_offset, r_header, r_doc = restore_docs[0]
        if r_doc.get("apiVersion") != "velero.io/v1":
            errors.append(f"{VERIFY_BACKUP}: Restore apiVersion must be velero.io/v1, got {r_doc.get('apiVersion')!r}")
        if "2>/dev/null" in r_header or "&>/dev/null" in r_header:
            errors.append(f"{VERIFY_BACKUP}: Restore kubectl create must not hide API errors to /dev/null")
        spec = r_doc.get("spec")
        if not isinstance(spec, dict) or not spec:
            errors.append(f"{VERIFY_BACKUP}: Restore spec must be a non-empty mapping")
        else:
            unknown = sorted(set(spec.keys()) - RESTORE_SPEC_ALLOWLIST)
            if unknown:
                errors.append(f"{VERIFY_BACKUP}: Restore spec contains disallowed field(s): {unknown}")
            if "namespaceMapping" not in spec or not isinstance(spec["namespaceMapping"], dict) or not spec["namespaceMapping"]:
                errors.append(f"{VERIFY_BACKUP}: Restore spec must define non-empty namespaceMapping")

    if len(netpol_docs) != 1:
        errors.append(f"{VERIFY_BACKUP}: expected exactly 1 NetworkPolicy manifest heredoc, found {len(netpol_docs)}")
    else:
        np_offset, np_header, np_doc = netpol_docs[0]
        if "kubectl apply" not in np_header and "kubectl create" not in np_header:
            errors.append(f"{VERIFY_BACKUP}: NetworkPolicy heredoc must be applied with kubectl")
        np_spec = np_doc.get("spec") or {}
        if np_spec.get("podSelector") != {}:
            errors.append(f"{VERIFY_BACKUP}: NetworkPolicy must use podSelector: {{}}, got {np_spec.get('podSelector')!r}")
        policy_types = set(np_spec.get("policyTypes") or [])
        if policy_types != {"Ingress", "Egress"}:
            errors.append(f"{VERIFY_BACKUP}: NetworkPolicy must enforce both Ingress and Egress, got {sorted(policy_types)}")
        if np_spec.get("ingress") or np_spec.get("egress"):
            errors.append(f"{VERIFY_BACKUP}: deny-all NetworkPolicy must not define allow ingress/egress rules")

        if len(restore_docs) == 1:
            r_offset = restore_docs[0][0]
            if np_offset >= r_offset:
                errors.append(f"{VERIFY_BACKUP}: deny-all NetworkPolicy must be applied before Restore CR")

    # 4. Run behavioral tests with stubbed kubectl when structural checks pass
    if not errors:
        _run_behavioral_checks(verify_text, errors)

    return errors


def mutation_verify(root: Path = ROOT) -> None:
    baseline = {
        VELERO_YAML: (root / VELERO_YAML).read_text(encoding="utf-8"),
        VELERO_CRDS: (root / VELERO_CRDS).read_text(encoding="utf-8"),
        STORAGE_SH: (root / STORAGE_SH).read_text(encoding="utf-8"),
        VERIFY_BACKUP: (root / VERIFY_BACKUP).read_text(encoding="utf-8"),
    }

    baseline.update({rel: (root / rel).read_text(encoding="utf-8") for rel in VELERO_DOCS})

    # Positive regressions: non-exec kubectl commands and deploy/velero-ui must pass (#1207).
    safe_ovr = dict(baseline)
    safe_ovr[VELERO_DOCS[4]] = baseline[VELERO_DOCS[4]] + (
        "\n```bash\n"
        "kubectl logs -n storage deployment/velero --tail=20\n"
        "kubectl rollout status -n storage deployment/velero\n"
        "kubectl get deploy/velero-ui -n storage\n"
        "```\n"
    )
    safe_errs = check_repo(root, overrides=safe_ovr)
    if safe_errs:
        raise AssertionError(f"Non-exec or velero-ui kubectl command unexpectedly rejected: {safe_errs}")

    mutations: List[Tuple[str, str, Any, str]] = [
        (
            "runbook calls velero from PATH",
            VELERO_DOCS[0],
            lambda s: s.replace("-- /velero backup get", "-- velero backup get", 1),
            "Velero command must be",
        ),
        (
            "runbook names a container the node-agent pod does not have",
            VELERO_DOCS[1],
            lambda s: s.replace("deployment/velero -- ", "deployment/velero -c velero -- ", 1),
            "Velero command must be",
        ),
        (
            "README calls a local velero",
            VELERO_DOCS[4],
            lambda s: s.replace("kubectl exec -n storage deployment/velero -- /velero backup get", "velero backup get", 1),
            "bare velero command",
        ),
        (
            "container named before the target",
            VELERO_DOCS[3],
            lambda s: s.replace("exec -n storage deployment/velero", "exec -n storage -c velero deployment/velero", 1),
            "Velero command must be",
        ),
        (
            "runbook uses a flag that does not exist",
            VELERO_DOCS[2],
            lambda s: s + "\nvelero backup delete --older-than 720h\n",
            "no --older-than",
        ),
        (
            "velero.yaml empty matchLabels value",
            VELERO_YAML,
            lambda s: s.replace(
                "          # Gitea backup\n",
                "          daily-databases:\n            schedule: '0 1 * * *'\n            template:\n"
                "              labelSelector:\n                matchLabels:\n                  cnpg.io/cluster: \"\"\n"
                "          # Gitea backup\n",
            ),
            "non-empty value",
        ),
        (
            "08-4-storage.sh empty matchLabels value",
            STORAGE_SH,
            lambda s: s.replace(
                "  daily-gitea:\n",
                "  daily-databases:\n    schedule: 0 1 * * *\n    template:\n"
                "      labelSelector:\n        matchLabels:\n          cnpg.io/cluster: ''\n"
                "  daily-gitea:\n",
            ),
            "non-empty value",
        ),
        (
            "velero.yaml empty matchExpressions value",
            VELERO_YAML,
            lambda s: s.replace(
                "          # Gitea backup\n",
                "          daily-bad:\n            schedule: '0 1 * * *'\n            template:\n"
                "              labelSelector:\n                matchExpressions:\n"
                "                  - key: cnpg.io/cluster\n                    operator: In\n                    values: [\"\"]\n"
                "          # Gitea backup\n",
            ),
            "empty value",
        ),
        (
            "verify-backup.sh Restore typo namespaceMappings",
            VERIFY_BACKUP,
            lambda s: s.replace("  namespaceMapping:\n", "  namespaceMappings:\n"),
            "disallowed field",
        ),
        (
            "verify-backup.sh Restore unknown spec field",
            VERIFY_BACKUP,
            lambda s: s.replace("  restorePVs: false\n", "  restorePVs: false\n  bogusField: true\n"),
            "disallowed field",
        ),
        (
            "verify-backup.sh Restore missing namespaceMapping",
            VERIFY_BACKUP,
            lambda s: s.replace("  namespaceMapping:\n    storage: ${RESTORE_TEST_NS}\n", ""),
            "non-empty namespaceMapping",
        ),
        (
            "verify-backup.sh NetworkPolicy missing",
            VERIFY_BACKUP,
            lambda s: s.replace("kind: NetworkPolicy", "kind: ConfigMap"),
            "expected exactly 1 NetworkPolicy",
        ),
        (
            "verify-backup.sh NetworkPolicy missing Egress",
            VERIFY_BACKUP,
            lambda s: s.replace("    - Egress\n", ""),
            "both Ingress and Egress",
        ),
        (
            "verify-backup.sh NetworkPolicy allows ingress",
            VERIFY_BACKUP,
            lambda s: s.replace("    - Egress\n", "    - Egress\n  ingress:\n    - {}\n"),
            "must not define allow",
        ),
        (
            "verify-backup.sh NetworkPolicy non-empty podSelector",
            VERIFY_BACKUP,
            lambda s: s.replace("  podSelector: {}\n", "  podSelector:\n    matchLabels:\n      app: other\n"),
            "podSelector: {}",
        ),
        (
            "verify-backup.sh NetworkPolicy applied after Restore",
            VERIFY_BACKUP,
            lambda s: (
                lambda np_block: s.replace(np_block, "") + "\n" + np_block
            )(
                re.search(
                    r"if kubectl apply -f - >/dev/null <<EOF\napiVersion: networking\.k8s\.io/v1\nkind: NetworkPolicy.*?EOF",
                    s,
                    re.S,
                ).group(0)
            ),
            "before Restore CR",
        ),
        (
            "verify-backup.sh Restore create hides stderr",
            VERIFY_BACKUP,
            lambda s: s.replace("if RESTORE_CREATE_OUT=$(kubectl create -f - 2>&1 <<EOF", "if kubectl create -f - <<EOF 2>/dev/null"),
            "must not hide API errors",
        ),
        (
            "verify-backup.sh Restore missing",
            VERIFY_BACKUP,
            lambda s: s.replace("kind: Restore\n", "kind: Backup\n"),
            "expected exactly 1 Restore",
        ),
        (
            "verify-backup.sh NetworkPolicy failure does not block Restore",
            VERIFY_BACKUP,
            lambda s: s.replace(
                '            fail "Failed to apply deny-all NetworkPolicy in \'${RESTORE_TEST_NS}\'"\n            RESTORE_PREP_OK=false',
                '            fail "Failed to apply deny-all NetworkPolicy in \'${RESTORE_TEST_NS}\'"',
            ),
            "behavioral policy_fail created a Restore CR",
        ),
        (
            "verify-backup.sh missing namespace label at creation",
            VERIFY_BACKUP,
            lambda s: s.replace("    narwhal.io/purpose: verify-backup-restore\n", ""),
            "did not label restore-test",
        ),
        (
            "verify-backup.sh foreign namespace deleted without label",
            VERIFY_BACKUP,
            lambda s: s.replace(
                'if [ "${NS_PURPOSE}" != "verify-backup-restore" ]; then',
                'if false && [ "${NS_PURPOSE}" != "verify-backup-restore" ]; then',
            ),
            "behavioral foreign_ns touched cluster objects",
        ),
        (
            "verify-backup.sh timeout deletes namespace",
            VERIFY_BACKUP,
            lambda s: s.replace('RESTORE_KEEP_NS=true', 'RESTORE_KEEP_NS=false'),
            "behavioral timeout deleted namespace or PVs",
        ),
        (
            "verify-backup.sh timeout omits cleanup commands",
            VERIFY_BACKUP,
            lambda s: s.replace("kubectl delete namespace ${RESTORE_TEST_NS} --timeout=120s", "echo manual-cleanup"),
            "missing cleanup command",
        ),
        (
            "verify-backup.sh PV cleanup does not retry",
            VERIFY_BACKUP,
            lambda s: s.replace("for pv_attempt in $(seq 1 6); do", "for pv_attempt in 1; do"),
            "did not retry Released PV cleanup",
        ),
        (
            "verify-backup.sh Velero section ignores 0 itemsBackedUp",
            VERIFY_BACKUP,
            lambda s: s.replace('[ "${B_ITEMS}" -le 0 ]', '[ "${B_ITEMS}" -lt 0 ]'),
            "behavioral zero_items in --section=velero must fail",
        ),
        (
            "verify-backup.sh Velero section ignores missing itemsBackedUp",
            VERIFY_BACKUP,
            lambda s: s.replace('if ! [[ "${B_ITEMS}" =~ ^[0-9]+$ ]] || [ "${B_ITEMS}" -le 0 ]; then', 'if [ "${B_ITEMS:-1}" = "0" ]; then'),
            "behavioral missing_items in --section=velero must fail",
        ),
    ]

    def run_one(item: Tuple[str, str, Any, str]) -> str:
        desc, target, mutator, expected_substr = item
        ovr = dict(baseline)
        mutated = mutator(baseline[target])
        assert mutated != baseline[target], f"mutation {desc!r} did not alter {target}"
        ovr[target] = mutated
        errs = check_repo(root, overrides=ovr)
        if not errs:
            raise AssertionError(f"Mutation {desc!r} survived!")
        if not any(expected_substr in e for e in errs):
            raise AssertionError(f"Mutation {desc!r} failed with unexpected error(s): {errs} (expected {expected_substr!r})")
        return desc

    with ThreadPoolExecutor(max_workers=4) as pool:
        for desc in pool.map(run_one, mutations):
            print(f"REJECTED: {desc}")

    print(f"PASS: R520 rejected all {len(mutations)} mutations")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--mutation-verify", action="store_true")
    args = parser.parse_args()

    errs = check_repo(args.root)
    if errs:
        for e in errs:
            print(f"FAIL: {e}", file=sys.stderr)
        return 1

    if args.mutation_verify:
        mutation_verify(args.root)

    print("PASS: R520 Velero schedule selectors, Restore spec allowlist, and behavioral gates")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
