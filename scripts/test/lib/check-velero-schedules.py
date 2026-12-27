#!/usr/bin/env python3
"""R520 (#1206): Velero schedule labelSelector non-empty values, Restore spec allowlist, and deny-all NetworkPolicy order."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

ROOT = Path(__file__).resolve().parents[3]
VELERO_YAML = "gitops/charts/narwhal-apps/templates/velero.yaml"
STORAGE_SH = "scripts/cluster/08-4-storage.sh"
VERIFY_BACKUP = "scripts/test/verify-backup.sh"
INSTALL_MARKER = "cat > /tmp/velero-values.yaml << EOF\n"

RESTORE_SPEC_ALLOWLIST = frozenset({
    "backupName",
    "includedNamespaces",
    "excludedNamespaces",
    "includedResources",
    "excludedResources",
    "namespaceMapping",
    "labelSelector",
    "orLabelSelectors",
    "restorePVs",
    "includeClusterResources",
    "existingResourcePolicy",
    "resourcePolicy",
    "preserveNodePorts",
    "itemOperationTimeout",
    "hooks",
    "restoreStatus",
})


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


def check_repo(root: Path = ROOT, overrides: Optional[Dict[str, str]] = None) -> List[str]:
    def read(rel: str) -> str:
        if overrides is not None:
            if rel not in overrides:
                raise FileNotFoundError(rel)
            return overrides[rel]
        return (root / rel).read_text(encoding="utf-8")

    errors: List[str] = []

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
            between = verify_text[np_offset:r_offset]
            if "RESTORE_PREP_OK=false" not in between or 'if [ "${RESTORE_PREP_OK}" != "true" ]' not in verify_text[np_offset:]:
                errors.append(f"{VERIFY_BACKUP}: Restore CR creation must fail closed if NetworkPolicy setup fails")

    return errors


def mutation_verify(root: Path = ROOT) -> None:
    baseline = {
        VELERO_YAML: (root / VELERO_YAML).read_text(encoding="utf-8"),
        STORAGE_SH: (root / STORAGE_SH).read_text(encoding="utf-8"),
        VERIFY_BACKUP: (root / VERIFY_BACKUP).read_text(encoding="utf-8"),
    }

    mutations: List[Tuple[str, str, Any, str]] = [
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
    ]

    for desc, target, mutator, expected_substr in mutations:
        ovr = dict(baseline)
        mutated = mutator(baseline[target])
        assert mutated != baseline[target], f"mutation {desc!r} did not alter {target}"
        ovr[target] = mutated
        errs = check_repo(root, overrides=ovr)
        if not errs:
            raise AssertionError(f"Mutation {desc!r} survived!")
        if not any(expected_substr in e for e in errs):
            raise AssertionError(f"Mutation {desc!r} failed with unexpected error(s): {errs} (expected {expected_substr!r})")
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

    print("PASS: R520 Velero schedule selectors, Restore spec allowlist, and deny-all policy order")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
