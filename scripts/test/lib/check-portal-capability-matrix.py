#!/usr/bin/env python3
"""Validate Narwhal -> Portal capability parity matrix JSON/MD consistency (R448)."""

from __future__ import annotations

import argparse
from collections import Counter
import copy
import json
from pathlib import Path
import re
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
JSON_PATH = ROOT / "docs/common/portal-capability-matrix.json"
MD_PATH = ROOT / "docs/common/portal-capability-matrix.md"
PR_TEMPLATE_PATH = ROOT / ".github/pull_request_template.md"
REGRESSION_PATH = ROOT / "scripts/test/regression-check-kakao.sh"

ALLOWED_STATUSES = (
    "implemented",
    "partial",
    "missing",
    "not-applicable",
    "blocked-by-narwhal",
)
ALLOWED_STATUS_SET = set(ALLOWED_STATUSES)
ID_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
ISSUE_RE = re.compile(
    r"^(?:#[1-9][0-9]*|dasomel/narwhal-portal#[1-9][0-9]*|dasomel/narwhal#[1-9][0-9]*)$"
)
SEAM_RE = re.compile(r"^R[1-9][0-9]*[a-z]?$")
PR_CHECKLIST_LINE = (
    "Narwhal↔Portal contract change? Update docs/common/portal-capability-matrix.json "
    "or state parity: n/a"
)


def _code_cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ").strip()


def _prose_cell(value: str) -> str:
    # Escape asterisks so glob patterns like /api/domain/* never trigger Markdown emphasis (MD037).
    return value.replace("|", "\\|").replace("*", "\\*").replace("\n", " ").strip()


def render_markdown(data: dict[str, Any]) -> str:
    """Deterministically render the human-readable Markdown view from JSON SoT."""
    caps = data.get("capabilities", [])
    counts = Counter(c.get("status", "") for c in caps)
    lines: list[str] = [
        "# Narwhal → Portal Capability Parity Matrix",
        "",
        "<!-- Generated from docs/common/portal-capability-matrix.json by scripts/test/lib/check-portal-capability-matrix.py --write-md. Do not hand-edit. -->",
        "",
        f"Source of truth: [`docs/common/portal-capability-matrix.json`](portal-capability-matrix.json) (schema `{data.get('schemaVersion', '')}`, gate mode: `{data.get('gateMode', '')}`, tracking issue: `{data.get('trackingIssue', '')}`).",
        "",
        "Advisory gate (R448): CI fails only when the matrix itself is invalid (missing evidence path, status outside enum, duplicate id, malformed issue reference, or MD/JSON drift). Contract-file changes without a matrix update are checked via the PR template checklist.",
        "Status values are lowercase, including `blocked-by-narwhal` (the issue spells it `blocked-by-Narwhal`). R448 requires every evidence path to exist, so a cited file rename must update the matrix.",
        "",
        "Regenerate this view after editing the JSON:",
        "",
        "```bash",
        "python3 scripts/test/lib/check-portal-capability-matrix.py --write-md",
        "```",
        "",
        "## Status Summary",
        "",
        "| Status | Count |",
        "| --- | ---: |",
    ]
    for status in ALLOWED_STATUSES:
        lines.append(f"| `{status}` | {counts.get(status, 0)} |")
    lines.append(f"| **Total** | **{len(caps)}** |")
    lines.extend(
        [
            "",
            "## Capability Matrix",
            "",
            "| ID | Domain | Status | Narwhal Capability | Portal Surface | Evidence Paths | Related Issues | Seams | Gaps |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for cap in caps:
        ev = ", ".join(f"`{_code_cell(p)}`" for p in cap.get("evidencePaths", [])) or "-"
        issues = ", ".join(f"`{_code_cell(i)}`" for i in cap.get("relatedIssues", [])) or "-"
        seams = ", ".join(f"`{_code_cell(s)}`" for s in cap.get("seamChecks", [])) or "-"
        gaps = _prose_cell(cap.get("gaps", "")) or "-"
        lines.append(
            "| "
            + " | ".join(
                [
                    f"`{_code_cell(cap.get('id', ''))}`",
                    f"`{_code_cell(cap.get('domain', ''))}`",
                    f"`{_code_cell(cap.get('status', ''))}`",
                    _prose_cell(cap.get("narwhalCapability", "")),
                    _prose_cell(cap.get("portalSurface", "")),
                    ev,
                    issues,
                    seams,
                    gaps,
                ]
            )
            + " |"
        )
    lines.append("")
    return "\n".join(lines)


def _check_path_exists(root: Path, rel: Any) -> str | None:
    if not isinstance(rel, str) or not rel.strip():
        return "evidence path must be a non-empty string"
    if rel.startswith("/") or "\\" in rel:
        return f"evidence path must be repo-relative with forward slashes: {rel!r}"
    parts = Path(rel).parts
    if ".." in parts:
        return f"evidence path contains parent traversal: {rel!r}"
    resolved = (root / rel).resolve()
    try:
        resolved.relative_to(root.resolve())
    except ValueError:
        return f"evidence path escapes repository root: {rel!r}"
    if not resolved.exists():
        return f"evidence path does not exist: {rel}"
    return None


def validate(
    data: Any,
    md_text: str,
    pr_template_text: str,
    registration_text: str,
    root: Path = ROOT,
) -> list[str]:
    """Validate matrix JSON structure, paths, enums, ids, issue refs, MD sync, and PR checklist."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["matrix JSON root must be an object"]

    if data.get("schemaVersion") != "1.0":
        errors.append(f"unsupported schemaVersion: {data.get('schemaVersion')!r}")
    if data.get("gateMode") != "advisory":
        errors.append(f"gateMode must be 'advisory', got {data.get('gateMode')!r}")

    status_enum = data.get("statusEnum")
    if status_enum != list(ALLOWED_STATUSES):
        errors.append(f"statusEnum must equal {list(ALLOWED_STATUSES)!r}, got {status_enum!r}")

    tracking_issue = data.get("trackingIssue")
    if not isinstance(tracking_issue, str) or not ISSUE_RE.match(tracking_issue):
        errors.append(f"trackingIssue is malformed: {tracking_issue!r}")

    caps = data.get("capabilities")
    if not isinstance(caps, list) or not caps:
        errors.append("capabilities must be a non-empty list")
        return errors

    seen_ids: set[str] = set()
    registered_seams = set(
        seam
        for line in registration_text.splitlines()
        if not line.lstrip().startswith("#")
        for seam in re.findall(r"\b(?:check|check_not|ok|bad) (R[1-9][0-9]*[a-z]?) ", line.split("#", 1)[0])
    )
    for idx, cap in enumerate(caps):
        prefix = f"capabilities[{idx}]"
        if not isinstance(cap, dict):
            errors.append(f"{prefix}: entry must be an object")
            continue

        cap_id = cap.get("id")
        if not isinstance(cap_id, str) or not ID_RE.match(cap_id):
            errors.append(f"{prefix}: invalid id {cap_id!r}")
        elif cap_id in seen_ids:
            errors.append(f"{prefix}: duplicate id {cap_id!r}")
        else:
            seen_ids.add(cap_id)
            prefix = f"capabilities[{cap_id}]"

        for field in ("domain", "narwhalCapability", "portalSurface"):
            val = cap.get(field)
            if not isinstance(val, str) or not val.strip():
                errors.append(f"{prefix}: {field} must be a non-empty string")

        status = cap.get("status")
        if not isinstance(status, str) or status not in ALLOWED_STATUS_SET:
            errors.append(f"{prefix}: status {status!r} not in {list(ALLOWED_STATUSES)}")

        ev_paths = cap.get("evidencePaths")
        if not isinstance(ev_paths, list):
            errors.append(f"{prefix}: evidencePaths must be a list")
        else:
            if status in ("implemented", "partial") and not ev_paths:
                errors.append(f"{prefix}: status {status!r} requires at least one evidencePath")
            seen_paths: set[str] = set()
            for rel in ev_paths:
                err = _check_path_exists(root, rel)
                if err:
                    errors.append(f"{prefix}: {err}")
                elif rel in seen_paths:
                    errors.append(f"{prefix}: duplicate evidencePath {rel!r}")
                else:
                    seen_paths.add(rel)

        issues = cap.get("relatedIssues")
        if not isinstance(issues, list) or not issues:
            errors.append(f"{prefix}: relatedIssues must be a non-empty list")
        else:
            seen_issues: set[str] = set()
            for ref in issues:
                if not isinstance(ref, str) or not ISSUE_RE.match(ref):
                    errors.append(f"{prefix}: malformed issue ref {ref!r}")
                elif ref in seen_issues:
                    errors.append(f"{prefix}: duplicate issue ref {ref!r}")
                else:
                    seen_issues.add(ref)

        seams = cap.get("seamChecks", [])
        if not isinstance(seams, list):
            errors.append(f"{prefix}: seamChecks must be a list")
        else:
            seen_seams: set[str] = set()
            for seam in seams:
                if not isinstance(seam, str) or not SEAM_RE.match(seam):
                    errors.append(f"{prefix}: malformed seam check id {seam!r}")
                elif seam in seen_seams:
                    errors.append(f"{prefix}: duplicate seam check id {seam!r}")
                elif seam not in registered_seams:
                    errors.append(f"{prefix}: seam check id {seam!r} is not registered in regression-check-kakao.sh")
                else:
                    seen_seams.add(seam)

        gaps = cap.get("gaps", "")
        if not isinstance(gaps, str):
            errors.append(f"{prefix}: gaps must be a string")

    if not errors:
        expected_md = render_markdown(data)
        if md_text != expected_md:
            errors.append(
                "docs/common/portal-capability-matrix.md drifted from JSON; "
                "run scripts/test/lib/check-portal-capability-matrix.py --write-md"
            )

    if PR_CHECKLIST_LINE not in pr_template_text:
        errors.append(
            ".github/pull_request_template.md is missing the advisory parity checklist line"
        )

    return errors


def _build_mutations(
    data: dict[str, Any], md_text: str, pr_template_text: str, registration_text: str
) -> dict[str, tuple[dict[str, Any], str, str, str, str]]:
    mutations: dict[str, tuple[dict[str, Any], str, str, str, str]] = {}

    m_bad_path = copy.deepcopy(data)
    m_bad_path["capabilities"][0]["evidencePaths"].append("portal/src/nonexistent-r448.ts")
    mutations["bad evidence path"] = (m_bad_path, render_markdown(m_bad_path), pr_template_text, "evidence path does not exist")

    m_traversal = copy.deepcopy(data)
    m_traversal["capabilities"][0]["evidencePaths"].append("../etc/passwd")
    mutations["path traversal evidence path"] = (
        m_traversal,
        render_markdown(m_traversal),
        pr_template_text,
        "evidence path contains parent traversal",
    )

    m_bad_status = copy.deepcopy(data)
    m_bad_status["capabilities"][0]["status"] = "done"
    mutations["bad status outside enum"] = (
        m_bad_status,
        render_markdown(m_bad_status),
        pr_template_text,
        "status 'done' not in",
    )

    m_bad_case = copy.deepcopy(data)
    m_bad_case["capabilities"][0]["status"] = "blocked-by-Narwhal"
    mutations["bad status casing"] = (m_bad_case, render_markdown(m_bad_case), pr_template_text, "status 'blocked-by-Narwhal' not in")

    m_dup_id = copy.deepcopy(data)
    m_dup_id["capabilities"][1]["id"] = m_dup_id["capabilities"][0]["id"]
    mutations["duplicate id"] = (m_dup_id, render_markdown(m_dup_id), pr_template_text, "duplicate id")

    m_bad_issue = copy.deepcopy(data)
    m_bad_issue["capabilities"][0]["relatedIssues"] = ["369"]
    mutations["malformed issue ref"] = (m_bad_issue, render_markdown(m_bad_issue), pr_template_text, "malformed issue ref")

    m_empty_impl = copy.deepcopy(data)
    impl_cap = next(c for c in m_empty_impl["capabilities"] if c["status"] == "implemented")
    impl_cap["evidencePaths"] = []
    mutations["implemented without evidence path"] = (
        m_empty_impl,
        render_markdown(m_empty_impl),
        pr_template_text,
        "requires at least one evidencePath",
    )

    m_md_drift = md_text.replace("| `implemented` |", "| `missing` |", 1)
    mutations["MD drift"] = (copy.deepcopy(data), m_md_drift, pr_template_text, "drifted from JSON")

    m_pr_missing = pr_template_text.replace(PR_CHECKLIST_LINE, "")
    mutations["missing PR template checklist"] = (copy.deepcopy(data), md_text, m_pr_missing, "missing the advisory parity checklist line")

    m_unregistered_seam = copy.deepcopy(data)
    m_unregistered_seam["capabilities"][0]["seamChecks"].append("R9999")
    mutations["unregistered seam id"] = (
        m_unregistered_seam,
        render_markdown(m_unregistered_seam),
        pr_template_text,
        "seam check id 'R9999' is not registered",
    )

    target_seam = data["capabilities"][0]["seamChecks"][0]
    lines = registration_text.splitlines()
    real_line = next(line for line in lines if not line.lstrip().startswith("#") and re.search(rf"\b(?:check|check_not|ok|bad) {re.escape(target_seam)} ", line))
    comment_line = f"# check {target_seam} commented-out registration"
    mutated_registry = "\n".join([comment_line if line == real_line else line for line in lines]) + "\n"
    mutations["commented seam registration only"] = (
        copy.deepcopy(data), md_text, pr_template_text, "seam check id '" + target_seam + "' is not registered", mutated_registry
    )

    trailing_comment_registry = registration_text.replace(real_line, real_line + " # check R9999 fake registration", 1)
    m_trailing_comment = copy.deepcopy(data)
    m_trailing_comment["capabilities"][0]["seamChecks"].append("R9999")
    mutations["trailing comment seam registration"] = (
        m_trailing_comment, render_markdown(m_trailing_comment), pr_template_text, "seam check id 'R9999' is not registered", trailing_comment_registry
    )

    mutations = {
        name: (mutation if len(mutation) == 5 else (*mutation, registration_text))
        for name, mutation in mutations.items()
    }
    return mutations


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate Narwhal -> Portal capability parity matrix (R448)."
    )
    parser.add_argument(
        "--write-md",
        action="store_true",
        help="Regenerate docs/common/portal-capability-matrix.md from JSON.",
    )
    parser.add_argument(
        "--mutation-verify",
        action="store_true",
        help="Run negative mutation checks in memory.",
    )
    args = parser.parse_args()

    try:
        data = json.loads(JSON_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"FAIL: could not load {JSON_PATH}: {exc}")
        return 1

    if args.write_md:
        rendered = render_markdown(data)
        MD_PATH.write_text(rendered, encoding="utf-8")
        print(f"WROTE: {MD_PATH.relative_to(ROOT)} ({len(data.get('capabilities', []))} capabilities)")
        return 0

    try:
        md_text = MD_PATH.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"FAIL: could not read {MD_PATH}: {exc}")
        return 1

    try:
        pr_template_text = PR_TEMPLATE_PATH.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"FAIL: could not read {PR_TEMPLATE_PATH}: {exc}")
        return 1

    try:
        registration_text = REGRESSION_PATH.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"FAIL: could not read seam registry {REGRESSION_PATH}: {exc}")
        return 1
    errors = validate(data, md_text, pr_template_text, registration_text, ROOT)
    if errors:
        for err in errors:
            print(f"FAIL: {err}")
        return 1

    if args.mutation_verify:
        mutations = _build_mutations(data, md_text, pr_template_text, registration_text)
        for name, (m_data, m_md, m_pr, expected_error, mutated_registry) in mutations.items():
            mutation_errors = validate(m_data, m_md, m_pr, mutated_registry, ROOT)
            if not any(expected_error in err for err in mutation_errors):
                print(f"FAIL: mutation did not produce expected error {expected_error!r}: {name}")
                return 1
        print(
            f"PASS: portal capability matrix valid ({len(data['capabilities'])} capabilities); "
            f"{len(mutations)} mutations rejected"
        )
    else:
        print(f"PASS: portal capability matrix valid ({len(data['capabilities'])} capabilities)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
