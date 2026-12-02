#!/usr/bin/env python3
"""Pin independent release changelog routing and fail-closed behavior (R443)."""

from pathlib import Path
import argparse
import re
import sys

import yaml

ROOT = Path(__file__).resolve().parents[3]
WORKFLOW = ROOT / ".github/workflows/release.yml"
POLICY = ROOT / "docs/common/release-policy.md"

CHANGELOG_GUARD_RE = re.compile(
    r"if\s+\[\s+!\s+-s\s+release_notes\.md\s+\];\s+then\s*\n"
    r"[ \t]+echo\s+\"::error::[^\n]*\n"
    r"[ \t]+exit\s+1\s*\n"
    r"[ \t]*fi"
)

DUPLICATE_GUARD_RE = re.compile(
    r"set\s+-euo\s+pipefail\s*\n"
    r"tag=\"\$\{GITHUB_REF_NAME:\?[^\n]*\}\"\s*\n"
    r"existing_tags=\"\$\(gh\s+api\s+--paginate\s+\"repos/\$\{GITHUB_REPOSITORY\}/releases\?per_page=100\"\s+--jq\s+'\.\[\]\.tag_name'\)\"\s*\n"
    r"if\s+grep\s+-Fx\s+--\s+\"\$\{tag\}\"\s+<<<\s+\"\$\{existing_tags\}\"\s+>/dev/null;\s+then\s*\n"
    r"[ \t]+echo\s+\"::error::[^\n]*\n"
    r"[ \t]+exit\s+1\s*\n"
    r"[ \t]*fi"
)


def check(text: str, policy_text: str | None = None) -> list[str]:
    errors = []
    try:
        workflow = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        return [f"release.yml is not valid YAML: {exc}"]
    if not isinstance(workflow, dict):
        return ["release.yml must parse to a YAML mapping"]

    on_block = workflow.get("on") if "on" in workflow else workflow.get(True)
    push_block = on_block.get("push") if isinstance(on_block, dict) else None
    tags = push_block.get("tags") if isinstance(push_block, dict) else None
    if tags != ["v*"]:
        errors.append(f"Platform tag trigger must be exactly ['v*'], got {tags!r}")

    if re.search(r"echo .*No changelog entry found.*release_notes\.md", text):
        errors.append("placeholder fallback was re-added")
    if "tags: ['portal/v" in text or "portal/CHANGELOG.md" in text:
        errors.append("Portal tag is routed through the Platform workflow")

    steps = (
        workflow.get("jobs", {})
        .get("release", {})
        .get("steps", [])
    )
    if not isinstance(steps, list):
        return errors + ["release job steps missing"]

    changelog_idx = None
    duplicate_idx = None
    create_idx = None
    changelog_run = ""
    duplicate_step = None

    for idx, step in enumerate(steps):
        if not isinstance(step, dict):
            continue
        run_script = step.get("run", "")
        uses = step.get("uses", "")
        if isinstance(run_script, str) and "awk " in run_script and "CHANGELOG.md" in run_script:
            changelog_idx = idx
            changelog_run = run_script
        if isinstance(run_script, str) and "gh api" in run_script and "/releases" in run_script:
            duplicate_idx = idx
            duplicate_step = step
        if isinstance(uses, str) and uses.startswith("softprops/action-gh-release@"):
            create_idx = idx

    if changelog_idx is None:
        errors.append("Platform tag is not routed to root CHANGELOG.md")
    else:
        if not CHANGELOG_GUARD_RE.search(changelog_run):
            errors.append("missing changelog section guard does not fail closed")
        if create_idx is not None and changelog_idx >= create_idx:
            errors.append("changelog guard runs after release creation")

    if duplicate_idx is None or duplicate_step is None:
        errors.append("duplicate release guard is missing")
    else:
        env = duplicate_step.get("env") or {}
        dup_run = duplicate_step.get("run", "")
        if not isinstance(env, dict) or "GH_TOKEN" not in env:
            errors.append("duplicate release guard lacks GH_TOKEN")
        if re.search(r"gh\s+api[^\n]*(?:\|\|\s*(?:true|:))", dup_run) or re.search(
            r"^\s*(?:if|!)\b[^\n]*gh\s+api", dup_run, re.M
        ):
            errors.append("duplicate release guard ignores API errors")
        if not DUPLICATE_GUARD_RE.search(dup_run):
            errors.append("duplicate release guard does not fail closed on existing tag")
        if create_idx is not None and duplicate_idx >= create_idx:
            errors.append("duplicate release guard runs after release creation")

    if create_idx is None:
        errors.append("Create GitHub Release step is missing")

    portal = (ROOT / ".github/workflows/portal-release.yml").read_text(encoding="utf-8")
    if "portal/CHANGELOG.md" not in portal or '"${TAG_NAME#portal/v}"' not in portal:
        errors.append("Portal tag is not routed to portal/CHANGELOG.md by stripped version")

    policy = policy_text if policy_text is not None else POLICY.read_text(encoding="utf-8")
    if "headed exactly" in policy or "begins with" not in policy:
        errors.append("release-policy.md heading rule does not say 'begins with'")
    if "gh api" not in policy:
        errors.append("release-policy.md does not document duplicate-release fail-closed guard")

    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mutation-verify", action="store_true")
    args = parser.parse_args()
    original = WORKFLOW.read_text(encoding="utf-8")
    policy = POLICY.read_text(encoding="utf-8")
    errors = check(original, policy)
    if errors:
        for error in errors:
            print(f"FAIL: {error}")
        return 1

    dup_block = (
        "      - name: Reject existing release for this tag\n"
        "        env:\n"
        "          GH_TOKEN: ${{ github.token }}\n"
        "        run: |\n"
        "          set -euo pipefail\n"
        "          tag=\"${GITHUB_REF_NAME:?GITHUB_REF_NAME is required}\"\n"
        "          existing_tags=\"$(gh api --paginate \"repos/${GITHUB_REPOSITORY}/releases?per_page=100\" --jq '.[].tag_name')\"\n"
        "          if grep -Fx -- \"${tag}\" <<< \"${existing_tags}\" >/dev/null; then\n"
        "            echo \"::error::Release for tag '${tag}' already exists. Refusing to overwrite or duplicate.\" >&2\n"
        "            exit 1\n"
        "          fi"
    )
    create_block = (
        "      - name: Create GitHub Release\n"
        "        uses: softprops/action-gh-release@8a0cd651e5b2365bd640854a3fa5dfc70e4875f3 # v3.0.4\n"
        "        with:\n"
        "          body_path: release_notes.md\n"
        "          generate_release_notes: true"
    )

    mutations = {
        "placeholder fallback": original.replace(
            "echo \"::error::CHANGELOG.md has no '## [${VERSION}]' section. Add the entry before tagging.\" >&2\n            exit 1",
            "echo \"No changelog entry found for version ${VERSION}.\" > release_notes.md",
        ),
        "missing section succeeds": original.replace(
            "echo \"::error::CHANGELOG.md has no '## [${VERSION}]' section. Add the entry before tagging.\" >&2\n            exit 1",
            "echo \"::error::CHANGELOG.md has no '## [${VERSION}]' section. Add the entry before tagging.\" >&2\n            true",
        ),
        "flipped empty-notes guard": original.replace(
            "[ ! -s release_notes.md ]",
            "[ -s /nonexistent ]",
        ),
        "Platform workflow uses Portal changelog": original.replace(
            "CHANGELOG.md", "portal/CHANGELOG.md"
        ),
        "widened tag trigger includes portal": original.replace(
            "tags: ['v*']",
            "tags: ['v*', 'portal/v*.*.*']",
        ),
        "widened tag trigger includes **": original.replace(
            "tags: ['v*']",
            "tags: ['v*', '**']",
        ),
        "duplicate release allowed": original.replace(
            "echo \"::error::Release for tag '${tag}' already exists. Refusing to overwrite or duplicate.\" >&2\n            exit 1",
            "echo \"::error::Release for tag '${tag}' already exists. Refusing to overwrite or duplicate.\" >&2\n            true",
        ),
        "duplicate release guard ignores API error": original.replace(
            "existing_tags=\"$(gh api --paginate \"repos/${GITHUB_REPOSITORY}/releases?per_page=100\" --jq '.[].tag_name')\"",
            "existing_tags=\"$(gh api --paginate \"repos/${GITHUB_REPOSITORY}/releases?per_page=100\" --jq '.[].tag_name' || true)\"",
        ),
        "duplicate release guard runs after create": original.replace(
            f"{dup_block}\n\n{create_block}",
            f"{create_block}\n\n{dup_block}",
        ),
    }

    if args.mutation_verify:
        for name, mutated in mutations.items():
            if mutated == original or not check(mutated, policy):
                print(f"FAIL: mutation survived: {name}")
                return 1
        print(f"PASS: release routing and fail-closed contract; {len(mutations)} mutations rejected")
    else:
        print("PASS: release routing and fail-closed contract")
    return 0


if __name__ == "__main__":
    sys.exit(main())
