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

    jobs = workflow.get("jobs", {})
    release_job = jobs.get("release", {}) if isinstance(jobs, dict) else {}
    steps = release_job.get("steps", []) if isinstance(release_job, dict) else []
    if not isinstance(steps, list):
        return errors + ["release job steps missing"]
    if isinstance(release_job, dict):
        if "continue-on-error" in release_job and release_job["continue-on-error"] is not False:
            errors.append("release job has continue-on-error enabled")
        if "if" in release_job:
            errors.append("release job has a job-level if condition")

    changelog_idx = None
    duplicate_idx = None
    create_indices = []
    run_creators = []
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
            create_indices.append(idx)

    all_action_creators = []
    if isinstance(jobs, dict):
        for job_name, job in jobs.items():
            job_steps = job.get("steps", []) if isinstance(job, dict) else []
            if not isinstance(job_steps, list):
                continue
            for idx, step in enumerate(job_steps):
                if not isinstance(step, dict):
                    continue
                uses = step.get("uses", "")
                run_script = step.get("run", "")
                if isinstance(uses, str) and uses.lower().startswith("softprops/action-gh-release@"):
                    all_action_creators.append((job_name, idx))
                if isinstance(run_script, str):
                    if re.search(r"\bgh\s+release\s+create\b", run_script):
                        run_creators.append((job_name, idx))
                    if re.search(r"\bgh\s+api\b(?=[^\n]*(?:-X\s+POST|--method\s+POST))(?=[^\n]*/releases)", run_script, re.I):
                        run_creators.append((job_name, idx))

    if changelog_idx is None:
        errors.append("Platform tag is not routed to root CHANGELOG.md")
    else:
        if not CHANGELOG_GUARD_RE.search(changelog_run):
            errors.append("missing changelog section guard does not fail closed")
        step = steps[changelog_idx]
        if "continue-on-error" in step and step["continue-on-error"] is not False:
            errors.append("changelog guard has continue-on-error enabled")
        if "if" in step:
            errors.append("changelog guard has a step-level if condition")

    if duplicate_idx is None or duplicate_step is None:
        errors.append("duplicate release guard is missing")
    else:
        env = duplicate_step.get("env") or {}
        dup_run = duplicate_step.get("run", "")
        if not isinstance(env, dict):
            env = {}
        token_values = [env[key] for key in ("GH_TOKEN", "GITHUB_TOKEN") if key in env]
        normalize_expr = lambda value: re.sub(r"\s+", "", value) if isinstance(value, str) else value
        if not token_values or any(normalize_expr(value) not in ("${{github.token}}", "${{secrets.GITHUB_TOKEN}}") for value in token_values):
            errors.append("duplicate release guard token must use github.token or secrets.GITHUB_TOKEN")
        if "continue-on-error" in duplicate_step and duplicate_step["continue-on-error"] is not False:
            errors.append("duplicate release guard has continue-on-error enabled")
        if "if" in duplicate_step:
            errors.append("duplicate release guard has a step-level if condition")
        if re.search(r"gh\s+api[^\n]*(?:\|\|\s*(?:true|:))", dup_run) or re.search(
            r"^\s*(?:if|!)\b[^\n]*gh\s+api", dup_run, re.M
        ):
            errors.append("duplicate release guard ignores API errors")
        if not DUPLICATE_GUARD_RE.search(dup_run):
            errors.append("duplicate release guard does not fail closed on existing tag")

    if len(all_action_creators) != 1 or all_action_creators[0][0] != "release":
        errors.append(f"expected exactly one softprops release create step in jobs.release, found {len(all_action_creators)}")
    elif run_creators:
        errors.append("additional release create path found")
    elif len(create_indices) != 1:
        errors.append(f"expected exactly one softprops release create step, found {len(create_indices)}")
    elif changelog_idx is not None and changelog_idx >= create_indices[0]:
        errors.append("changelog guard runs after release creation")
    elif duplicate_idx is not None and duplicate_idx >= create_indices[0]:
        errors.append("duplicate release guard runs after release creation")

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

    # D-R443-DERIVE (#963): the step blocks are cut out of the real workflow, not copied
    # as literals, so a Dependabot bump of the softprops pin keeps every mutation live.
    # Cost: a renamed step name fails closed here and the check is updated with it.
    # Escape hatch: if a step is renamed, edit the two header strings passed to step_block()
    # (here and in the bumped-pin pass below) to the new `- name:` lines, then rerun --mutation-verify.
    def step_block(text: str, header: str) -> str | None:
        lines = text.split("\n")
        starts = [i for i, line in enumerate(lines) if line == header]
        if len(starts) != 1:
            return None
        end = len(lines)
        for i in range(starts[0] + 1, len(lines)):
            if lines[i].startswith("      - ") or (lines[i].strip() and not lines[i].startswith("       ")):
                end = i
                break
        return "\n".join(lines[starts[0]:end]).rstrip("\n")

    def build_mutations(original: str, dup_block: str, create_block: str):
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
            "changelog guard continue-on-error": (original.replace("      - name: Extract changelog for this version", "      - name: Extract changelog for this version\n        continue-on-error: true"), "changelog guard has continue-on-error enabled"),
            "duplicate guard continue-on-error": (original.replace("      - name: Reject existing release for this tag", "      - name: Reject existing release for this tag\n        continue-on-error: true"), "duplicate release guard has continue-on-error enabled"),
            "changelog guard conditional": (original.replace("      - name: Extract changelog for this version", "      - name: Extract changelog for this version\n        if: always()"), "changelog guard has a step-level if condition"),
            "duplicate guard conditional": (original.replace("      - name: Reject existing release for this tag", "      - name: Reject existing release for this tag\n        if: always()"), "duplicate release guard has a step-level if condition"),
            "second release create step": (original.replace(create_block, create_block + "\n\n" + create_block), "expected exactly one softprops release create step"),
            "duplicate guard token changed": (original.replace("GH_TOKEN: ${{ github.token }}", "GH_TOKEN: ${{ secrets.OTHER_TOKEN }}"), "duplicate release guard token must use"),
            "changelog continue-on-error expression": (original.replace("      - name: Extract changelog for this version", "      - name: Extract changelog for this version\n        continue-on-error: ${{ true }}"), "changelog guard has continue-on-error enabled"),
            "duplicate continue-on-error string": (original.replace("      - name: Reject existing release for this tag", "      - name: Reject existing release for this tag\n        continue-on-error: 'true'"), "duplicate release guard has continue-on-error enabled"),
            "second release creator in another job": (original + "\n  extra:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: softprops/action-gh-release@8a0\n", "expected exactly one softprops release create step in jobs.release"),
            "gh release create command": (original + "\n      - run: gh release create v1 --notes x\n", "additional release create path found"),
            "gh release create in another job": (original + "\n  extra:\n    runs-on: ubuntu-latest\n    steps:\n      - run: gh release create v1 --notes x\n", "additional release create path found"),
            "gh api release POST command": (original + "\n      - run: gh api --method POST /repos/o/r/releases\n", "additional release create path found"),
            "release job conditional": (original.replace("    runs-on: ubuntu-latest\n    steps", "    runs-on: ubuntu-latest\n    if: false\n    steps"), "release job has a job-level if condition"),
            "release job continue-on-error": (original.replace("    runs-on: ubuntu-latest\n    steps", "    runs-on: ubuntu-latest\n    continue-on-error: true\n    steps"), "release job has continue-on-error enabled"),
        }
        expected_errors = {
            "placeholder fallback": "placeholder fallback was re-added",
            "missing section succeeds": "missing changelog section guard does not fail closed",
            "flipped empty-notes guard": "missing changelog section guard does not fail closed",
            "Platform workflow uses Portal changelog": "Portal tag is routed through the Platform workflow",
            "widened tag trigger includes portal": "Platform tag trigger must be exactly",
            "widened tag trigger includes **": "Platform tag trigger must be exactly",
            "duplicate release allowed": "duplicate release guard does not fail closed on existing tag",
            "duplicate release guard ignores API error": "duplicate release guard ignores API errors",
            "duplicate release guard runs after create": "duplicate release guard runs after release creation",
            "changelog guard continue-on-error": "changelog guard has continue-on-error enabled",
            "duplicate guard continue-on-error": "duplicate release guard has continue-on-error enabled",
            "changelog guard conditional": "changelog guard has a step-level if condition",
            "duplicate guard conditional": "duplicate release guard has a step-level if condition",
            "second release create step": "expected exactly one softprops release create step in jobs.release",
            "duplicate guard token changed": "duplicate release guard token must use",
            "changelog continue-on-error expression": "changelog guard has continue-on-error enabled",
            "duplicate continue-on-error string": "duplicate release guard has continue-on-error enabled",
            "second release creator in another job": "expected exactly one softprops release create step in jobs.release",
            "gh release create command": "additional release create path found",
            "gh release create in another job": "additional release create path found",
            "gh api release POST command": "additional release create path found",
            "release job conditional": "release job has a job-level if condition",
            "release job continue-on-error": "release job has continue-on-error enabled",
        }
        return {name: (mutation if isinstance(mutation, tuple) else (mutation, expected_errors[name])) for name, mutation in mutations.items()}

    dup_block = step_block(original, "      - name: Reject existing release for this tag")
    create_block = step_block(original, "      - name: Create GitHub Release")
    if dup_block is None or create_block is None:
        print("FAIL: duplicate-release guard or Create GitHub Release step missing or not unique")
        return 1
    mutations = build_mutations(original, dup_block, create_block)

    if args.mutation_verify:
        compact_token = original.replace("${{ github.token }}", "${{github.token}}")
        if check(compact_token, policy):
            print("FAIL: valid compact github.token expression was rejected")
            return 1
        # The pin-bump case that broke R443 on #963: same workflow, different softprops SHA/version.
        # Synthetic pin derived from the current one (each hex digit +1 mod 16, so it always differs).
        pin = re.search(r"softprops/action-gh-release@([0-9a-f]{40})", original)
        bumped = original
        if pin:
            fake = "".join("0123456789abcdef"[(int(c, 16) + 1) % 16] for c in pin.group(1))
            bumped = re.sub(r"(softprops/action-gh-release@)[0-9a-f]{40}( # v)[0-9.]+", rf"\g<1>{fake}\g<2>0.0.0-r443", original)
        if bumped == original:
            print("FAIL: softprops pin rewrite did not apply")
            return 1
        bumped_dup = step_block(bumped, "      - name: Reject existing release for this tag")
        bumped_create = step_block(bumped, "      - name: Create GitHub Release")
        if bumped_dup is None or bumped_create is None:
            print("FAIL: bumped workflow lost a release step")
            return 1
        runs = {"": (original, mutations), "bumped softprops pin: ": (bumped, build_mutations(bumped, bumped_dup, bumped_create))}
        for label, (base, muts) in runs.items():
            if check(base, policy):
                print(f"FAIL: {label}unmutated workflow rejected")
                return 1
            for name, (mutated, expected_error) in muts.items():
                errors = check(mutated, policy)
                if mutated == base or not errors or (expected_error and not any(expected_error in error for error in errors)):
                    print(f"FAIL: mutation survived: {label}{name}")
                    return 1
        print(f"PASS: release routing and fail-closed contract; {len(mutations)} mutations rejected (also with a bumped softprops pin)")
    else:
        print("PASS: release routing and fail-closed contract")
    return 0


if __name__ == "__main__":
    sys.exit(main())
