#!/usr/bin/env python3
"""Pin independent release changelog routing and fail-closed behavior (R443)."""

from pathlib import Path
import argparse
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
WORKFLOW = ROOT / ".github/workflows/release.yml"


def check(text: str) -> list[str]:
    errors = []
    if "exit 1" not in text or "::error::" not in text:
        errors.append("missing changelog section does not fail")
    if re.search(r"echo .*No changelog entry found.*release_notes\.md", text):
        errors.append("placeholder fallback was re-added")
    if 'awk ' not in text or "CHANGELOG.md" not in text:
        errors.append("Platform tag is not routed to root CHANGELOG.md")
    tag_filter = re.search(r"tags:\s*\[(.*?)\]", text, re.S)
    if not tag_filter or "'v*'" not in tag_filter.group(1):
        errors.append("Platform tag trigger is not v*")
    portal = (ROOT / ".github/workflows/portal-release.yml").read_text(encoding="utf-8")
    if "portal/CHANGELOG.md" not in portal or '"${TAG_NAME#portal/v}"' not in portal:
        errors.append("Portal tag is not routed to portal/CHANGELOG.md by stripped version")
    if "tags: ['portal/v" in text or "portal/CHANGELOG.md" in text:
        errors.append("Portal tag is routed through the Platform workflow")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mutation-verify", action="store_true")
    args = parser.parse_args()
    original = WORKFLOW.read_text(encoding="utf-8")
    errors = check(original)
    if errors:
        for error in errors:
            print(f"FAIL: {error}")
        return 1
    mutations = {
        "placeholder fallback": original.replace(
            "echo \"::error::CHANGELOG.md has no '## [${VERSION}]' section. Add the entry before tagging.\" >&2\n            exit 1",
            "echo \"No changelog entry found for version ${VERSION}.\" > release_notes.md",
        ),
        "missing section succeeds": original.replace("            exit 1", "            true", 1),
        "Portal tag uses Platform changelog": original.replace(
            "CHANGELOG.md", "portal/CHANGELOG.md"
        ),
    }
    if args.mutation_verify:
        for name, mutated in mutations.items():
            if mutated == original or not check(mutated):
                print(f"FAIL: mutation survived: {name}")
                return 1
        print(f"PASS: release routing and fail-closed contract; {len(mutations)} mutations rejected")
    else:
        print("PASS: release routing and fail-closed contract")
    return 0


if __name__ == "__main__":
    sys.exit(main())
