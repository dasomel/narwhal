#!/usr/bin/env python3
"""Verify an assembled cncf/k8s-conformance submission directory (read-only, static).

Usage: python3 -I verify-submission.py <dir> <expected-conformance-test-count>
Exit 0 only when every check passes; every failure is printed (not just the first)."""
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

REQUIRED = ["vendor", "name", "version", "website_url", "documentation_url", "type", "description", "contact_email_address"]
TYPES = {"distribution", "hosted platform", "installer"}
SUMMARY = re.compile(r"SUCCESS! -- (\d+) Passed \| 0 Failed \| 0 Pending \| \d+ Skipped")


def product_fields(text):
    out = {}
    for ln in text.splitlines():
        m = re.match(r"^([a-z_]+):[ \t]*(.*)$", ln)
        if m:
            v = re.sub(r"[ \t]+#.*$", "", m.group(2)).strip()
            out[m.group(1)] = v.strip("\"'").strip()
    return out


def check(d, count):
    errs = []
    for f in ("README.md", "PRODUCT.yaml", "e2e.log", "junit_01.xml"):
        if not (d / f).is_file():
            errs.append(f"missing {f}")
    if errs:
        return errs
    fields = product_fields((d / "PRODUCT.yaml").read_text(encoding="utf-8"))
    for k in REQUIRED:
        if not fields.get(k):
            errs.append(f"PRODUCT.yaml: required field '{k}' is empty")
    if fields.get("type") and fields["type"] not in TYPES:
        errs.append(f"PRODUCT.yaml: type '{fields['type']}' not in {sorted(TYPES)}")
    if re.search(r"@[A-Z0-9_]+@", (d / "README.md").read_text(encoding="utf-8")):
        errs.append("README.md: unrendered @PLACEHOLDER@")
    try:
        root = ET.parse(d / "junit_01.xml").getroot()
    except ET.ParseError as e:
        return errs + [f"junit_01.xml: not parseable ({e})"]
    ran, skipped, failed = set(), set(), set()
    for c in root.iter("testcase"):
        n = c.get("name", "")
        if "[Conformance]" not in n:
            continue
        if c.find("skipped") is not None:
            skipped.add(n)
        elif c.find("failure") is not None or c.find("error") is not None:
            failed.add(n)
        else:
            ran.add(n)
    if skipped:
        errs.append(f"junit: {len(skipped)} skipped [Conformance] test(s), e.g. {sorted(skipped)[0]}")
    if failed:
        errs.append(f"junit: {len(failed)} failed [Conformance] test(s), e.g. {sorted(failed)[0]}")
    if len(ran) != count:
        errs.append(f"junit: {len(ran)} executed passing [Conformance] tests, expected exactly {count}")
    tail = [ln for ln in (d / "e2e.log").read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()][-15:]
    hits = [SUMMARY.search(ln) for ln in tail]
    hits = [h for h in hits if h]
    if not hits:
        errs.append("e2e.log: no success summary ('SUCCESS! -- N Passed | 0 Failed | 0 Pending | M Skipped') in the last 15 lines")
    elif int(hits[-1].group(1)) != count:
        errs.append(f"e2e.log: summary passed {hits[-1].group(1)}, expected {count}")
    return errs


def main():
    if len(sys.argv) != 3 or not sys.argv[2].isdigit():
        print(__doc__, file=sys.stderr)
        return 2
    errs = check(Path(sys.argv[1]), int(sys.argv[2]))
    for e in errs:
        print(f"FAIL {e}", file=sys.stderr)
    if not errs:
        print("OK submission directory verified")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
