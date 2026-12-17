#!/usr/bin/env python3
"""Verify an assembled cncf/k8s-conformance submission directory (read-only, static).

Usage: python3 -I verify-submission.py <dir> <expected-conformance-test-count> <results.tar.gz> <K8S_VERSION> <CONFORMANCE_IMAGE>
Exit 0 only when every check passes; every failure is printed (not just the first).

Provenance (fail closed): the Sonobuoy results tarball must record the pinned server version and the pinned e2e image.
Locations, from Sonobuoy v0.57.6 source (pkg/client/results/reader.go defaultServerVersionFile + nonNamespacedResourcesDir,
pkg/plugin/driver/base.go Base.Definition, site docs faq.md "plugins/e2e/definition.json ... Definition.spec.image"):
  resources/cluster/serverversion.json  -> gitVersion            must equal K8S_VERSION
  plugins/e2e/definition.json           -> Definition.spec.image must equal CONFORMANCE_IMAGE
A missing file, missing field or any other value fails. Not yet confirmed against a real tarball (no run has been made)."""
import json
import re
import sys
import tarfile
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlparse

REQUIRED = ["vendor", "name", "version", "website_url", "repo_url", "documentation_url", "type", "description", "contact_email_address"]
URL_FIELDS = ["website_url", "repo_url", "documentation_url", "product_logo_url"]  # product_logo_url is optional
TYPES = {"distribution", "hosted platform", "installer"}
EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
VERSION = re.compile(r"^v?\d+\.\d+(\.\d+)?([-+][\w.]+)?$")
SERVERVERSION = "resources/cluster/serverversion.json"
DEFINITION = "plugins/e2e/definition.json"
MAX_JSON = 16 * 1024 * 1024
SUMMARY = re.compile(r"SUCCESS! -- (\d+) Passed \| 0 Failed \| 0 Pending \| \d+ Skipped")


def product_fields(text):
    out = {}
    for ln in text.splitlines():
        m = re.match(r"^([a-z_]+):[ \t]*(.*)$", ln)
        if m:
            v = re.sub(r"[ \t]+#.*$", "", m.group(2)).strip()
            out[m.group(1)] = v.strip("\"'").strip()
    return out


def tar_json(tar, want):
    """Return (parsed JSON, None) or (None, reason) for member `want` ('./' prefix tolerated). Never extracts."""
    for m in tar.getmembers():
        if m.isfile() and m.name.lstrip("./") == want:
            if m.size > MAX_JSON:
                return None, f"{want} is larger than {MAX_JSON} bytes"
            try:
                return json.loads(tar.extractfile(m).read()), None
            except ValueError as e:
                return None, f"{want} is not valid JSON ({e})"
    return None, f"{want} not found in the tarball"


def provenance_errors(tarball, k8s_version, image):
    try:
        tar = tarfile.open(tarball, "r:*")
    except (OSError, tarfile.TarError) as e:
        return [f"provenance: cannot read tarball {tarball} ({e})"]
    errs = []
    with tar:
        sv, why = tar_json(tar, SERVERVERSION)
        got = sv.get("gitVersion") if isinstance(sv, dict) else None
        if why or not isinstance(got, str) or not got:
            errs.append(f"provenance: server version not recorded ({why or SERVERVERSION + ' has no gitVersion'})")
        elif got != k8s_version:
            errs.append(f"provenance: tarball server gitVersion {got} != pinned K8S_VERSION {k8s_version}")
        df, why = tar_json(tar, DEFINITION)
        spec = df.get("Definition", {}).get("spec", {}) if isinstance(df, dict) and isinstance(df.get("Definition"), dict) else {}
        got = spec.get("image") if isinstance(spec, dict) else None
        if why or not isinstance(got, str) or not got:
            errs.append(f"provenance: e2e image not recorded ({why or DEFINITION + ' has no Definition.spec.image'})")
        elif got != image:
            errs.append(f"provenance: tarball e2e image {got} != pinned CONFORMANCE_IMAGE {image}")
    return errs


def check(d, count, tarball, k8s_version, image):
    prov = provenance_errors(tarball, k8s_version, image)
    errs = []
    for f in ("README.md", "PRODUCT.yaml", "e2e.log", "junit_01.xml"):
        if not (d / f).is_file():
            errs.append(f"missing {f}")
    if errs:
        return prov + errs
    errs = prov
    fields = product_fields((d / "PRODUCT.yaml").read_text(encoding="utf-8"))
    for k in REQUIRED:
        if not fields.get(k):
            errs.append(f"PRODUCT.yaml: required field '{k}' is empty")
    if fields.get("type") and fields["type"] not in TYPES:
        errs.append(f"PRODUCT.yaml: type '{fields['type']}' not in {sorted(TYPES)}")
    if fields.get("version") and not VERSION.match(fields["version"]):
        errs.append(f"PRODUCT.yaml: version '{fields['version']}' is not a version string (vX.Y[.Z][-pre])")
    if fields.get("contact_email_address") and not EMAIL.match(fields["contact_email_address"]):
        errs.append(f"PRODUCT.yaml: contact_email_address '{fields['contact_email_address']}' is not an email address")
    for k in URL_FIELDS:
        if fields.get(k):
            u = urlparse(fields[k])
            if u.scheme != "https" or not u.hostname or any(c.isspace() for c in fields[k]):
                errs.append(f"PRODUCT.yaml: {k} '{fields[k]}' is not an https:// URL with a host")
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
    if len(sys.argv) != 6 or not sys.argv[2].isdigit():
        print(__doc__, file=sys.stderr)
        return 2
    errs = check(Path(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5])
    for e in errs:
        print(f"FAIL {e}", file=sys.stderr)
    if not errs:
        print("OK submission directory verified")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
