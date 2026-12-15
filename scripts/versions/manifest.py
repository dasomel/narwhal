#!/usr/bin/env python3
"""Version manifest tooling (D-VERSION-MANIFEST, P0).

versions/<name>.yaml is the authoritative value of one component's version; its `sinks` list every place
the repo repeats that value. `check` proves every sink still carries the authoritative value and no sink
carries a leftover old one, `sinks <name>` prints the upgrade checklist (file:line). P2-1 (R489) adds the
generator for the marker-delimited tables of VERSIONS.md (scripts/versions/docgen.py); the text outside the
markers stays hand-written.

  manifest.py check            validate schema, sinks, cross-checks; rc 1 on any error
  manifest.py sinks <name>     list the sink locations of one manifest (file:line)
  manifest.py gen --check      fail when a generated region differs from the render of versions/*.yaml
  manifest.py gen --write      rewrite the generated regions (make versions)
  manifest.py import           (re)build versions/*.yaml from the VERSIONS.md rows via import-map.yaml
  manifest.py resolve          after a conflicted merge: regenerate regions, refuse hand-merge cases

Schema and sink semantics: docs/common/version-manifest.md. Run from anywhere; paths are repo-relative."""
import argparse
import json
import re
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import docgen  # noqa: E402  (sibling module; also importable when this file is loaded by path)

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = "narwhal.versions/v1"
KINDS = {"binary", "helm-chart", "image", "os-package", "component", "doc-only"}
SECTIONS = {"files", "chart", "images", "packages", "minors"}
KIND_SECTION = {"binary": "files", "helm-chart": "chart", "image": "images", "os-package": "packages"}
COMPONENT_KEYS = {"schema", "name", "kind", "status", "version", "upstream", "freeze", "doc", "sinks"} | SECTIONS
PLATFORM_KEYS = {"schema", "name", "release", "kubernetes", "sinks"}
ARCHES = ("amd64", "arm64")
PINS = {"crane digest", "manifest-pin", "portal-pin"}  # image-digests.tsv 4th-column vocabulary
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
MINOR_RE = re.compile(r"^\d+\.\d+$")
TOKEN_RE = re.compile(r"\{([A-Za-z][A-Za-z0-9_.\-]*)\}")
GENERIC = r"[0-9A-Za-z._+-]+"
# Placeholder -> generic capture used for the stale check. Names, repos and the like stay exact.
GENERIC_BY_PREFIX = (("sha256.", r"[0-9a-f]{64}"), ("images.", r"sha256:[0-9a-f]{64}"))
EXACT_TOKENS = {"chart.name", "chart.repo"}

# Generated target -> render(docs, current_text) -> (text, errors); only marker-delimited regions are rewritten.
GENERATORS = {docgen.TARGET: docgen.render_versions_md}

# Manifests that must exist: dropping one would silently drop its sink checks.
REQUIRED_MANIFESTS = ("helm", "valkey", "cilium-cli", "hubble-cli", "csi-driver-nfs", "kubernetes", "platform")


class UniqueKeyLoader(yaml.SafeLoader):
    pass


def _unique_mapping(loader, node, deep=False):
    seen = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in seen:
            raise yaml.constructor.ConstructorError(None, None, f"duplicate key {key!r}", key_node.start_mark)
        seen.add(key)
    return yaml.SafeLoader.construct_mapping(loader, node, deep)


UniqueKeyLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _unique_mapping)


def parse(text):
    return yaml.load(text, Loader=UniqueKeyLoader)


def minor_of(version):
    m = re.match(r"v?(\d+\.\d+)", version or "")
    return m.group(1) if m else None


def token_value(doc, tok):
    """Authoritative value of a placeholder, or None when it cannot be resolved for this document."""
    version = doc.get("version")
    if tok == "version":
        return version if isinstance(version, str) else None
    if tok == "version_nov":
        return re.sub(r"^v", "", version) if isinstance(version, str) else None
    if tok == "minor":
        return minor_of(version) if isinstance(version, str) else None
    chart = doc.get("chart") if isinstance(doc.get("chart"), dict) else {}
    if tok == "chart.version":
        return chart.get("version", version) if chart else None
    if tok in ("chart.name", "chart.appVersion", "chart.repo"):
        return chart.get(tok.split(".")[1])
    if tok == "kubernetes.default":
        k = doc.get("kubernetes")
        return k.get("default") if isinstance(k, dict) else None
    if tok in ("release", "release_nov"):
        rel = doc.get("release")
        return (re.sub(r"^v", "", rel) if tok == "release_nov" else rel) if isinstance(rel, str) else None
    parts = tok.split(".")
    if parts[0] == "sha256" and len(parts) in (2, 3):
        for f in doc.get("files") or []:
            if isinstance(f, dict) and f.get("name") == parts[1]:
                sha = f.get("sha256")
                return sha.get(parts[2]) if len(parts) == 3 and isinstance(sha, dict) else (sha if len(parts) == 2 else None)
        return None
    if parts[0] == "images" and len(parts) == 3 and parts[1].isdigit() and parts[2] == "digest":
        imgs = doc.get("images")
        i = int(parts[1])
        return imgs[i].get("digest") if isinstance(imgs, list) and i < len(imgs) and isinstance(imgs[i], dict) else None
    return None


def tokens(template):
    return TOKEN_RE.findall(template)


def build(template, doc, generic):
    """Regex for a sink template. Literal text is the author's regex; placeholders become the escaped
    authoritative value, or (generic) a capture of any value of that kind so leftovers surface."""
    out, pos, groups = [], 0, []
    for m in TOKEN_RE.finditer(template):
        out.append(template[pos:m.start()])
        tok = m.group(1)
        if generic and tok not in EXACT_TOKENS:
            pat = next((g for p, g in GENERIC_BY_PREFIX if tok.startswith(p)), GENERIC)
            out.append(f"(?P<t{len(groups)}>{pat})")
            groups.append((f"t{len(groups)}", token_value(doc, tok)))
        else:
            out.append(re.escape(token_value(doc, tok)))
        pos = m.end()
    out.append(template[pos:])
    return re.compile("".join(out), re.M), groups


def lineno(text, offset):
    return text.count("\n", 0, offset) + 1


def where(path, sink, text, doc):
    """(line, ...) of the exact matches of one sink, [] when none."""
    if "match" in sink:
        rx, _ = build(sink["match"], doc, False)
        return [lineno(text, m.start()) for m in rx.finditer(text)]
    last = sink["key"].split(".")[-1]
    val = token_expand(sink["value"], doc)
    m = re.search(r'"%s"\s*:\s*"%s"' % (re.escape(last), re.escape(val)), text)
    return [lineno(text, m.start())] if m else []


def token_expand(template, doc):
    return TOKEN_RE.sub(lambda m: token_value(doc, m.group(1)), template)


def check_text_sink(label, sink, text, doc):
    errs = []
    rx, _ = build(sink["match"], doc, False)
    count = sink.get("count", 1)
    found = len(rx.findall(text))
    if found < count:
        errs.append(f"{label}: expected >= {count} line(s) matching {sink['match']!r} in {sink['path']}, found {found}")
    gx, groups = build(sink["match"], doc, True)
    for m in gx.finditer(text):
        for name, want in groups:
            if m.group(name) != want:
                errs.append(f"{label}: stale value {m.group(name)!r} (authoritative {want!r}) at {sink['path']}:{lineno(text, m.start())}")
    return errs


def check_json_sink(label, sink, text, doc):
    try:
        cur = json.loads(text)
    except ValueError as e:
        return [f"{label}: {sink['path']} is not valid JSON: {e}"]
    for part in sink["key"].split("."):
        if not isinstance(cur, dict) or part not in cur:
            return [f"{label}: key {sink['key']!r} not found in {sink['path']}"]
        cur = cur[part]
    want = token_expand(sink["value"], doc)
    return [] if cur == want else [f"{label}: {sink['path']} {sink['key']} is {cur!r}, authoritative {want!r}"]


def sink_errors(label, doc, sinks, files):
    errs = []
    for i, sink in enumerate(sinks):
        text = files.get(sink["path"])
        tag = f"{label} sink[{i}]"
        if text is None:
            errs.append(f"{tag}: sink path {sink['path']} does not exist")
            continue
        errs += (check_text_sink if "match" in sink else check_json_sink)(tag, sink, text, doc)
    return errs


def schema_sinks(label, doc):
    errs = []
    sinks = doc.get("sinks")
    if sinks == [] and (doc.get("status") == "imported" or doc.get("kind") == "doc-only"):
        return []  # imported rows have no sink yet; R489 ratchets how many
    if not isinstance(sinks, list) or not sinks:
        return [f"{label}: sinks must be a non-empty list"]
    for i, sink in enumerate(sinks):
        tag = f"{label} sink[{i}]"
        if not isinstance(sink, dict):
            errs.append(f"{tag}: must be a mapping")
            continue
        path = sink.get("path")
        if not isinstance(path, str) or not path or path.startswith("/") or ".." in Path(path).parts:
            errs.append(f"{tag}: path must be a repo-relative string")
        if "match" in sink:
            extra = set(sink) - {"path", "match", "count"}
            tpl = sink["match"]
            if extra:
                errs.append(f"{tag}: unknown key(s) {sorted(extra)}")
            if not isinstance(tpl, str) or not tpl.startswith("^"):
                errs.append(f"{tag}: match must be a regex string anchored with ^ (a comment must not satisfy it)")
                continue
            if not isinstance(sink.get("count", 1), int) or isinstance(sink.get("count", 1), bool) or sink.get("count", 1) < 1:
                errs.append(f"{tag}: count must be an integer >= 1")
            templates = [tpl]
        elif "key" in sink:
            extra = set(sink) - {"path", "key", "value"}
            if extra:
                errs.append(f"{tag}: unknown key(s) {sorted(extra)}")
            if not isinstance(sink.get("key"), str) or not isinstance(sink.get("value"), str):
                errs.append(f"{tag}: key and value must be strings")
                continue
            templates = [sink["value"]]
        else:
            errs.append(f"{tag}: needs either match or key+value")
            continue
        names = [t for tpl in templates for t in tokens(tpl)]
        if not names:
            errs.append(f"{tag}: a constant pattern proves nothing; it needs at least one placeholder")
        for t in names:
            if token_value(doc, t) is None:
                errs.append(f"{tag}: placeholder {{{t}}} does not resolve in {label}")
        if "match" in sink and not names:
            continue
        if "match" in sink and all(token_value(doc, t) is not None for t in names):
            try:
                build(sink["match"], doc, False)
                build(sink["match"], doc, True)
            except re.error as e:
                errs.append(f"{tag}: invalid regex: {e}")
    return errs


def schema_files(label, doc):
    errs = []
    files = doc.get("files")
    if not isinstance(files, list) or not files:
        return [f"{label}: files must be a non-empty list"]
    for i, f in enumerate(files):
        tag = f"{label} files[{i}]"
        if not isinstance(f, dict) or set(f) - {"name", "arches", "url", "sha256"}:
            errs.append(f"{tag}: must be a mapping with name/arches/url/sha256 only")
            continue
        if not isinstance(f.get("name"), str) or not NAME_RE.match(f["name"]):
            errs.append(f"{tag}: bad name")
        url = f.get("url")
        if not isinstance(url, str) or not url.startswith("https://") or "{version}" not in url:
            errs.append(f"{tag}: url must be an https URL template containing {{version}}")
        arches = f.get("arches")
        sha = f.get("sha256")
        if arches is None:
            shas = {"-": sha}
            if isinstance(url, str) and "{arch}" in url:
                errs.append(f"{tag}: url uses {{arch}} but arches is not set")
        else:
            if not isinstance(arches, list) or not arches or not set(arches) <= set(ARCHES) or len(set(arches)) != len(arches):
                errs.append(f"{tag}: arches must be a non-empty subset of {list(ARCHES)}")
                continue
            if not isinstance(sha, dict) or set(sha) != set(arches):
                errs.append(f"{tag}: sha256 must carry exactly one value per arch {arches}")
                continue
            shas = sha
        for arch, value in shas.items():
            if isinstance(value, str) and value.startswith("pending-"):
                errs.append(f"{tag}: sha256 {arch} is still a pending- placeholder")
            elif not isinstance(value, str) or not SHA256_RE.match(value):
                errs.append(f"{tag}: sha256 {arch} must be 64 lowercase hex characters")
    return errs


def schema_chart(label, doc):
    c = doc.get("chart")
    if not isinstance(c, dict) or set(c) - {"name", "repo", "version", "appVersion", "manualSource"}:
        return [f"{label}: chart must be a mapping with name/repo/version/appVersion/manualSource only"]
    errs = []
    if not isinstance(c.get("name"), str) or not isinstance(c.get("repo"), str) or not c["repo"].startswith("https://"):
        errs.append(f"{label}: chart needs a name and an https repo")
    if "version" in c and c["version"] != doc.get("version"):
        errs.append(f"{label}: chart.version must equal the manifest version (one authoritative value)")
    if "manualSource" in c and not isinstance(c["manualSource"], bool):
        errs.append(f"{label}: chart.manualSource must be a boolean")
    return errs


def schema_images(label, doc):
    imgs = doc.get("images")
    if not isinstance(imgs, list) or not imgs:
        return [f"{label}: images must be a non-empty list"]
    errs = []
    for i, im in enumerate(imgs):
        tag = f"{label} images[{i}]"
        if not isinstance(im, dict) or set(im) - {"ref", "digest", "pin"}:
            errs.append(f"{tag}: must be a mapping with ref/digest/pin only")
            continue
        if not isinstance(im.get("ref"), str) or "{version}" not in im["ref"]:
            errs.append(f"{tag}: ref must be a string containing {{version}}")
        if not isinstance(im.get("digest"), str) or not DIGEST_RE.match(im["digest"]):
            errs.append(f"{tag}: digest must be sha256:<64 hex>")
        if im.get("pin") not in PINS:
            errs.append(f"{tag}: pin must be one of {sorted(PINS)}")
    return errs


def schema_packages(label, doc):
    p = doc.get("packages")
    if not isinstance(p, dict) or set(p) - {"repo", "names"}:
        return [f"{label}: packages must be a mapping with repo/names only"]
    errs = []
    if not isinstance(p.get("repo"), str) or "{minor}" not in p["repo"]:
        errs.append(f"{label}: packages.repo must contain {{minor}}")
    if not isinstance(p.get("names"), list) or not p["names"] or not all(isinstance(n, str) for n in p["names"]):
        errs.append(f"{label}: packages.names must be a non-empty list of strings")
    return errs


def schema_minors(label, doc):
    m = doc.get("minors")
    if not isinstance(m, dict) or not m:
        return [f"{label}: minors must be a non-empty mapping"]
    errs = []
    for key, val in m.items():
        tag = f"{label} minors[{key!r}]"
        if not isinstance(key, str) or not MINOR_RE.match(key):
            errs.append(f"{tag}: key must be a quoted '<major>.<minor>' string (YAML reads an unquoted 1.36 as a float)")
            continue
        if not isinstance(val, dict) or set(val) - {"patch", "images"}:
            errs.append(f"{tag}: must be a mapping with patch/images only")
            continue
        if "patch" in val and (not isinstance(val["patch"], str) or minor_of(val["patch"]) != key):
            errs.append(f"{tag}: patch must be a v<major>.<minor>.<patch> string of this minor")
        imgs = val.get("images")
        if not isinstance(imgs, list) or not imgs:
            errs.append(f"{tag}: images must be a non-empty list")
            continue
        for j, im in enumerate(imgs):
            if not isinstance(im, dict) or set(im) - {"ref", "digest"} or not isinstance(im.get("ref"), str):
                errs.append(f"{tag} images[{j}]: must be a mapping with a ref and an optional digest")
            elif "digest" in im and not (isinstance(im["digest"], str) and DIGEST_RE.match(im["digest"])):
                errs.append(f"{tag} images[{j}]: digest must be sha256:<64 hex>")
    return errs


SECTION_SCHEMA = {"files": schema_files, "chart": schema_chart, "images": schema_images,
                  "packages": schema_packages, "minors": schema_minors}


def schema_doc(label, doc):
    """doc: {section, order, rows:[{label, version, description, order?}]} and freeze: {heldAt, since, reason}."""
    errs = []
    d = doc.get("doc")
    if d is not None:
        if not isinstance(d, dict) or set(d) - {"section", "order", "rows"}:
            return [f"{label}: doc must be a mapping with section/order/rows only"]
        sec = d.get("section")
        if not isinstance(sec, str) or not sec.strip() or sec == docgen.FROZEN or "\n" in sec:
            errs.append(f"{label}: doc.section must name a VERSIONS.md table marker (not {docgen.FROZEN!r}; Frozen comes from freeze)")
        if not isinstance(d.get("order"), int) or isinstance(d.get("order"), bool):
            errs.append(f"{label}: doc.order must be an integer")
        rows = d.get("rows")
        if not isinstance(rows, list) or not rows:
            return errs + [f"{label}: doc.rows must be a non-empty list"]
        for i, r in enumerate(rows):
            tag = f"{label} doc.rows[{i}]"
            if not isinstance(r, dict) or set(r) - {"label", "version", "description", "order"} or not {"label", "version", "description"} <= set(r):
                errs.append(f"{tag}: must be a mapping with label/version/description (and optional order)")
                continue
            if not all(isinstance(r[k], str) and "\n" not in r[k] for k in ("label", "version", "description")) or not r["label"].strip():
                errs.append(f"{tag}: label/version/description must be single-line strings (label non-empty)")
                continue
            if "order" in r and (not isinstance(r["order"], int) or isinstance(r["order"], bool)):
                errs.append(f"{tag}: order must be an integer")
            bad = [t for t in re.findall(r"\{([^{}]*)\}", r["version"]) if t not in docgen.DOC_TOKENS]
            if bad:
                errs.append(f"{tag}: version template may only use {sorted(docgen.DOC_TOKENS)}, found {bad}")
            elif re.search(r"\{version(_nov)?\}", r["version"]) and not isinstance(doc.get("version"), str):
                errs.append(f"{tag}: version template needs a manifest version")
    f = doc.get("freeze")
    if f is not None:
        if not isinstance(f, dict) or set(f) != {"heldAt", "since", "reason"} or not all(isinstance(v, str) for v in f.values()):
            errs.append(f"{label}: freeze must be a mapping of strings heldAt/since/reason")
        else:
            if f["heldAt"] != doc.get("version"):
                errs.append(f"{label}: freeze.heldAt {f['heldAt']!r} must equal version {doc.get('version')!r}")
            if not re.match(r"^\d{4}-\d{2}-\d{2}$", f["since"]):
                errs.append(f"{label}: freeze.since must be a YYYY-MM-DD string")
            if not f["reason"].strip() or "\n" in f["reason"]:
                errs.append(f"{label}: freeze.reason must be a non-empty single-line string")
        if d is None:
            errs.append(f"{label}: freeze needs a doc block (its first row labels the Frozen row)")
    return errs


def schema_component(path, doc):
    label = path
    if not isinstance(doc, dict):
        return [f"{label}: must be a mapping"]
    errs = []
    imported = doc.get("status") == "imported"
    doc_only = doc.get("kind") == "doc-only"
    if set(doc) - COMPONENT_KEYS:
        errs.append(f"{label}: unknown key(s) {sorted(set(doc) - COMPONENT_KEYS)}")
    if doc.get("schema") != SCHEMA:
        errs.append(f"{label}: schema must be {SCHEMA}")
    name = doc.get("name")
    if not isinstance(name, str) or not NAME_RE.match(name):
        errs.append(f"{label}: name must match {NAME_RE.pattern}")
    elif Path(path).stem != name:
        errs.append(f"{label}: name {name!r} must equal the file name")
    if doc.get("kind") not in KINDS:
        errs.append(f"{label}: kind must be one of {sorted(KINDS)}")
    if "status" in doc and not imported:
        errs.append(f"{label}: status must be 'imported' when present")
    if doc.get("kind") in ("component", "doc-only") and not imported:
        errs.append(f"{label}: kind {doc['kind']} is only for status: imported manifests")
    if doc_only:
        if "version" in doc:
            errs.append(f"{label}: a doc-only manifest has no version")
        if "doc" not in doc:
            errs.append(f"{label}: a doc-only manifest needs a doc block")
    elif not isinstance(doc.get("version"), str) or not VERSION_RE.match(doc["version"]):
        errs.append(f"{label}: version must be a string matching {VERSION_RE.pattern} (quote it)")
    if not imported and (not isinstance(doc.get("upstream"), str) or not doc["upstream"].startswith("https://")):
        errs.append(f"{label}: upstream must be an https URL")
    elif "upstream" in doc and not (isinstance(doc["upstream"], str) and doc["upstream"].startswith("https://")):
        errs.append(f"{label}: upstream must be an https URL")
    present = SECTIONS & set(doc)
    if not present and not (imported and doc.get("kind") in ("component", "doc-only")):
        errs.append(f"{label}: needs at least one of {sorted(SECTIONS)}")
    if KIND_SECTION.get(doc.get("kind")) and KIND_SECTION[doc["kind"]] not in present:
        errs.append(f"{label}: kind {doc['kind']} needs a {KIND_SECTION[doc['kind']]} section")
    for sec in sorted(present):
        errs += SECTION_SCHEMA[sec](label, doc)
    return errs + schema_doc(label, doc) + schema_sinks(label, doc)


def schema_platform(path, doc):
    label = path
    if not isinstance(doc, dict):
        return [f"{label}: must be a mapping"]
    errs = []
    if set(doc) - PLATFORM_KEYS:
        errs.append(f"{label}: unknown key(s) {sorted(set(doc) - PLATFORM_KEYS)}")
    if doc.get("schema") != SCHEMA or doc.get("name") != "platform":
        errs.append(f"{label}: schema must be {SCHEMA} and name platform")
    if not isinstance(doc.get("release"), str) or not re.match(r"^v\d+\.\d+\.\d+$", doc["release"]):
        errs.append(f"{label}: release must be a v<major>.<minor>.<patch> string")
    k = doc.get("kubernetes")
    if not isinstance(k, dict) or set(k) != {"default", "supportedMinors"}:
        errs.append(f"{label}: kubernetes must carry default and supportedMinors only")
    else:
        if not isinstance(k["default"], str) or not VERSION_RE.match(k["default"]):
            errs.append(f"{label}: kubernetes.default must be a quoted version string")
        sm = k["supportedMinors"]
        if not isinstance(sm, list) or not sm or not all(isinstance(x, str) and MINOR_RE.match(x) for x in sm):
            errs.append(f"{label}: kubernetes.supportedMinors must be a list of quoted '<major>.<minor>' strings")
    return errs + schema_sinks(label, doc)


def minors_errors(doc, files):
    """versions/kubernetes.yaml `minors` against the table it will generate in P1 (rows and digest header)."""
    path = "scripts/airgap/lib/kubeadm-images.tsv"
    text = files.get(path)
    if text is None:
        return [f"kubernetes minors: {path} does not exist"]
    rows = {}
    for ln in text.splitlines():
        if ln and not ln.startswith("#") and "\t" in ln:
            minor, ref = ln.split("\t", 1)
            rows.setdefault(minor, []).append(ref)
    errs = []
    for minor, val in doc["minors"].items():
        want = [im["ref"] for im in val["images"]]
        if rows.get(minor) != want:
            errs.append(f"kubernetes minors[{minor}]: {path} rows {rows.get(minor)} != manifest {want}")
        digested = [im for im in val["images"] if "digest" in im]
        if digested:
            head = re.search(r"^#\s+%s \(%s\): (.*)$" % (re.escape(minor), re.escape(val.get("patch", "?"))), text, re.M)
            if not head:
                errs.append(f"kubernetes minors[{minor}]: {path} has no '#   {minor} ({val.get('patch')}): ...' digest line")
                continue
            for im in digested:
                short = im["ref"].rsplit("/", 1)[-1]
                if f"{short}={im['digest']}" not in head.group(1).split():
                    errs.append(f"kubernetes minors[{minor}]: digest line lacks {short}={im['digest']}")
    for minor in rows:
        if minor not in doc["minors"]:
            errs.append(f"kubernetes minors: {path} carries minor {minor} that the manifest lacks")
    return errs


def cross_errors(docs, files):
    errs = []
    plat, kube = docs.get("platform"), docs.get("kubernetes")
    if kube is not None and "minors" in kube and isinstance(kube.get("minors"), dict):
        errs += minors_errors(kube, files)
    if plat is not None and kube is not None and isinstance(plat.get("kubernetes"), dict):
        k = plat["kubernetes"]
        mk = kube.get("minors") if isinstance(kube.get("minors"), dict) else {}
        patch = (mk.get(minor_of(kube.get("version"))) or {}).get("patch")
        if patch is not None and patch != f"v{kube.get('version')}":
            errs.append(f"kubernetes.yaml minors patch {patch!r} != v{kube.get('version')} for the default minor")
        if k.get("default") != kube.get("version"):
            errs.append(f"platform kubernetes.default {k.get('default')!r} != versions/kubernetes.yaml version {kube.get('version')!r}")
        if isinstance(kube.get("minors"), dict) and sorted(k.get("supportedMinors", [])) != sorted(kube["minors"]):
            errs.append(f"platform kubernetes.supportedMinors {k.get('supportedMinors')} != kubernetes.yaml minors {sorted(kube['minors'])}")
        if minor_of(k.get("default")) not in k.get("supportedMinors", []):
            errs.append("platform kubernetes.default minor is not in supportedMinors")
    return errs


def run_checks(manifests, files):
    """manifests: repo-relative path -> text; files: sink path -> text. Returns the list of error strings."""
    errs, docs, seen = [], {}, set()
    for path in sorted(manifests):
        try:
            doc = parse(manifests[path])
        except yaml.YAMLError as e:
            errs.append(f"{path}: YAML error: {str(e).splitlines()[0] if str(e) else e}")
            continue
        name = doc.get("name") if isinstance(doc, dict) else None
        found = (schema_platform if Path(path).stem == "platform" else schema_component)(path, doc)
        errs += found
        if isinstance(doc, dict) and isinstance(doc.get("sinks"), list):
            if not schema_sinks(path, doc):
                errs += sink_errors(path, doc, doc["sinks"], files)
        if isinstance(name, str):
            if name in seen:
                errs.append(f"{path}: duplicate name {name!r}")
            seen.add(name)
            if not found:  # cross-checks read only documents that passed their schema
                docs[name] = doc
    return errs + [f"versions/{n}.yaml is missing" for n in REQUIRED_MANIFESTS if n not in seen] + cross_errors(docs, files)


def load_manifests(root=ROOT):
    return {str(p.relative_to(root)): p.read_text() for p in sorted((root / "versions").glob("*.yaml"))}


def sink_paths(manifests):
    paths = {"scripts/airgap/lib/kubeadm-images.tsv"}
    for text in manifests.values():
        try:
            doc = parse(text)
        except yaml.YAMLError:
            continue
        for s in (doc.get("sinks") if isinstance(doc, dict) and isinstance(doc.get("sinks"), list) else []):
            if isinstance(s, dict) and isinstance(s.get("path"), str):
                paths.add(s["path"])
    return paths


def load_files(manifests, root=ROOT):
    return {p: (root / p).read_text() for p in sorted(sink_paths(manifests)) if (root / p).is_file()}


def cmd_check(_):
    manifests = load_manifests()
    errs = run_checks(manifests, load_files(manifests))
    for e in errs:
        print(f"ERROR: {e}")
    if not errs:
        print(f"PASS: {len(manifests)} version manifests, every sink carries the authoritative value")
    return 1 if errs else 0


def cmd_sinks(args):
    manifests = load_manifests()
    path = f"versions/{args.name}.yaml"
    if path not in manifests:
        print(f"ERROR: no manifest {path}", file=sys.stderr)
        return 2
    doc = parse(manifests[path])
    files = load_files(manifests)
    print(f"{args.name} {doc.get('version', doc.get('release'))}: upgrade checklist (edit versions/{args.name}.yaml first)")
    bad = 0
    for sink in doc["sinks"]:
        text = files.get(sink["path"])
        lines = where(sink["path"], sink, text, doc) if text is not None else []
        if lines:
            print("  " + ", ".join(f"{sink['path']}:{n}" for n in lines))
        else:
            bad += 1
            print(f"  {sink['path']}: no line carries the authoritative value (stale or edited)")
    return 1 if bad else 0


def schema_errors(manifests):
    """Schema and duplicate-name errors only (no sink or cross checks): what the generator needs to trust a manifest."""
    errs, seen = [], set()
    for path in sorted(manifests):
        try:
            doc = parse(manifests[path])
        except yaml.YAMLError as e:
            errs.append(f"{path}: YAML error: {str(e).splitlines()[0] if str(e) else e}")
            continue
        errs += (schema_platform if Path(path).stem == "platform" else schema_component)(path, doc)
        name = doc.get("name") if isinstance(doc, dict) else None
        if isinstance(name, str):
            if name in seen:
                errs.append(f"{path}: duplicate name {name!r}")
            seen.add(name)
    return errs


def generate(manifests, files):
    """(rendered target texts, errors). files: target path -> current text (only the marker regions are replaced)."""
    errs = schema_errors(manifests)
    if errs:
        return {}, errs
    docs = {}
    for path, text in manifests.items():
        d = parse(text)
        docs[d["name"]] = d
    out = {}
    for target, render in GENERATORS.items():
        if target not in files:
            errs.append(f"{target}: generated target does not exist")
            continue
        out[target], e = render(docs, files[target])
        errs += [f"{target}: {x}" for x in e]
    return out, errs


def cmd_gen(args, root=None):
    root = root or ROOT
    manifests = load_manifests(root)
    files = {t: (root / t).read_text() for t in GENERATORS if (root / t).is_file()}
    out, errs = generate(manifests, files)
    for e in errs:
        print(f"ERROR: {e}")
    if errs:
        return 1
    stale = [t for t in out if out[t] != files[t]]
    if args.write:
        for t in stale:
            (root / t).write_text(out[t])
        print(f"gen: wrote {', '.join(stale)}" if stale else "gen: generated regions already up to date")
        return 0
    for t in stale:
        print(f"ERROR: {t} differs from the render of versions/*.yaml; run `make versions` (first difference: {docgen.first_diff(files[t], out[t])})")
    if not stale:
        print(f"PASS: gen --check ({', '.join(out)} identical to the render of {len(manifests)} manifests)")
    return 1 if stale else 0


def cmd_import(_):
    return docgen.run_import(ROOT, parse)


def cmd_resolve(_):
    return docgen.run_resolve(ROOT, lambda root: cmd_gen(argparse.Namespace(write=True), root))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check").set_defaults(fn=cmd_check)
    p = sub.add_parser("sinks")
    p.add_argument("name")
    p.set_defaults(fn=cmd_sinks)
    g = sub.add_parser("gen")
    mode = g.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--write", action="store_true")
    g.set_defaults(fn=cmd_gen)
    sub.add_parser("import", help="rebuild versions/*.yaml for status: imported rows").set_defaults(fn=cmd_import)
    sub.add_parser("resolve", help="regenerate after a conflicted merge").set_defaults(fn=cmd_resolve)
    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
