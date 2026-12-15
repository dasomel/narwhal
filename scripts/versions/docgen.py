"""VERSIONS.md generation from versions/*.yaml (D-VERSION-MANIFEST, P2-1, R489).

Only the regions between `<!-- versions:begin table=<id> ... -->` and `<!-- versions:end -->` are generated; every
other byte of VERSIONS.md (headings, prose, hand-written tables) is never touched. A region id is a doc.section
of the manifests, or `frozen` (built from `freeze`). Imported by manifest.py; not a CLI of its own."""
import json
import re
import subprocess
from pathlib import Path

import yaml

TARGET = "VERSIONS.md"
FROZEN = "frozen"
DOC_TOKENS = {"version", "version_nov"}
BEGIN_RE = re.compile(r"^<!-- versions:begin table=(.+?) \(generated from versions/\*\.yaml; edit there, run make versions\) -->$")
END_LINE = "<!-- versions:end -->"
HEADERS = {
    FROZEN: ["| Component | Held at | Reason |", "|-----------|---------|--------|"],
    None: ["| Component | Version | Description |", "|-----------|---------|-------------|"],
}
VERSION_TOKEN = re.compile(r"(?:chart )?(v?\d+(?:\.\d+)+(?:-[0-9A-Za-z.]+)?)(?![0-9A-Za-z.+-])")
CONFLICT_RE = re.compile(r"^(<{7}|={7}|>{7})( |$)")
PORTAL_GEN = "portal/scripts/gen-oss-versions.mjs"
PORTAL_JSON = "portal/src/data/oss-versions.generated.json"


def first_diff(a, b):
    la, lb = a.split("\n"), b.split("\n")
    for i, (x, y) in enumerate(zip(la, lb), 1):
        if x != y:
            return f"line {i}"
    return f"line {min(len(la), len(lb)) + 1}"


def regions(lines):
    """([{id, begin, end}] with line indexes of the marker lines, errors)."""
    out, errs, cur = [], [], None
    for i, ln in enumerate(lines):
        if ln.startswith("<!-- versions:begin"):
            m = BEGIN_RE.match(ln)
            if not m:
                errs.append(f"line {i + 1}: malformed versions:begin marker")
            elif cur is not None:
                errs.append(f"line {i + 1}: versions:begin inside the region opened at line {cur['begin'] + 1} (unbalanced markers)")
            else:
                cur = {"id": m.group(1), "begin": i}
        elif ln.startswith("<!-- versions:end"):
            if ln != END_LINE:
                errs.append(f"line {i + 1}: malformed versions:end marker")
            elif cur is None:
                errs.append(f"line {i + 1}: versions:end without a begin marker (unbalanced markers)")
            else:
                out.append({**cur, "end": i})
                cur = None
    if cur is not None:
        errs.append(f"line {cur['begin'] + 1}: versions:begin table={cur['id']} is never closed (unbalanced markers)")
    seen = set()
    for r in out:
        if r["id"] in seen:
            errs.append(f"duplicate table id {r['id']!r} in the markers")
        seen.add(r["id"])
    return out, errs


def cell(tpl, d):
    v = d.get("version")
    if not isinstance(v, str):
        return tpl
    return tpl.replace("{version}", v).replace("{version_nov}", re.sub(r"^v", "", v))


def row_line(*cells):
    return "| " + " | ".join(cells) + " |"


def collect(docs):
    """({region id: [row lines]}, errors). Sorted by doc.order (row order overrides), then manifest name."""
    errs, sections, frozen, labels = [], {}, [], {}
    for name in sorted(docs):
        d = docs[name]
        dd = d.get("doc")
        if not isinstance(dd, dict):
            continue
        for i, r in enumerate(dd["rows"]):
            if r["label"] in labels:
                errs.append(f"duplicate label {r['label']!r} in versions/{name}.yaml and versions/{labels[r['label']]}.yaml")
            labels.setdefault(r["label"], name)
            sections.setdefault(dd["section"], []).append((r.get("order", dd["order"]), name, i, row_line(r["label"], cell(r["version"], d), r["description"])))
        if "freeze" in d:
            f = d["freeze"]
            frozen.append((dd["order"], name, 0, row_line(dd["rows"][0]["label"], f["heldAt"], f["reason"])))
    out = {sec: [x[3] for x in sorted(rows)] for sec, rows in sections.items()}
    if frozen:
        out[FROZEN] = [x[3] for x in sorted(frozen)]
    return out, errs


def render_versions_md(docs, text):
    rows, errs = collect(docs)
    lines = text.split("\n")
    regs, rerrs = regions(lines)
    errs += rerrs
    ids = {r["id"] for r in regs}
    for sec in sorted(set(rows) - ids):
        errs.append(f"doc.section {sec!r} has no versions:begin table={sec} marker in {TARGET}")
    for r in regs:
        if r["id"] not in rows:
            errs.append(f"region {r['id']!r} has no manifest row (add doc rows or remove the markers)")
    if errs:
        return text, errs
    for r in sorted(regs, key=lambda r: -r["begin"]):
        head = HEADERS.get(r["id"], HEADERS[None])
        lines[r["begin"] + 1:r["end"]] = head + rows[r["id"]]
    return "\n".join(lines), []


def stats(docs):
    rows = unbound = 0
    for d in docs.values():
        for r in (d.get("doc") or {}).get("rows", []):
            rows += 1
            if d.get("kind") != "doc-only" and "{version" not in r["version"]:
                unbound += 1
    return {
        "manifests": len(docs),
        "imported": sum(1 for d in docs.values() if d.get("status") == "imported"),
        "rows": rows,
        "unbound": unbound,
        "doc-only": sum(1 for d in docs.values() if d.get("kind") == "doc-only"),
    }


# ---------------------------------------------------------------- import


def scalar(s):
    """Plain YAML scalar when it loads back as the same string, else a double-quoted one."""
    if s and s == s.strip() and ": " not in s and " #" not in s:
        try:
            if yaml.safe_load(f"k: {s}") == {"k": s}:
                return s
        except yaml.YAMLError:
            pass
    return json.dumps(s, ensure_ascii=False)


def folded(text, key_indent, width=100):
    """`>-` block lines for text, or None when folding could not load back to exactly text."""
    if not text or "  " in text or text != text.strip() or "\n" in text:
        return None
    pad = " " * (key_indent + 2)
    lines, cur = [], ""
    for word in text.split(" "):
        if cur and len(pad) + len(cur) + 1 + len(word) > width:
            lines.append(pad + cur)
            cur = word
        else:
            cur = f"{cur} {word}" if cur else word
    lines.append(pad + cur)
    return lines


def yaml_text_field(key, text, indent):
    """`key: ...` lines carrying text verbatim: folded when that round-trips, else one quoted line."""
    sp = " " * indent
    fl = folded(text, indent)
    if fl is not None:
        block = [f"{sp}{key}: >-"] + fl
        if yaml.safe_load("\n".join(block))[key] == text:
            return block
    one = [f"{sp}{key}: {json.dumps(text, ensure_ascii=False)}"]
    if yaml.safe_load("\n".join(one))[key] != text:
        raise ValueError(f"{key}: text does not survive YAML round trip: {text[:60]!r}")
    return one


def bind(cell_text, version):
    """Template for a cell that renders back to the cell byte for byte, or None (literal)."""
    if version is None:
        return None
    for ph, val in (("{version}", version), ("{version_nov}", re.sub(r"^v", "", version))):
        for pre in ("", "v", "chart "):
            head = pre + val
            if cell_text.startswith(head) and not re.match(r"[0-9A-Za-z.+-]", cell_text[len(head):len(head) + 1]):
                tpl = pre + ph + cell_text[len(head):]
                if cell(tpl, {"version": version}) == cell_text:
                    return tpl
    return None


def doc_block(section, order, rows):
    """rows: [(label, row order, version cell template, description)]."""
    out = ["doc:", f"  section: {scalar(section)}", f"  order: {order}", "  rows:"]
    for label, rorder, tpl, desc in rows:
        out.append(f"    - label: {scalar(label)}")
        if rorder != order:
            out.append(f"      order: {rorder}")
        out.append(f"      version: {json.dumps(tpl, ensure_ascii=False)}")
        out += yaml_text_field("description", desc, 6)
    return out


def freeze_block(held, since, reason):
    return ["freeze:", f"  heldAt: {scalar(held)}", f"  since: {json.dumps(since)}"] + yaml_text_field("reason", reason, 2)


def parse_rows(lines, rid):
    head = HEADERS.get(rid, HEADERS[None])
    if lines[:2] != head:
        raise ValueError(f"region {rid!r}: header lines differ from the expected {head[0]!r}")
    rows = []
    for ln in lines[2:]:
        if not (ln.startswith("| ") and ln.endswith(" |")):
            raise ValueError(f"region {rid!r}: not a table row: {ln[:80]!r}")
        parts = ln[2:-2].split(" | ", 2)
        if len(parts) != 3 or row_line(*parts) != ln:
            raise ValueError(f"region {rid!r}: row does not split into three cells: {ln[:80]!r}")
        rows.append(tuple(parts))
    return rows


def strip_blocks(lines, keys):
    out, skip = [], False
    for ln in lines:
        if re.match(r"^\S", ln) and not ln.startswith("#"):
            skip = ln.split(":", 1)[0] in keys
        if not skip:
            out.append(ln)
    return out


def load_map(root):
    m = yaml.safe_load((root / "scripts/versions/import-map.yaml").read_text())
    if not isinstance(m, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in m.items()):
        raise ValueError("import-map.yaml must map VERSIONS.md labels to manifest names")
    return m


def run_import(root, parse):
    try:
        return _import(root, parse)
    except ValueError as e:
        print(f"ERROR: import: {e}")
        return 1


def _import(root, parse):
    text = (root / TARGET).read_text()
    lines = text.split("\n")
    regs, errs = regions(lines)
    if errs:
        raise ValueError("; ".join(errs))
    imap = load_map(root)
    entries, frozen, labels, pos = [], [], {}, {}
    for r in regs:
        rows = parse_rows(lines[r["begin"] + 1:r["end"]], r["id"])
        since = None
        if r["id"] == FROZEN:
            for ln in reversed(lines[:r["begin"]]):
                m = re.match(r"^## .*(\d{4}-\d{2}-\d{2})", ln)
                if m:
                    since = m.group(1)
                    break
            if not since:
                raise ValueError("frozen region: no dated '## ... YYYY-MM-DD' heading above it for freeze.since")
        for label, ver, desc in rows:
            if label not in imap:
                raise ValueError(f"unmapped row {label!r} in region {r['id']!r}: add it to scripts/versions/import-map.yaml")
            if r["id"] == FROZEN:
                frozen.append((label, ver, desc, since))
                continue
            if label in labels:
                raise ValueError(f"duplicate label {label!r} (regions {labels[label]!r} and {r['id']!r})")
            labels[label] = r["id"]
            pos[r["id"]] = pos.get(r["id"], 0) + 1
            entries.append({"label": label, "section": r["id"], "order": 10 * pos[r["id"]], "ver": ver, "desc": desc, "name": imap[label]})
    used = {e["label"] for e in entries} | {f[0] for f in frozen}
    stale = sorted(set(imap) - used)
    if stale:
        raise ValueError(f"import-map.yaml labels that no marker row has: {stale}")
    for label, *_ in frozen:
        if label not in labels:
            raise ValueError(f"frozen row {label!r} has no section row")
    groups = {}
    for e in entries:
        groups.setdefault(e["name"], []).append(e)
    manifest_dir = root / "versions"
    written, unbound, doc_only, p0 = [], [], 0, 0
    for name, rows in sorted(groups.items()):
        path = manifest_dir / f"{name}.yaml"
        existing = parse(path.read_text()) if path.is_file() else None
        hand = existing is not None and existing.get("status") != "imported"
        if len({e["section"] for e in rows}) != 1:
            raise ValueError(f"{name}: rows of one manifest must sit in one section")
        if hand:
            version = existing["version"]
        else:
            version = next((m.group(1) for m in (VERSION_TOKEN.match(e["ver"]) for e in rows) if m), None)
        specs = []
        for e in rows:
            tpl = bind(e["ver"], version)
            if tpl is None:
                if hand:
                    raise ValueError(f"{name}: manifest version {version!r} differs from the VERSIONS.md cell {e['ver']!r} of {e['label']!r}")
                if "{" in e["ver"]:
                    raise ValueError(f"{name}: literal cell {e['ver']!r} contains a brace; it would read as a template")
                if version is not None:
                    unbound.append(f"{e['label']}: {e['ver']!r} (manifest {name} version {version})")
            specs.append((e["label"], e["order"], tpl or e["ver"], e["desc"]))
        order = rows[0]["order"]
        block = doc_block(rows[0]["section"], order, specs)
        fz = [f for f in frozen if imap[f[0]] == name]
        fblock = []
        if fz:
            label, held, reason, since = fz[0]
            if held != version:
                raise ValueError(f"{name}: Frozen 'Held at' {held!r} differs from version {version!r}")
            fblock = freeze_block(held, since, reason)
        if hand:
            old = path.read_text().rstrip("\n").split("\n")
            old = strip_blocks(old, {"freeze", "doc"})
            at = next((i for i, ln in enumerate(old) if ln.startswith("sinks:")), None)
            if at is None:
                raise ValueError(f"{name}: hand-written manifest has no top-level sinks: line to insert before")
            out = old[:at] + fblock + block + old[at:]
            p0 += 1
        else:
            kind = "component" if version is not None else "doc-only"
            doc_only += kind == "doc-only"
            head = ["schema: narwhal.versions/v1", f"name: {name}", f"kind: {kind}", "status: imported"]
            if version is not None:
                head.append(f"version: {scalar(version)}")
            out = head + fblock + block + ["sinks: []"]
        body = "\n".join(out) + "\n"
        parsed = parse(body)
        if parsed.get("doc", {}).get("rows") is None or [r["description"] for r in parsed["doc"]["rows"]] != [s[3] for s in specs]:
            raise ValueError(f"{name}: written descriptions do not load back to the original text")
        written.append((path, body))
    for f in frozen:
        if f[0] not in {e["label"] for e in entries}:
            raise ValueError(f"frozen row {f[0]!r} has no section row")
    changed = 0
    for path, body in written:
        if not path.is_file() or path.read_text() != body:
            path.write_text(body)
            changed += 1
    print(f"import: {len(written)} manifests ({p0} hand-written kept, {len(written) - p0} imported, {doc_only} doc-only), {len(entries)} rows, {len(frozen)} frozen, {len(unbound)} unbound literal cell(s), {changed} file(s) changed")
    for u in unbound:
        print(f"  unbound: {u}")
    return 0


# ---------------------------------------------------------------- resolve


def conflict_hunks(lines):
    """[(start, end)] of every conflict hunk (marker line indexes)."""
    out, start = [], None
    for i, ln in enumerate(lines):
        if ln.startswith("<<<<<<<") and start is None:
            start = i
        elif ln.startswith(">>>>>>>") and start is not None:
            out.append((start, i))
            start = None
    return out


def hunk_in_region(lines, hunk, regs):
    s, e = hunk
    inside = any(r["begin"] < s and e < r["end"] for r in regs)
    return inside and not any(ln.startswith("<!-- versions:") for ln in lines[s:e + 1])


def _git(root, *args):
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True)


def run_resolve(root, regenerate):
    """regenerate(root) -> rc, runs `gen --write` (manifest.py passes cmd_gen)."""
    r = _git(root, "diff", "--name-only", "--diff-filter=U")
    if r.returncode != 0:
        print(f"ERROR: git diff failed: {r.stderr.strip()}")
        return 1
    conflicted = [p for p in r.stdout.split("\n") if p]
    if not conflicted:
        print("resolve: no conflicted files")
        return 0
    manifests = [p for p in conflicted if re.match(r"^versions/[^/]+\.yaml$", p)]
    if manifests:
        for p in manifests:
            print(f"CONFLICT: {p} is a source manifest; merge it by hand (git mergetool), then rerun `manifest.py resolve`")
        return 1
    handled, other = [], []
    for p in conflicted:
        if p == TARGET:
            lines = (root / p).read_text().split("\n")
            regs, errs = regions([ln for ln in lines])
            hunks = conflict_hunks(lines)
            outside = [h for h in hunks if not hunk_in_region(lines, h, regs)]
            if errs or not hunks or outside:
                for s, e in outside or hunks:
                    print(f"CONFLICT outside the generated regions of {p} (lines {s + 1}-{e + 1}); edit it by hand:")
                    print("\n".join(lines[s:e + 1]))
                for er in errs:
                    print(f"ERROR: {p}: {er}")
                return 1
            handled.append(p)
        elif p == PORTAL_JSON:
            handled.append(p)
        else:
            other.append(p)
    if TARGET in handled and regenerate(root) != 0:
        return 1
    if TARGET in handled and any(CONFLICT_RE.match(ln) for ln in (root / TARGET).read_text().split("\n")):
        print(f"ERROR: {TARGET} still carries conflict markers after regeneration (a marker line sits inside a hunk)")
        return 1
    if (root / PORTAL_GEN).is_file():
        g = subprocess.run(["node", PORTAL_GEN], cwd=root, capture_output=True, text=True)
        print(g.stdout.strip())
        if g.returncode != 0:
            print(f"ERROR: {PORTAL_GEN} failed: {g.stderr.strip()}")
            return 1
    for p in handled:
        _git(root, "add", "--", p)
    print(f"resolve: regenerated and staged {', '.join(handled)}" + (f"; left for you: {', '.join(other)}" if other else ""))
    return 0
