"""Offline DEP-5 (machine-readable debian/copyright) -> SPDX license expression (narwhal#53).

Stdlib only, no network. 07-save-apt-packages.sh stores each .deb's
/usr/share/doc/<pkg>/copyright under apt/copyright/ (see collect-deb-copyright.sh);
build_sbom.py reads that map here so OS-package licenses come from the package's own
declaration instead of a blanket approval.

Fail-closed contract:
  - a copyright file that is not DEP-5 (no Format: header) raises NotMachineReadable;
    the caller records NOASSERTION, which the license gate rejects unless a reviewed
    review_exception exists for that exact package@version.
  - a DEP-5 license name with no SPDX mapping becomes LicenseRef-deb-<name>, which the
    policy does not allow, so it surfaces for review instead of being guessed.
"""
from __future__ import annotations

import re

DEP5_FORMAT = re.compile(r"^Format:\s*\S*copyright-format/1\.0", re.IGNORECASE | re.MULTILINE)

# D8: DEP-5 short names -> SPDX ids. Only unambiguous renames; anything else is kept
# visible as LicenseRef-deb-*. Keys are lower-cased.
_SPDX = {
    "expat": "MIT", "mit": "MIT", "isc": "ISC", "zlib": "Zlib", "curl": "curl",
    "apache-2": "Apache-2.0", "apache-2.0": "Apache-2.0", "mpl-2.0": "MPL-2.0",
    "bsd-2-clause": "BSD-2-Clause", "bsd-3-clause": "BSD-3-Clause",
    "gpl-2": "GPL-2.0-only", "gpl-2.0": "GPL-2.0-only",
    "gpl-2+": "GPL-2.0-or-later", "gpl-2.0+": "GPL-2.0-or-later",
    "gpl-3": "GPL-3.0-only", "gpl-3.0": "GPL-3.0-only",
    "gpl-3+": "GPL-3.0-or-later", "gpl-3.0+": "GPL-3.0-or-later",
    "lgpl-2": "LGPL-2.0-only", "lgpl-2.0": "LGPL-2.0-only",
    "lgpl-2+": "LGPL-2.0-or-later", "lgpl-2.0+": "LGPL-2.0-or-later",
    "lgpl-2.1": "LGPL-2.1-only", "lgpl-2.1+": "LGPL-2.1-or-later",
    "lgpl-3": "LGPL-3.0-only", "lgpl-3+": "LGPL-3.0-or-later",
    "lgpl-3.0": "LGPL-3.0-only", "lgpl-3.0+": "LGPL-3.0-or-later",
}


class NotMachineReadable(ValueError):
    pass


def _spdx_name(name: str) -> str:
    mapped = _SPDX.get(name.lower())
    if mapped:
        return mapped
    return "LicenseRef-deb-" + (re.sub(r"[^A-Za-z0-9.]+", "-", name).strip("-") or "unnamed")


def _translate_flat(expr: str) -> str:
    out: list[str] = []
    for tok in expr.split():
        low = tok.lower()
        if low in ("and", "or"):
            out.append(low.upper())
        elif low == "with":
            # 'WITH' needs an SPDX exception id we cannot derive reliably: keep the
            # whole expression visible as unreviewed instead of guessing.
            return "LicenseRef-deb-" + re.sub(r"[^A-Za-z0-9.]+", "-", expr.strip()).strip("-")
        else:
            out.append(_spdx_name(tok))
    if not out:
        raise NotMachineReadable("empty License field")
    return " ".join(out)


def _translate(expr: str) -> str:
    """One DEP-5 License first line -> SPDX expression.

    D15 (narwhal#53): DEP-5 commas have the lowest precedence, below and/or ("A or B, and C" means
    "(A or B) and C"). Flattening the commas turned that into "A OR (B AND C)", which can
    approve a package whose real terms require C. Each comma group is parenthesised when it
    holds an operator. Cost: extra parentheses; escape hatch: none needed.
    """
    groups = [g.strip() for g in expr.split(",")]
    if any(not g for g in groups):
        raise NotMachineReadable("empty License field" if not expr.strip() else "empty comma group in License field")
    if len(groups) == 1:
        return _translate_flat(groups[0])
    result = ""
    joiners: set[str] = set()
    for idx, group in enumerate(groups):
        words = group.split()
        joiner = ""
        if idx and words and words[0].lower() in ("and", "or"):
            joiner = words[0].upper()
            joiners.add(joiner)
            if len(joiners) > 1:
                # DEP-5 does not define how mixed comma-separated and/or chains associate.
                raise NotMachineReadable(f"mixed and/or between comma groups: {expr.strip()!r}")
            words = words[1:]
        elif idx:
            raise NotMachineReadable(f"comma group without and/or in License field: {expr.strip()!r}")
        body = _translate_flat(" ".join(words)) if words else ""
        if not body:
            raise NotMachineReadable("empty comma group in License field")
        if " AND " in body or " OR " in body:
            body = f"({body})"
        result = body if not idx else f"{result} {joiner} {body}"
    return result


def parse_copyright(text: str) -> str:
    """Return one SPDX expression covering every Files stanza (their AND-conjunction)."""
    if not DEP5_FORMAT.search(text):
        raise NotMachineReadable("no DEP-5 'Format:' header (free-form copyright file)")
    exprs: list[str] = []
    for para in re.split(r"\n[ \t]*\n", text.replace("\r\n", "\n")):
        fields: dict[str, str] = {}
        for m in re.finditer(r"^([A-Za-z-]+):[ \t]*(.*)$", para, re.MULTILINE):
            fields.setdefault(m.group(1).lower(), m.group(2))
        if "files" in fields or "format" in fields:
            lic = fields.get("license")
            if lic is None:
                if "files" in fields:
                    raise NotMachineReadable("Files stanza without a License field")
                continue
            e = _translate(lic)
            if e not in exprs:
                exprs.append(e)
    if not exprs:
        raise NotMachineReadable("no License field in any Files stanza")
    exprs.sort()
    if len(exprs) == 1:
        return exprs[0]
    return " AND ".join(f"({e})" if " OR " in e else e for e in exprs)
