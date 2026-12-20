#!/usr/bin/env python3
"""R498: the human-written compliance accept-reason texts agree with the kubeadm/control-plane pins.

Why: the portal accept reasons say things like "kubeadm 1.36.8 runs etcd (registry.k8s.io/etcd:3.6.8-0,
... measured 2026-12-14) as UID 0". They are measurements of the pinned control plane, but nothing tied them
to the pin, so they stayed at 1.36.8 after the cluster moved to 1.38.0 (twice; lessons-log 2026-12-20).

D-ACCEPT-PIN-SCOPE: only the explicit current-claim locations in CLAIM_SOURCES are scanned, never a
  repo-wide grep. lessons-log, traces, CHANGELOGs and the history paragraphs of compliance-hardening.md
  legitimately cite old versions ("kubeadm 1.35", "etcd:3.6.6-0") and are out of scope by construction.
  Cost: a new current-claim location needs a CLAIM_SOURCES row. Escape: none; the claim-count floors
  fail when a selector silently stops matching.
D-ACCEPT-PIN-DERIVE: the authoritative pins are the Vagrantfile K8S_PATCH_VERSION and, for that minor, the
  etcd and coredns rows of scripts/airgap/lib/kubeadm-images.tsv (R475 ties that table to the rest of the
  bundle). A claim is `kubeadm|Kubernetes X.Y[.Z]` (X.Y = minor), `registry.k8s.io/etcd:<tag>` or
  `etcd X.Y.Z-N`, and `registry.k8s.io/coredns/coredns:<tag>`; each must equal the pin.
D-ACCEPT-PIN-PAIR: a reason lives twice in i18n.ts (ko and en). The two must carry the same claim set and
  the same measurement dates, else one language is stale.
D-ACCEPT-PIN-DATE: a reason that cites an image tag (etcd/coredns) is a measurement of that image and must
  carry a YYYY-MM-DD date; a kubeadm-version-only reason needs none (it states a fact of the pin, not of a
  measurement). A rule with a version claim in its owner needs a well-formed reviewedAt.
D-ACCEPT-PIN-TIE: bumping the K8s patch/minor or the table makes every claim fail with a message telling
  the bumper to re-measure; the check proves agreement, not that the measurement was redone.

Not covered: whether a claim is still TRUE on the live cluster (that is the re-measurement), the other
claims in the texts (capabilities, UIDs), and non-control-plane versions (chart versions have their own
checks).
"""

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
VAGRANT = "Vagrantfile"
TABLE = "scripts/airgap/lib/kubeadm-images.tsv"
I18N = "portal/src/lib/i18n.ts"
RULES = "portal/src/data/compliance-acceptance-rules.json"
DOC = "docs/common/compliance-hardening.md"
FILES = (VAGRANT, TABLE, I18N, RULES, DOC)

# D-ACCEPT-PIN-SCOPE: (file, selector, floor). Floors are the claim counts found when this check was written
# minus a little slack for edits; they exist so a refactor cannot silently turn the check into a no-op.
CLAIM_SOURCES = (
    (I18N, 'every `"compliance.acceptedReason.*": "..."` line, ko block and en block', 10),
    (RULES, "every `owner` string of every rule list", 60),
    (DOC, "markdown table rows (`|`) plus the `Root runtime acceptance` and `kube-system/ReplicaSet/coredns` bullets", 8),
)
FLOORS = {src: floor for src, _sel, floor in CLAIM_SOURCES}

KUBE = re.compile(r"(?:[Kk]ubeadm|Kubernetes) `?v?(\d+\.\d+(?:\.\d+)?)")
ETCD = re.compile(r"registry\.k8s\.io/etcd:([0-9][0-9A-Za-z._-]*)|\betcd (\d+\.\d+\.\d+-\d+)")
COREDNS = re.compile(r"registry\.k8s\.io/coredns/coredns:([0-9A-Za-z][0-9A-Za-z._-]*)")
DATE = re.compile(r"\b20\d\d-\d\d-\d\d\b")
KEYLINE = re.compile(r'^\s*"(compliance\.acceptedReason\.[A-Za-z0-9_]+)":\s*"(.*)",?\s*$')
RETEST = (
    "These texts are measurements of the pinned control plane: re-measure them read-only on the cluster, update "
    "the version and the date in portal/src/lib/i18n.ts (ko AND en), the rule owners in "
    "portal/src/data/compliance-acceptance-rules.json and the tables in docs/common/compliance-hardening.md, "
    "then re-run R498 (a Kubernetes bump to 1.39 or an etcd/coredns tag change in kubeadm-images.tsv needs exactly this)"
)


def clean(tag):
    return tag.rstrip(".-,")


def extract(text):
    """Sorted unique (kind, value) claims in one reason text."""
    found = {("kubeadm", m.group(1)) for m in KUBE.finditer(text)}
    found |= {("etcd", clean(m.group(1) or m.group(2))) for m in ETCD.finditer(text)}
    found |= {("coredns", clean(m.group(1))) for m in COREDNS.finditer(text)}
    return sorted(found)


def derive_pins(files, errors):
    minor = re.search(r'(?m)^K8S_VERSION\s*=\s*"([^"]+)"', files[VAGRANT])
    patch = re.search(r'(?m)^K8S_PATCH_VERSION\s*=\s*"([^"]+)"', files[VAGRANT])
    if not minor or not patch or not patch.group(1).startswith(minor.group(1) + "."):
        errors.append(f"{VAGRANT}: K8S_VERSION and K8S_PATCH_VERSION must be quoted literals in the same minor")
        return None
    rows = [l.split("\t") for l in files[TABLE].splitlines() if l.strip() and not l.startswith("#")]
    pins = {"kubeadm": patch.group(1), "minor": minor.group(1)}
    for kind, repo in (("etcd", "registry.k8s.io/etcd:"), ("coredns", "registry.k8s.io/coredns/coredns:")):
        tags = [r[1][len(repo):] for r in rows if len(r) == 2 and r[0] == minor.group(1) and r[1].startswith(repo)]
        if len(tags) != 1:
            errors.append(f"{TABLE}: Kubernetes {minor.group(1)} needs exactly one {repo}<tag> row to tie the accept reasons to; got {tags}")
            return None
        pins[kind] = tags[0]
    return pins


def claim_errors(where, claims, pins):
    errors = []
    for kind, value in claims:
        if kind == "kubeadm":
            want = pins["kubeadm"] if value.count(".") == 2 else pins["minor"]
            label = f"kubeadm/Kubernetes {value}"
        else:
            want, label = pins[kind], f"{kind} {value}"
        if value != want:
            errors.append(f"{where} claims {label} but the pin is {want}")
    return errors


def i18n_reasons(text):
    """{key: {'ko': text, 'en': text}} from the two dictionary blocks."""
    split = text.find("export const en")
    if split < 0:
        return None
    reasons = {}
    for lang, block in (("ko", text[:split]), ("en", text[split:])):
        for line in block.splitlines():
            m = KEYLINE.match(line)
            if m:
                reasons.setdefault(m.group(1), {})[lang] = m.group(2)
    return reasons


def check_i18n(files, pins, errors):
    reasons = i18n_reasons(files[I18N])
    if reasons is None:
        errors.append(f"{I18N}: `export const en` marker not found, cannot split ko/en")
        return 0
    total = 0
    for key, langs in sorted(reasons.items()):
        per = {lang: extract(langs.get(lang, "")) for lang in ("ko", "en")}
        dates = {lang: sorted(set(DATE.findall(langs.get(lang, "")))) for lang in ("ko", "en")}
        if per["ko"] != per["en"]:
            errors.append(f"{I18N} {key}: ko and en disagree on version claims (ko {per['ko']} vs en {per['en']})")
        if per["ko"] and dates["ko"] != dates["en"]:
            errors.append(f"{I18N} {key}: ko and en disagree on measurement dates (ko {dates['ko']} vs en {dates['en']})")
        for lang in ("ko", "en"):
            total += len(per[lang])
            errors += claim_errors(f"{I18N} {key} ({lang})", per[lang], pins)
            if any(k in ("etcd", "coredns") for k, _ in per[lang]) and not dates[lang]:
                errors.append(f"{I18N} {key} ({lang}): cites an image tag but has no YYYY-MM-DD measurement date")
    return total


def check_rules(files, pins, errors):
    try:
        data = json.loads(files[RULES])
    except ValueError as exc:
        errors.append(f"{RULES}: not valid JSON ({exc})")
        return 0
    total = 0
    for section, rows in data.items():
        if not isinstance(rows, list):
            continue
        for row in rows:
            owner = row.get("owner", "") if isinstance(row, dict) else ""
            claims = extract(owner)
            total += len(claims)
            errors += claim_errors(f"{RULES} {row.get('id')} owner", claims, pins)
            if claims and not DATE.fullmatch(str(row.get("reviewedAt", ""))):
                errors.append(f"{RULES} {row.get('id')}: owner cites a version but reviewedAt is not YYYY-MM-DD")
    return total


BULLETS = ("- **Root runtime acceptance", "- **`kube-system/ReplicaSet/coredns`")


def check_doc(files, pins, errors):
    total = 0
    for n, line in enumerate(files[DOC].splitlines(), 1):
        if not (line.startswith("|") or line.lstrip().startswith(BULLETS)):
            continue
        claims = extract(line)
        total += len(claims)
        errors += claim_errors(f"{DOC}:{n}", claims, pins)
        if any(k in ("etcd", "coredns") for k, _ in claims) and not DATE.search(line):
            errors.append(f"{DOC}:{n}: cites an image tag but has no YYYY-MM-DD measurement date")
    return total


def evaluate(files):
    """(errors, {source: claim count})."""
    errors = []
    pins = derive_pins(files, errors)
    if not pins:
        return errors, {}
    counts = {I18N: check_i18n(files, pins, errors), RULES: check_rules(files, pins, errors), DOC: check_doc(files, pins, errors)}
    for src, count in counts.items():
        if count < FLOORS[src]:
            errors.append(f"{src}: found {count} version claims, floor is {FLOORS[src]}; the claim selector in CLAIM_SOURCES no longer matches the file")
    return errors, counts


def mutation_verify(files):
    errors, _ = evaluate(files)
    if errors:
        raise ValueError(f"real tree must be clean before mutation: {errors}")
    cases = []

    def case(label, edits, expect):
        mutated = dict(files)
        for path, old, new, count in edits:
            have = mutated[path].count(old)
            if have == 0 or (count == 1 and have != 1):
                raise ValueError(f"mutation anchor missing or ambiguous ({have}x): {label}")
            mutated[path] = mutated[path].replace(old, new, -1 if count == -1 else 1)
        cases.append((label, mutated, expect))

    one = lambda path, old, new: (path, old, new, 1)
    ALL = lambda path, old, new: (path, old, new, -1)
    FIRST = lambda path, old, new: (path, old, new, 2)  # the anchor repeats (75 owners share it); mutate the first
    kubeadm_en = "kubeadm 1.38.0 creates ClusterRoleBinding"
    etcd_en = "registry.k8s.io/etcd:3.7.3-0, no file capability in the image layers, measured 2026-12-19"
    cdns_en = "registry.k8s.io/coredns/coredns:v1.15.0 runs as the image's nonroot user"
    case("a) i18n kubeadm version drifts (en)", [one(I18N, kubeadm_en, "kubeadm 1.36.8 creates ClusterRoleBinding")], "claims kubeadm/Kubernetes 1.36.8 but the pin is 1.38.0")
    case("b) i18n etcd tag drifts (en)", [one(I18N, etcd_en, etcd_en.replace("3.7.3-0", "3.6.8-0"))], "claims etcd 3.6.8-0 but the pin is 3.7.3-0")
    case("c) i18n coredns tag drifts (en)", [one(I18N, cdns_en, cdns_en.replace("v1.15.0", "v1.14.2"))], "claims coredns v1.14.2 but the pin is v1.15.0")
    case("d) one rule owner drifts", [FIRST(RULES, "Kubernetes 1.38.0 (scripts/common/03-k8s-install.sh)", "Kubernetes 1.36.8 (scripts/common/03-k8s-install.sh)")], "owner claims kubeadm/Kubernetes 1.36.8 but the pin is 1.38.0")
    case("d2) compliance-hardening.md row drifts", [one(DOC, "Kubeadm 1.38.0 runs etcd (", "Kubeadm 1.36.8 runs etcd (")], "claims kubeadm/Kubernetes 1.36.8 but the pin is 1.38.0")
    case("d3) compliance-hardening.md etcd tag drifts", [one(DOC, "registry.k8s.io/etcd:3.7.3-0, no file", "registry.k8s.io/etcd:3.6.8-0, no file")], "claims etcd 3.6.8-0 but the pin is 3.7.3-0")
    case("e) ko/en disagree (only en moved)", [one(I18N, kubeadm_en, "kubeadm 1.37.4 creates ClusterRoleBinding")], "ko and en disagree on version claims")
    case("e2) ko/en measurement dates disagree", [one(I18N, etcd_en, etcd_en.replace("2026-12-19", "2026-12-14"))], "ko and en disagree on measurement dates")
    case("f) etcd measurement date deleted (ko and en)", [one(I18N, ", 2026-12-19 이미지 레이어에", ", 이미지 레이어에"), one(I18N, "measured 2026-12-19) as UID/GID 0", "measured) as UID/GID 0")], "cites an image tag but has no YYYY-MM-DD measurement date")
    case("f2) md coredns row loses its date", [ALL(DOC, "xattr measured 2026-12-19)", "xattr measured)")], "cites an image tag but has no YYYY-MM-DD measurement date")
    case("f3) rule owner version without reviewedAt date", [one(RULES, 'Kubernetes 1.38.0 / kubeadm (scripts/cluster/02-init-cluster.sh)",\n      "reviewedAt": "2026-11-28"', 'Kubernetes 1.38.0 / kubeadm (scripts/cluster/02-init-cluster.sh)",\n      "reviewedAt": ""')], "reviewedAt is not YYYY-MM-DD")
    case("g) Vagrantfile patch bumped, texts untouched", [one(VAGRANT, 'K8S_PATCH_VERSION = "1.38.0"', 'K8S_PATCH_VERSION = "1.38.1"')], "claims kubeadm/Kubernetes 1.38.0 but the pin is 1.38.1")
    case("g2) table etcd tag bumped, texts untouched", [one(TABLE, "1.38\tregistry.k8s.io/etcd:3.7.3-0", "1.38\tregistry.k8s.io/etcd:3.7.4-0")], "claims etcd 3.7.3-0 but the pin is 3.7.4-0")
    case("g3) table coredns tag bumped, texts untouched", [one(TABLE, "1.38\tregistry.k8s.io/coredns/coredns:v1.15.0", "1.38\tregistry.k8s.io/coredns/coredns:v1.15.1")], "claims coredns v1.15.0 but the pin is v1.15.1")
    case("g4) minor bumped without table rows", [one(VAGRANT, 'K8S_VERSION = "1.38"', 'K8S_VERSION = "1.39"'), one(VAGRANT, 'K8S_PATCH_VERSION = "1.38.0"', 'K8S_PATCH_VERSION = "1.39.0"')], "Kubernetes 1.39 needs exactly one registry.k8s.io/etcd:<tag> row")
    case("g5) Vagrantfile pin unreadable", [one(VAGRANT, 'K8S_PATCH_VERSION = "1.38.0"', '#K8S_PATCH_VERSION = "1.38.0"')], "K8S_VERSION and K8S_PATCH_VERSION must be quoted literals")
    case("h) i18n claim selector stops matching", [ALL(I18N, '"compliance.acceptedReason.', '"compliance.acceptedReasonX.')], f"{I18N}: found 0 version claims")
    case("h2) rule owners renamed away", [ALL(RULES, '"owner":', '"ownerX":')], f"{RULES}: found 0 version claims")
    case("h3) md claim table rows lose their pipes", [ALL(DOC, "\n| kube-system |", "\nkube-system |"), ALL(DOC, "\n| ClusterRoleBinding/kubeadm:", "\nClusterRoleBinding/kubeadm:")], f"{DOC}: found")
    case("h4) i18n en marker gone", [one(I18N, "export const en:", "export const xx:")], "marker not found")

    for label, mutated, expect in cases:
        found, _ = evaluate(mutated)
        if not any(expect in e for e in found):
            raise AssertionError(f"mutation survived or wrong reason: {label} (expected {expect!r}, got {found})")
    print(f"PASS --mutation-verify rejected all {len(cases)} R498 mutations with the expected reason")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mutation-verify", action="store_true")
    parser.add_argument("--root", default=str(ROOT))
    args = parser.parse_args()
    root = Path(args.root)
    try:
        files = {p: (root / p).read_text() for p in FILES}
        errors, counts = evaluate(files)
        for err in errors:
            print(f"FAIL {err}", file=sys.stderr)
        if errors:
            print(f"FAIL {len(errors)} accept-reason pin problem(s). {RETEST}", file=sys.stderr)
            return 1
        print(f"PASS accept-reason version claims agree with the kubeadm pins ({counts[I18N]} i18n ko+en, {counts[RULES]} rule owners, {counts[DOC]} compliance-hardening.md claims)")
        if args.mutation_verify:
            mutation_verify(files)
    except (AssertionError, OSError, ValueError) as exc:
        print(f"FAIL {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
