#!/usr/bin/env python3
"""R475 (#994): kubeadm-managed image tags (pause, etcd, coredns) have one source and every copy agrees.

D-994-KUBEADM-TAGS: scripts/airgap/lib/kubeadm-images.tsv is the only place the airgap generator gets
these tags. The pinned Kubernetes minor (Vagrantfile) must have exactly one pause, etcd and coredns row;
images.txt and image-digests.tsv must carry each as the SAME FULL TAG (a 3.10 vs 3.10.1 or 3.5.21-0 vs
3.6.6-0 difference is exactly the drift this exists for); 06-configure-mirrors.sh and
tests/chaos/stress-target.yaml may only reference the table's pause tag; the generator must not carry a
literal of its own. The generator is also RUN once on the real tree and its kubeadm lines compared
(mutations use the static checks, since a mutated tree is not on disk).

Tag SETS, not containment: in images.txt and in the generator's real output, pause and coredns carry
exactly the table tag and etcd carries exactly {table etcd, the apisix-etcd pin read from
gitops/charts/narwhal-platform/templates/apisix-infra.yaml}; a stray `pause:3.10` from a gitops manifest or
a hidden `${VAR}/etcd:<old>` in the generator therefore fails. Mutations that need the generator's real
behaviour run it on a temp copy of scripts/, gitops/ and the Vagrantfile with the mutated files overlaid.

Not covered here: PAUSE_IMAGE in 02-containerd.sh (R469 compares it to images.txt, which this check
pins to the table), the kube-* tags (derived from K8S_PATCH_VERSION), and
scripts/test/lib/check-compliance-scan-coverage.py, which still carries its own coredns literal
(out of scope for #994, follow-up). Whether the table equals what the kubeadm binary
reports for that minor is a network fact: it is checked when the table is bumped (`kubeadm config images
list --kubernetes-version v<patch>`), not here.

Limit: the table is trusted as the statement of "what kubeadm uses"; this check proves agreement, not
upstream truth.
"""

import argparse
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from hang_timeout import HANG_TIMEOUT

ROOT = Path(__file__).resolve().parents[3]
TABLE = "scripts/airgap/lib/kubeadm-images.tsv"
GENERATOR = "scripts/airgap/01-generate-image-list.sh"
IMAGES = "scripts/airgap/images.txt"
DIGESTS = "scripts/airgap/lib/image-digests.tsv"
MIRRORS = "scripts/airgap/06-configure-mirrors.sh"
LOADER = "scripts/airgap/05-load-images.sh"
APISIX = "gitops/charts/narwhal-platform/templates/apisix-infra.yaml"  # the real source of the apisix-etcd pin
CHAOS = "tests/chaos/stress-target.yaml"
VAGRANT = "Vagrantfile"
FILES = (TABLE, GENERATOR, IMAGES, DIGESTS, MIRRORS, LOADER, CHAOS, VAGRANT, APISIX)
TREE_DIRS = ("scripts", "gitops")  # what the generator reads besides the Vagrantfile; copied for a runnable overlay
REPOS = {"pause": "registry.k8s.io/pause", "etcd": "registry.k8s.io/etcd", "coredns": "registry.k8s.io/coredns/coredns"}
LITERAL = re.compile(r"registry\.k8s\.io/(?:pause|etcd|coredns/coredns):")


def code_lines(text):
    return [l for l in text.splitlines() if l.strip() and not l.lstrip().startswith("#")]


def pinned_minor(vagrant, errors):
    minor = re.search(r'(?m)^K8S_VERSION\s*=\s*"([^"]+)"', vagrant)
    patch = re.search(r'(?m)^K8S_PATCH_VERSION\s*=\s*"([^"]+)"', vagrant)
    if not minor or not patch:
        errors.append(f"{VAGRANT}: K8S_VERSION and K8S_PATCH_VERSION must each be assigned a quoted literal")
        return None
    if patch.group(1).rsplit(".", 1)[0] != minor.group(1):
        errors.append(f"{VAGRANT}: K8S_PATCH_VERSION {patch.group(1)} is not in K8S_VERSION {minor.group(1)}")
        return None
    return minor.group(1)


def table_refs(table, minor, errors):
    """{name: full ref} for the pinned minor; exactly one row per name."""
    rows = [l.split("\t") for l in code_lines(table)]
    if any(len(r) != 2 for r in rows):
        errors.append(f"{TABLE}: every row must be minor<TAB>image_ref")
        return {}
    refs = {}
    for name, repo in REPOS.items():
        found = [r[1] for r in rows if r[0] == minor and r[1].startswith(repo + ":")]
        if len(found) != 1:
            errors.append(f"{TABLE}: Kubernetes {minor} needs exactly one {name} row ({repo}:<tag>); got {found}")
        else:
            refs[name] = found[0]
    return refs


def apisix_etcd(files, errors):
    refs = sorted(set(re.findall(r"registry\.k8s\.io/etcd:[A-Za-z0-9._-]+", files[APISIX])))
    if len(refs) != 1:
        errors.append(f"{APISIX} must carry exactly one registry.k8s.io/etcd ref (the apisix-etcd pin); got {refs}")
        return None
    return refs[0]


def tag_set(lines, repo):
    return {l for l in lines if l.startswith(repo + ":")}


def set_errors(where, lines, refs, apisix):
    """pause/coredns: exactly the table tag. etcd: exactly {table etcd, apisix-etcd pin}."""
    errors = []
    for name, repo in REPOS.items():
        want = {refs[name]} | ({apisix} if name == "etcd" else set())
        got = tag_set(lines, repo)
        if got != want:
            errors.append(f"{where} {name} tags {sorted(got)} must be exactly {sorted(want)}")
    return errors


def evaluate(files):
    errors = []
    minor = pinned_minor(files[VAGRANT], errors)
    apisix = apisix_etcd(files, errors)
    if minor is None:
        return errors
    refs = table_refs(files[TABLE], minor, errors)
    if len(refs) != len(REPOS) or apisix is None:
        return errors
    images = [l.strip() for l in code_lines(files[IMAGES])]
    digest_refs = {l.split("\t")[0] for l in code_lines(files[DIGESTS])}
    errors += set_errors(IMAGES, images, refs, apisix)
    for name, ref in refs.items():
        if ref not in digest_refs:
            errors.append(f"{DIGESTS} lacks {name} {ref} from {TABLE} (full tag)")
    for path in (MIRRORS, LOADER, CHAOS):  # raw text: the pause examples in comments count too
        pauses = sorted(set(re.findall(r"registry\.k8s\.io/pause:[A-Za-z0-9._-]+", files[path])))
        if pauses != [refs["pause"]]:
            errors.append(f"{path} pause refs {pauses} must be exactly {refs['pause']} from {TABLE}")
    gen = "\n".join(code_lines(files[GENERATOR]))
    if LITERAL.search(gen):
        errors.append(f"{GENERATOR} must not carry a pause/etcd/coredns literal; read it from {TABLE}")
    if not re.search(r"(?m)^kubeadm_rows=\$\(.*lib/kubeadm-images\.tsv\" \| awk .*-v minor=\"\$\{K8S_VER%\.\*\}\"", gen):
        errors.append(f"{GENERATOR} must read lib/kubeadm-images.tsv for the minor of K8S_VER")
    if re.search(r"(?m)^K8S_VER=.*\|\|\s*echo", gen):
        errors.append(f"{GENERATOR} must not default K8S_VER to a stale fallback (D-994-NO-FALLBACK)")
    return errors


def generate(root, files, add):
    """Run the real generator (static mode, offline) on a temp copy of root with `files`/`add` overlaid."""
    with tempfile.TemporaryDirectory() as tmp:
        tree = Path(tmp) / "tree"
        tree.mkdir()
        for d in TREE_DIRS:
            shutil.copytree(root / d, tree / d, symlinks=True, ignore=shutil.ignore_patterns("node_modules"))
        shutil.copy(root / VAGRANT, tree / VAGRANT)
        for path, text in {**files, **add}.items():
            (tree / path).parent.mkdir(parents=True, exist_ok=True)
            with open(tree / path, "w", newline="") as fh:
                fh.write(text)
        out = Path(tmp) / "images.txt"
        try:
            proc = subprocess.run(["bash", str(tree / GENERATOR), str(out)], capture_output=True, text=True,
                                  timeout=HANG_TIMEOUT, cwd=str(tree))
        except subprocess.TimeoutExpired:
            return None, f"{GENERATOR} still running after {HANG_TIMEOUT:g}s (hang guard; static generation must stay offline)"
        if proc.returncode != 0:
            return None, f"{GENERATOR} exited {proc.returncode}: {proc.stderr.strip()[-300:]}"
        with open(out, newline="") as fh:
            return fh.read().splitlines(), None


def generator_errors(root, files, add=None):
    lines, err = generate(root, files, add or {})
    if err:
        return [err]
    errors = []
    apisix = apisix_etcd(files, errors)
    minor = pinned_minor(files[VAGRANT], errors)
    refs = table_refs(files[TABLE], minor, errors) if minor else {}
    if errors or len(refs) != len(REPOS):
        return errors
    return set_errors("generator output", [l.strip("\n") for l in lines], refs, apisix)


def mutation_verify(root, files):
    base = evaluate(files) + generator_errors(root, files)
    if base:
        raise ValueError(f"real tree must be clean before mutation: {base}")
    cases = []

    def case(label, edits, expect, run=False, add=None):
        mutated = dict(files)
        for path, old, new in edits:
            if mutated[path].count(old) != 1:
                raise ValueError(f"mutation anchor must match exactly once ({mutated[path].count(old)}x): {label}")
            mutated[path] = mutated[path].replace(old, new, 1)
        cases.append((label, mutated, expect, run, add or {}))

    one = lambda path, old, new: [(path, old, new)]
    case("table etcd drifts to the generator's old tag", one(TABLE, "1.38\tregistry.k8s.io/etcd:3.7.3-0", "1.38\tregistry.k8s.io/etcd:3.5.21-0"), f"{IMAGES} etcd tags")
    case("table coredns drifts", one(TABLE, "1.38\tregistry.k8s.io/coredns/coredns:v1.15.0", "1.38\tregistry.k8s.io/coredns/coredns:v1.12.0"), f"{IMAGES} coredns tags")
    case("table pause drifts to a shorter tag", one(TABLE, "1.38\tregistry.k8s.io/pause:3.10.2", "1.38\tregistry.k8s.io/pause:3.10"), f"{IMAGES} pause tags")
    case("table pause row duplicated", one(TABLE, "1.38\tregistry.k8s.io/etcd:", "1.38\tregistry.k8s.io/pause:3.10\n1.38\tregistry.k8s.io/etcd:"), "needs exactly one pause row")
    case("table row for the pinned minor missing", one(TABLE, "1.38\tregistry.k8s.io/coredns", "1.34\tregistry.k8s.io/coredns"), "needs exactly one coredns row")
    case("table row malformed", one(TABLE, "1.38\tregistry.k8s.io/pause", "1.38 registry.k8s.io/pause"), "must be minor<TAB>image_ref")
    case("images.txt etcd (kubeadm) removed", one(IMAGES, "registry.k8s.io/etcd:3.7.3-0\n", ""), f"{IMAGES} etcd tags")
    case("images.txt extra etcd tag", one(IMAGES, "registry.k8s.io/etcd:3.7.3-0\n", "registry.k8s.io/etcd:3.5.21-0\nregistry.k8s.io/etcd:3.7.3-0\n"), f"{IMAGES} etcd tags")
    case("images.txt apisix etcd pin dropped", one(IMAGES, "registry.k8s.io/etcd:3.5.37-0\n", ""), f"{IMAGES} etcd tags")
    case("apisix etcd pin bumped, images.txt stale", one(APISIX, "etcd:3.5.37-0", "etcd:3.5.38-0"), f"{IMAGES} etcd tags")
    case("apisix etcd source carries two refs", one(APISIX, "image: registry.k8s.io/etcd:3.5.37-0", "image: registry.k8s.io/etcd:3.5.37-0\n          # registry.k8s.io/etcd:3.5.30-0"), "must carry exactly one registry.k8s.io/etcd ref")
    case("images.txt coredns old tag", one(IMAGES, "coredns/coredns:v1.15.0", "coredns/coredns:v1.12.0"), f"{IMAGES} coredns tags")
    case("images.txt second pause tag", one(IMAGES, "registry.k8s.io/pause:3.10.2\n", "registry.k8s.io/pause:3.10.2\nregistry.k8s.io/pause:3.10\n"), f"{IMAGES} pause tags")
    case("digest table etcd differs", one(DIGESTS, "registry.k8s.io/etcd:3.7.3-0\t", "registry.k8s.io/etcd:3.6.5-0\t"), f"{DIGESTS} lacks etcd")
    case("digest table pause differs", one(DIGESTS, "registry.k8s.io/pause:3.10.2\t", "registry.k8s.io/pause:3.10.0\t"), f"{DIGESTS} lacks pause")
    case("mirror hint pause 3.10 (the #994 drift)", one(MIRRORS, "crictl pull registry.k8s.io/pause:3.10.2", "crictl pull registry.k8s.io/pause:3.10"), f"{MIRRORS} pause refs")
    case("loader example comment pause 3.10", one(LOADER, "Example: registry.k8s.io/pause:3.10.2", "Example: registry.k8s.io/pause:3.10"), f"{LOADER} pause refs")
    case("chaos target pause 3.10 (the #994 drift)", one(CHAOS, "pause:3.10.2", "pause:3.10"), f"{CHAOS} pause refs")
    case("generator carries its own etcd literal", one(GENERATOR, 'echo "${kubeadm_rows}" >> "${tmp}"', 'echo "${kubeadm_rows}" >> "${tmp}"\necho registry.k8s.io/etcd:3.5.21-0 >> "${tmp}"'), "must not carry a pause/etcd/coredns literal")
    case("generator stops reading the table", one(GENERATOR, 'tr -d \'\\r\' < "${SCRIPT_DIR}/lib/kubeadm-images.tsv"', 'tr -d \'\\r\' < "${SCRIPT_DIR}/lib/other.tsv"'), "must read lib/kubeadm-images.tsv")
    case("generator ignores the minor", one(GENERATOR, '-v minor="${K8S_VER%.*}"', '-v minor="1.35"'), "must read lib/kubeadm-images.tsv")
    case("generator K8S_VER fallback reintroduced", one(GENERATOR, "/\\1/' || true)", "/\\1/' || echo \"1.35.4\")"), "must not default K8S_VER")
    case("patch version leaves the K8S_VERSION minor", one(VAGRANT, 'K8S_PATCH_VERSION = "1.38.0"', 'K8S_PATCH_VERSION = "1.35.9"'), "is not in K8S_VERSION")
    case("minor and patch bumped together without a table row", [(VAGRANT, 'K8S_VERSION = "1.38"', 'K8S_VERSION = "1.39"'), (VAGRANT, 'K8S_PATCH_VERSION = "1.38.0"', 'K8S_PATCH_VERSION = "1.39.0"')], "Kubernetes 1.39 needs exactly one pause row", run=True)
    # generator behaviour (real run on an overlaid temp tree)
    case("gitops manifest introduces pause:3.10", [], "generator output pause tags", run=True,
         add={"gitops/resources/zz-994-mutation.yaml": "containers:\n  - name: p\n    image: registry.k8s.io/pause:3.10\n"})
    case("generator hides etcd:3.5.21-0 behind a variable", one(GENERATOR, 'echo "${kubeadm_rows}" >> "${tmp}"', 'echo "${kubeadm_rows}" >> "${tmp}"\nK8S_REG=registry.k8s.io\necho "${K8S_REG}/etcd:3.5.21-0" >> "${tmp}"'), "generator output etcd tags", run=True)
    case("generator table lacks its coredns row", one(TABLE, "1.38\tregistry.k8s.io/coredns/coredns:v1.15.0\n", ""), "needs exactly one coredns/coredns row in", run=True)
    case("generator table duplicates an etcd row", one(TABLE, "1.38\tregistry.k8s.io/etcd:3.7.3-0\n", "1.38\tregistry.k8s.io/etcd:3.7.3-0\n1.38\tregistry.k8s.io/etcd:3.5.21-0\n"), "needs exactly one etcd row in", run=True)
    case("generator table has an extra name", one(TABLE, "1.38\tregistry.k8s.io/etcd:3.7.3-0\n", "1.38\tregistry.k8s.io/etcd:3.7.3-0\n1.38\tregistry.k8s.io/pause-extra:1\n"), "exactly the pause, etcd and coredns rows", run=True)
    case("generator table row space-separated", one(TABLE, "1.38\tregistry.k8s.io/pause", "1.38 registry.k8s.io/pause"), "malformed row", run=True)
    case("generator table row has three columns", one(TABLE, "1.38\tregistry.k8s.io/pause:3.10.2\n", "1.38\tregistry.k8s.io/pause:3.10.2\textra\n"), "malformed row", run=True)
    crlf = files[TABLE].replace("\n", "\r\n")
    case("CRLF table with the \\r strip removed", [(TABLE, files[TABLE], crlf), (GENERATOR, "tr -d '\\r' < ", "cat < ")], "generator output pause tags", run=True)
    case("Vagrantfile K8S_PATCH_VERSION missing (commented out)", one(VAGRANT, 'K8S_PATCH_VERSION = "1.38.0"', '#K8S_PATCH_VERSION = "1.38.0"'), "cannot read a quoted X.Y.Z K8S_PATCH_VERSION", run=True)

    for label, mutated, expect, run, add in cases:
        errors = evaluate(mutated)
        if run:
            errors += generator_errors(root, mutated, add)
        if not any(expect in e for e in errors):
            raise AssertionError(f"mutation survived or wrong reason: {label} (expected {expect!r}, got {errors})")
    print(f"PASS --mutation-verify rejected all {len(cases)} R475 mutations with the expected reason")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mutation-verify", action="store_true")
    parser.add_argument("--root", default=str(ROOT))
    args = parser.parse_args()
    root = Path(args.root)
    try:
        files = {p: (root / p).read_text() for p in FILES}
        errors = evaluate(files) + generator_errors(root, files)
        for err in errors:
            print(f"FAIL {err}", file=sys.stderr)
        if errors:
            return 1
        print("PASS kubeadm pause/etcd/coredns tags agree across table, generator run (exact tag sets), images.txt, digests, mirror hint, loader example and chaos target")
        if args.mutation_verify:
            mutation_verify(root, files)
    except (AssertionError, OSError, ValueError) as exc:
        print(f"FAIL {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
