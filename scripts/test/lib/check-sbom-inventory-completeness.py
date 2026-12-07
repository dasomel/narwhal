#!/usr/bin/env python3
"""Check release artifact coverage by the checked-in SBOM/license inputs (Narwhal#53)."""

import csv
import contextlib
import io
import json
import pathlib
import re
import shutil
import sys
import tempfile
from importlib.machinery import SourceFileLoader

ROOT = pathlib.Path(__file__).resolve().parents[3]
_VENDORED = SourceFileLoader("vendored_charts", str(ROOT / "scripts/airgap/lib/vendored_charts.py")).load_module()
POLICY_REL = pathlib.Path("configs/license-policy.json")


def load_unknown_review(root=ROOT):
    policy_path = root / POLICY_REL
    if policy_path.is_symlink() or not policy_path.is_file():
        raise ValueError(f"canonical license policy missing: {policy_path}")
    doc = json.loads(policy_path.read_text(encoding="utf-8"))
    exceptions = doc.get("review_exceptions")
    if not isinstance(exceptions, list):
        raise ValueError(f"{policy_path}: review_exceptions must be a list")
    out = {}
    for entry in exceptions:
        if not isinstance(entry, dict):
            raise ValueError(f"{policy_path}: review_exceptions entry must be an object")
        kind = str(entry.get("kind", "")).strip()
        artifact = str(entry.get("artifact", "")).strip()
        reason = str(entry.get("reason", "")).strip()
        reviewer = str(entry.get("reviewer", "")).strip()
        status = str(entry.get("status", "")).strip()
        if not (kind and artifact and reason and reviewer):
            raise ValueError(f"{policy_path}: incomplete review_exceptions entry for {kind}:{artifact}")
        if status != "approved":
            continue
        out[(kind, artifact)] = (reason, reviewer)
    return out


UNKNOWN_REVIEW = load_unknown_review(ROOT)


def image_key(ref):
    value = ref.split("@", 1)[0]
    tail = value.rsplit("/", 1)[-1]
    if ":" in tail:
        value = value.rsplit(":", 1)[0]
    return value


def load_images(root=ROOT):
    return {image_key(line.strip()) for line in (root / "scripts/airgap/images.txt").read_text().splitlines()
            if line.strip() and not line.lstrip().startswith("#")}


def load_license_inventory(root=ROOT):
    return {row[0].strip() for row in csv.reader(
        (line for line in (root / "scripts/airgap/lib/component-licenses.tsv").read_text().splitlines()
         if line.strip() and not line.lstrip().startswith("#")), delimiter="\t") if row}


def load_charts(root=ROOT):
    charts = set()
    # Read as text: GitOps templates contain Helm expressions and are not standalone YAML.
    for path in (root / "gitops").rglob("*.yaml"):
        text = path.read_text()
        for name, version in re.findall(
            r"^\s*chart:\s*([^\s]+).*?^\s*targetRevision:\s*[\"']?([^\s\"']+)", text, re.M | re.S
        ):
            if name.startswith("<") or version in {"HEAD", "<CHART_VERSION>"}:
                continue
            charts.add(f"{name}@{version}")
    # D14: vendored third-party charts and subcharts, through the one shared parser.
    charts.update(f"{name}@{version}" for name, version in _VENDORED.vendored_charts(root))
    return charts


def load_binaries(root=ROOT):
    rows = []
    for line in (root / "scripts/airgap/lib/binary-checksums.tsv").read_text().splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            rows.append(line.split("\t", 1)[0])
    return set(rows)


def evaluate(images, license_inventory, charts, binaries, unknown):
    failures = []
    chart_inventory = {key.removeprefix("helm/") for key in license_inventory if key.startswith("helm/")}
    classes = {
        "image": (images, license_inventory),
        "chart": (charts, chart_inventory),
        "binary": (binaries, set()),
    }
    for kind, (artifacts, inventory) in classes.items():
        if not artifacts:
            failures.append(f"{kind}: zero artifacts evaluated")
        for artifact in sorted(artifacts):
            if artifact in inventory:
                continue
            review = unknown.get((kind, artifact))
            if not review or not all(value.strip() for value in review):
                failures.append(f"{kind}: {artifact} is absent from inventory and approved review_exceptions")
        accepted_unknown = sum(1 for artifact in artifacts if artifact not in inventory and
                               (kind, artifact) in unknown and
                               all(value.strip() for value in unknown[(kind, artifact)]))
        covered = len(artifacts & inventory) + accepted_unknown
        print(f"{kind}: evaluated={len(artifacts)} covered={covered} inventory={len(artifacts & inventory)} unknown={accepted_unknown}")
    # D9 (narwhal#53): an approved exception for an artifact that is not in the evaluated
    # release set (or that now has a mapped license) approves nothing today and would
    # silently approve a future artifact that reuses the key. Cost: removing an artifact
    # means removing its exception in the same change; escape hatch: none needed.
    # D14: only kinds this gate evaluates can be judged stale here; deb `package` exceptions
    # are judged by the bundle gate (verify-sbom-evidence.py), which sees package components.
    for kind, artifact in sorted(unknown):
        if kind == "package":
            continue
        if kind not in classes:
            failures.append(f"{kind}: review_exception {artifact} has an unknown kind")
            continue
        artifacts, inventory = classes[kind]
        if artifact not in artifacts or artifact in inventory:
            failures.append(f"{kind}: review_exception {artifact} is stale (not an unmapped artifact of the release inventory)")
    return failures


def copy_loader_inputs(source, target):
    for relative in (
        "configs/license-policy.json",
        "scripts/airgap/images.txt",
        "scripts/airgap/lib/component-licenses.tsv",
        "scripts/airgap/lib/binary-checksums.tsv",
    ):
        destination = target / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source / relative, destination)
    for path in (source / "gitops").rglob("*.yaml"):
        destination = target / path.relative_to(source)
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, destination)


def main(root=ROOT, unknown=None, argv=None):
    try:
        loaded_unknown = load_unknown_review(root) if unknown is None else unknown
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    argv = sys.argv[1:] if argv is None else argv
    images = load_images(root)
    license_inventory = load_license_inventory(root)
    try:
        charts = load_charts(root)
    except (OSError, ValueError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    binaries = load_binaries(root)
    failures = evaluate(images, license_inventory, charts, binaries, loaded_unknown)
    if "--mutation-verify" in argv:
        cases = [
            evaluate(images, license_inventory - {next(iter(images & license_inventory))}, charts, binaries, loaded_unknown),
            evaluate(images, license_inventory - {"helm/kubelet-csr-approver@1.2.16"}, charts, binaries, loaded_unknown),
            evaluate(images, license_inventory, charts | {"mutation-unlisted@1.0.0"}, binaries, loaded_unknown),
            evaluate(images, license_inventory, charts, binaries,
                     {**loaded_unknown, ("binary", next(iter(binaries))): ("", "supply-chain")}),
            evaluate(images, license_inventory, charts, binaries,
                     {**loaded_unknown, ("chart", "mutation-stale@9.9.9"): ("reason", "supply-chain")}),
        ]
        if not all(cases):
            print("FAIL: mutation was not rejected", file=sys.stderr)
            return 1
        with tempfile.TemporaryDirectory(prefix="sbom-inventory-mutation-") as temp:
            test_root = pathlib.Path(temp)
            copy_loader_inputs(root, test_root)
            inventory_path = test_root / "scripts/airgap/lib/component-licenses.tsv"
            inventory_lines = inventory_path.read_text().splitlines()
            image_inventory_key = next(iter(images & license_inventory))
            inventory_path.write_text("\n".join(
                line for line in inventory_lines
                if not (line.strip() and not line.lstrip().startswith("#") and
                        next(iter(csv.reader([line], delimiter="\t")), [""])[0].strip() == image_inventory_key)
            ) + "\n")
            chart_mutation_root = test_root / "chart-mutation"
            copy_loader_inputs(root, chart_mutation_root)
            unlisted_chart = chart_mutation_root / "gitops/__mutation__/application.yaml"
            unlisted_chart.parent.mkdir(parents=True, exist_ok=True)
            unlisted_chart.write_text("spec:\n  source:\n    chart: mutation-unlisted\n    targetRevision: 1.0.0\n")
            unknown_mutation_root = test_root / "unknown-mutation"
            copy_loader_inputs(root, unknown_mutation_root)
            binary_key = next(iter(binaries))
            patched_unknown = {**loaded_unknown, ("binary", binary_key): ("", "supply-chain")}
            unapproved_policy_root = test_root / "unapproved-policy-mutation"
            copy_loader_inputs(root, unapproved_policy_root)
            pol_path = unapproved_policy_root / POLICY_REL
            pol_doc = json.loads(pol_path.read_text(encoding="utf-8"))
            pol_doc["review_exceptions"][0]["status"] = "pending"
            pol_path.write_text(json.dumps(pol_doc, indent=2) + "\n", encoding="utf-8")
            file_cases = (
                (test_root, loaded_unknown),
                (chart_mutation_root, loaded_unknown),
                (unknown_mutation_root, patched_unknown),
                (unapproved_policy_root, None),
            )
            for mutated_root, table in file_cases:
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    if main(mutated_root, table, []) == 0:
                        print("FAIL: loader-path mutation was not rejected", file=sys.stderr)
                        return 1
        print("PASS: in-memory and loader-path mutations rejected")
    if failures:
        print("FAIL: " + "; ".join(failures), file=sys.stderr)
        return 1
    print("PASS: release artifact inventory coverage")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
