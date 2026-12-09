"""Check that every GitOps resource has an exact ArgoCD Application owner."""

import argparse
import re
import shutil
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
RESOURCES = ROOT / "gitops/resources"
TEMPLATES = ROOT / "gitops/charts/narwhal-apps/templates"

# Resources delivered by owning Applications with chart, generated, or multi-resource
# sources rather than per-file directory.include.
EXCLUSIONS = {
    "alertmanager-config.yaml": "prometheus-stack renders config from chart values",
    "gitea-db.yaml": "gitea Application installs the database bootstrap Job",
    "harbor-db.yaml": "harbor Application installs the database bootstrap Job",
    "metallb-config.yaml": "metallb Application installs address pools and advertisements",
    "narwhal-db.yaml": "14-gitops-bootstrap.sh kubectl-applies the CNPG cluster and services (no Application owns it)",
    "narwhal-portal-policy.yaml": "narwhal-platform renders the portal policy",
}


def owned_resources(template_dir):
    names = set()
    for template in template_dir.glob("*.yaml"):
        # D11: plain includes are valid YAML too; cost: two scalar forms.
        # Escape hatch: use a YAML parser if include values become structured.
        match = re.search(r"^\s*include:[ \t]*(?:[\"']([^\"'\n]+)[\"']|([^\s\"'\n][^\n]*?))[ \t]*$",
                          template.read_text(), re.MULTILINE)
        if match:
            names.update(Path(name.strip()).name for name in (match.group(1) or match.group(2)).split(","))
    return names


def uncovered(template_dir):
    owned = owned_resources(template_dir)
    return [path.name for path in sorted(RESOURCES.glob("*.yaml"))
            if path.name not in owned and path.name not in EXCLUSIONS]


def excluded_backups(resources_dir, exclusions):
    # D-983-BACKUP-OWNER: an exclusion reason is prose and cannot be verified, which hid a never-applied
    # ScheduledBackup for 10 months (#983). Backup kinds must have a real Application include; escape
    # hatch: apply the schedule from a script and delete the manifest (07-cnpg.sh narwhal-db-backup).
    # Line-anchored with optional indent and trailing comment so `kind: ScheduledBackup  # x` and items
    # inside `kind: List` do not slip past.
    pattern = re.compile(r"^\s*(?:-\s+)?kind:\s*[\"']?(?:ScheduledBackup|Backup)[\"']?\s*(?:#.*)?$", re.MULTILINE)
    return [name for name in sorted(exclusions)
            if (resources_dir / name).is_file() and pattern.search((resources_dir / name).read_text())]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mutation-verify", action="store_true")
    args = parser.parse_args()
    actual = {path.name for path in RESOURCES.glob("*.yaml")}
    stale = sorted(set(EXCLUSIONS) - actual)
    if stale:
        raise SystemExit(f"stale documented exclusions: {', '.join(stale)}")
    missing = uncovered(TEMPLATES)
    if missing:
        raise SystemExit(f"resources lack an Application owner: {', '.join(missing)}")
    backups = excluded_backups(RESOURCES, EXCLUSIONS)
    if backups:
        raise SystemExit(f"backup-kind resources are excluded from Application ownership: {', '.join(backups)}")
    if args.mutation_verify:
        with tempfile.TemporaryDirectory() as tmp:
            copied = Path(tmp) / "templates"
            shutil.copytree(TEMPLATES, copied)
            probe = copied / "scalar-forms.yaml"
            for scalar in ('plain.yaml', '"double.yaml"', "'single.yaml'"):
                probe.write_text("directory:\n  include: " + scalar + "\n")
                assert scalar.strip("\"'") in owned_resources(copied)
            probe.unlink()
            (copied / "ambient-kubelet-probes-ccnp.yaml").unlink()
            if "ambient-kubelet-probes-ccnp.yaml" not in uncovered(copied):
                raise SystemExit("removing the probe Application was not detected")
            (copied / "dev-namespace.yaml").unlink()
            if "dev-namespace.yaml" not in uncovered(copied):
                raise SystemExit("removing the dev Application was not detected")
            probe_dir = Path(tmp) / "resources"
            probe_dir.mkdir()
            (probe_dir / "sched.yaml").write_text("apiVersion: postgresql.cnpg.io/v1\nkind: ScheduledBackup\n")
            (probe_dir / "other.yaml").write_text("kind: ConfigMap\n")
            if excluded_backups(probe_dir, {"sched.yaml": "x", "other.yaml": "y"}) != ["sched.yaml"]:
                raise SystemExit("an excluded ScheduledBackup manifest was not detected")
            (probe_dir / "commented.yaml").write_text("kind: ScheduledBackup  # not applied\n")
            (probe_dir / "listed.yaml").write_text("apiVersion: v1\nkind: List\nitems:\n  - apiVersion: postgresql.cnpg.io/v1\n    kind: ScheduledBackup\n")
            if excluded_backups(probe_dir, {"commented.yaml": "x"}) != ["commented.yaml"]:
                raise SystemExit("a ScheduledBackup with a trailing comment was not detected")
            if excluded_backups(probe_dir, {"listed.yaml": "x"}) != ["listed.yaml"]:
                raise SystemExit("a ScheduledBackup inside a kind: List was not detected")
            if excluded_backups(probe_dir, {"other.yaml": "y"}):
                raise SystemExit("a non-backup exclusion was flagged")
            (copied / "grafana-datasources.yaml").unlink()
            if "grafana-datasources.yaml" not in uncovered(copied):
                raise SystemExit("removing the grafana-datasources Application was not detected")
    print("PASS: every GitOps resource has an Application owner; mutation detected")


if __name__ == "__main__":
    main()
