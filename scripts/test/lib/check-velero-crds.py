#!/usr/bin/env python3
"""R486 (D-VELERO-CRDS): the Velero CRDs shipped by the repo must match the Velero server image tag.

Chart 12.2.6 bundles the 1.18 CRD schema while the server runs v1.19.0. The 1.18 DownloadRequest enum rejects
the Failed phase a 1.19 server writes, and PodVolumeRestore spec.restoreType is required from 1.19. So the
CRDs come from gitops/resources/velero-crds.yaml (Application velero-crds; applied by 08-4 on a fresh install)
and the velero chart renders with skipCrds. This check fails when:
  - the server tag in velero.yaml, 08-4-storage.sh, 07-save-binaries.sh and the pinned CRD rows disagree;
  - a pinned CRD row is not an upstream `vmware-tanzu/velero/<tag>/config/crd/...` URL or has a bad digest;
  - a document of the committed CRD file does not hash to its pinned sha256 (the file is byte for byte upstream);
  - the schema probes of the 1.19 breaking points fail (DownloadRequest Failed phase, PVR restoreType);
  - a CRD lacks the Argo CD annotation argocd.argoproj.io/sync-options: Prune=false,Delete=false (#1056; defense in
    depth next to prune false + no finalizer; the generator adds that one line after upstream, so it is stripped before hashing);
  - a CustomResourceDefinition is carried by any other file under gitops/resources (lint.yml runs kubeconform with
    -skip CustomResourceDefinition, so a new CRD file would go unvalidated; #1056);
  - ownership wiring breaks: skipCrds / --skip-crds, CRD apply before helm, velero-crds Application (wave before
    velero, no prune, no finalizer, server-side apply), upgrade-waves registration.
--mutation-verify re-runs the check on broken copies.
"""
import hashlib
import re
import sys
from pathlib import Path

import yaml

FILES = {
    "tsv": "scripts/airgap/lib/binary-checksums.tsv",
    "crds": "gitops/resources/velero-crds.yaml",
    "velero": "gitops/charts/narwhal-apps/templates/velero.yaml",
    "crdapp": "gitops/charts/narwhal-apps/templates/velero-crds.yaml",
    "script": "scripts/cluster/08-4-storage.sh",
    "save": "scripts/airgap/07-save-binaries.sh",
    "refresh": "scripts/airgap/lib/refresh-binary-checksums.sh",
    "waves": "docs/common/upgrade-waves.json",
    "policy": "configs/license-policy.json",
}
EXPECTED = {"backuprepositories", "backups", "backupstoragelocations", "datadownloads", "datauploads",
            "deletebackuprequests", "downloadrequests", "podvolumebackups", "podvolumerestores", "restores",
            "schedules", "serverstatusrequests", "volumesnapshotlocations"}
PROTECT = "    argocd.argoproj.io/sync-options: Prune=false,Delete=false\n"
PROTECT_VALUE = "Prune=false,Delete=false"
SHA = re.compile(r"^[0-9a-f]{64}$")


def rows(tsv):
    return [line.split("\t") for line in tsv.splitlines() if line.startswith("velero-crd-")]


def chunks(text):
    """Documents of the generated file, each re-prefixed with the `---` the split removed."""
    return ["---\n" + part for part in re.split(r"(?m)^---\n", text)[1:]]


def resource_crd_files(resources):
    """Files under gitops/resources (path -> text) that hold a CustomResourceDefinition document, plus parse errors."""
    found, errors = [], []
    for path, text in sorted(resources.items()):
        try:
            docs = list(yaml.safe_load_all(text))
        except yaml.YAMLError as exc:
            errors.append(f"{path}: invalid YAML: {exc}")
            continue
        if any(isinstance(d, dict) and d.get("kind") == "CustomResourceDefinition" for d in docs):
            found.append(path)
    return found, errors


def prop(crd, *path):
    node = crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]
    for key in path:
        node = node[key] if key in node else node["properties"][key]
    return node


def check(src):
    errors = []
    tag = re.search(r"^\s+tag: (v\d+\.\d+\.\d+)$", src["velero"], re.M)
    tag = tag.group(1) if tag else None
    if not tag:
        return ["velero.yaml: image.tag not found"]
    script_tag = re.search(r"^image:\n  tag: (\S+)$", src["script"], re.M)
    if not script_tag or script_tag.group(1) != tag:
        errors.append(f"08-4-storage.sh image tag {script_tag and script_tag.group(1)} != velero.yaml {tag}")
    for key in ("save", "refresh"):
        m = re.search(r'^VELERO_VERSION="\$\{VELERO_VERSION:-(\S+?)\}"', src[key], re.M)
        if not m or m.group(1) != tag:
            errors.append(f"{FILES[key]}: VELERO_VERSION default {m and m.group(1)} != image tag {tag}")
    pinned = rows(src["tsv"])
    names = {r[0] for r in pinned}
    if names != {f"velero-crd-{p}.yaml" for p in EXPECTED}:
        errors.append(f"binary-checksums.tsv: velero-crd rows {sorted(names)} != the 13 upstream CRDs")
    for name, arch, version, sha, url in (r + [""] * (5 - len(r)) for r in pinned):
        if version != tag:
            errors.append(f"binary-checksums.tsv: {name} pins {version}, image tag is {tag}")
        if not SHA.match(sha):
            errors.append(f"binary-checksums.tsv: {name} sha256 is not 64 hex")
        if not re.match(rf"^https://raw\.githubusercontent\.com/vmware-tanzu/velero/{re.escape(tag)}/config/crd/(v1|v2alpha1)/bases/velero\.io_", url):
            errors.append(f"binary-checksums.tsv: {name} url is not upstream velero {tag} config/crd: {url}")
    for name in names:
        if f'"artifact": "{name}"' not in src["policy"]:
            errors.append(f"license-policy.json: no review exception for {name}")
    parts = chunks(src["crds"])
    digests = sorted(hashlib.sha256(p.replace(PROTECT, "", 1).encode()).hexdigest() for p in parts)
    if digests != sorted(r[3] for r in pinned):
        errors.append("velero-crds.yaml: documents do not hash to the sha256 pinned in binary-checksums.tsv")
    try:
        docs = [yaml.safe_load(p) for p in parts]
    except yaml.YAMLError as exc:
        return errors + [f"velero-crds.yaml: invalid YAML: {exc}"]
    for doc in docs:
        annotations = ((doc or {}).get("metadata") or {}).get("annotations") or {}
        if annotations.get("argocd.argoproj.io/sync-options") != PROTECT_VALUE:
            errors.append(f"velero-crds.yaml: CRD {(doc or {}).get('metadata', {}).get('name')} lacks annotation argocd.argoproj.io/sync-options: {PROTECT_VALUE}")
    crd_files, parse_errors = resource_crd_files(src["resources"])
    errors += parse_errors
    for path in crd_files:
        if path != "velero-crds.yaml":
            errors.append(f"gitops/resources/{path}: carries a CustomResourceDefinition but lint.yml kubeconform skips CRDs (only velero-crds.yaml may)")
    if "velero-crds.yaml" not in crd_files:
        errors.append("gitops/resources/velero-crds.yaml: no CustomResourceDefinition found")
    by_plural = {d["spec"]["names"]["plural"]: d for d in docs if d and d.get("kind") == "CustomResourceDefinition"}
    if set(by_plural) != EXPECTED:
        errors.append(f"velero-crds.yaml: CRD set {sorted(by_plural)} != expected 13")
    else:
        try:
            if "Failed" not in prop(by_plural["downloadrequests"], "status", "phase")["enum"]:
                errors.append("velero-crds.yaml: DownloadRequest status.phase enum lacks Failed (1.18 schema)")
            if "restoreType" not in by_plural["podvolumerestores"]["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["required"]:
                errors.append("velero-crds.yaml: PodVolumeRestore spec.restoreType is not required (1.18 schema)")
            for crd, field in (("restores", "existingVolumeDataPolicy"), ("podvolumebackups", "parentSnapshot")):
                prop(by_plural[crd], "spec", field)
        except (KeyError, TypeError) as exc:
            errors.append(f"velero-crds.yaml: 1.19 schema probe failed: {exc!r}")
    app = yaml.safe_load(re.sub(r"\{\{[^}]*\}\}", "x", src["crdapp"]))
    meta, spec = app["metadata"], app["spec"]
    velero = yaml.safe_load(src["velero"])
    if meta.get("finalizers"):
        errors.append("velero-crds Application has a finalizer: deleting it would delete the CRDs and every Backup")
    sync = spec["syncPolicy"]
    if sync["automated"].get("prune") is not False:
        errors.append("velero-crds Application must set automated.prune false")
    if "ServerSideApply=true" not in sync.get("syncOptions", []):
        errors.append("velero-crds Application must use ServerSideApply")
    if spec["source"]["directory"]["include"] != "velero-crds.yaml":
        errors.append("velero-crds Application must include only velero-crds.yaml")
    if int(meta["annotations"]["argocd.argoproj.io/sync-wave"]) >= int(velero["metadata"]["annotations"]["argocd.argoproj.io/sync-wave"]):
        errors.append("velero-crds sync-wave must be lower than the velero Application's")
    helm = velero["spec"]["source"]["helm"]
    if helm.get("skipCrds") is not True:
        errors.append("velero.yaml: helm.skipCrds must be true (the chart's 1.18 CRDs would overwrite the 1.19 ones)")
    if helm["valuesObject"].get("upgradeCRDs") is not False:
        errors.append("velero.yaml: upgradeCRDs must stay false")
    script = src["script"]
    apply_at = script.find("kubectl apply --server-side --force-conflicts -f /home/vagrant/configs/gitops/resources/velero-crds.yaml")
    helm_at = script.find("helm upgrade --install velero")
    if apply_at < 0 or helm_at < 0 or apply_at > helm_at:
        errors.append("08-4-storage.sh: velero-crds.yaml must be applied server-side before the velero helm install")
    helm_cmd = script[helm_at:script.find("-f /tmp/velero-values.yaml", helm_at)] if helm_at >= 0 else ""
    if "--skip-crds" not in helm_cmd:
        errors.append("08-4-storage.sh: velero helm install must pass --skip-crds")
    if '"velero-crds"' not in src["waves"]:
        errors.append("upgrade-waves.json: velero-crds is not registered")
    return errors


def mutations(src):
    def edit(key, old, new, count=1):
        assert old in src[key], (key, old)
        return {**src, key: src[key].replace(old, new, count)}

    tag = "v1.19.0"
    APPLY = "kubectl apply --server-side --force-conflicts -f /home/vagrant/configs/gitops/resources/velero-crds.yaml"
    crd_dr = src["crds"].replace("- Failed\n", "", 1)
    crd_doc = "---\napiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata:\n  name: x.example.io\n"
    other = sorted(k for k in src["resources"] if k != "velero-crds.yaml")[0]
    return {
        "a CRD document hides in another resources file": {**src, "resources": {**src["resources"], other: src["resources"][other] + crd_doc}},
        "a new CRD file under a subdirectory": {**src, "resources": {**src["resources"], "sub/new-crd.yml": crd_doc}},
        "a resources file is invalid YAML": {**src, "resources": {**src["resources"], "bad.yaml": "a: [\n"}},
        "protect annotation removed from one CRD": {**src, "crds": src["crds"].replace(PROTECT, "", 1)},
        "protect annotation lacks Delete=false": {**src, "crds": src["crds"].replace(PROTECT, PROTECT.replace(",Delete=false", ""), 1)},
        "protect annotation lacks Prune=false": {**src, "crds": src["crds"].replace(PROTECT, PROTECT.replace("Prune=false,", ""), 1)},
        "velero.yaml image tag bumped alone": edit("velero", f"tag: {tag}", "tag: v1.19.1"),
        "08-4 image tag bumped alone": edit("script", f"  tag: {tag}", "  tag: v1.19.1"),
        "07-save-binaries default drifts": edit("save", f":-{tag}}}", ":-v1.18.2}"),
        "refresh script default drifts": edit("refresh", f":-{tag}}}", ":-v1.18.2}"),
        "tsv version drifts": edit("tsv", f"velero-crd-backups.yaml\t-\t{tag}", "velero-crd-backups.yaml\t-\tv1.18.2"),
        "tsv sha corrupted": edit("tsv", "f304f18540d3776bd0909e24050dfd8289b5dde8a386d9ba4e99cbe59b39ce6b", "0" * 64),
        "tsv url points at another tag": edit("tsv", f"velero/{tag}/config/crd/v1/bases/velero.io_backups.yaml", "velero/v1.18.2/config/crd/v1/bases/velero.io_backups.yaml"),
        "tsv row removed": {**src, "tsv": "\n".join(l for l in src["tsv"].splitlines() if not l.startswith("velero-crd-schedules")) + "\n"},
        "license exception removed": edit("policy", '"artifact": "velero-crd-restores.yaml"', '"artifact": "x"'),
        "committed CRD file edited (1.18 enum)": {**src, "crds": crd_dr},
        "committed CRD file replaced by chart 1.18 copy": {**src, "crds": src["crds"].replace("restoreType\n", "", 1)},
        "committed CRD document dropped": {**src, "crds": src["crds"][:src["crds"].rindex("---\n")]},
        "skipCrds removed": edit("velero", "      skipCrds: true\n", ""),
        "skipCrds false": edit("velero", "skipCrds: true", "skipCrds: false"),
        "upgradeCRDs enabled": edit("velero", "upgradeCRDs: false", "upgradeCRDs: true"),
        "--skip-crds removed from 08-4": edit("script", "    --skip-crds \\\n", ""),
        "CRD apply removed": edit("script", "kubectl apply --server-side --force-conflicts -f /home/vagrant/configs/gitops/resources/velero-crds.yaml", "echo skipped"),
        "CRD apply moved after helm": {**src, "script": src["script"].replace(APPLY, "echo x", 1) + APPLY + "\n"},
        "CRD apply client-side": edit("script", "kubectl apply --server-side --force-conflicts -f /home/vagrant/configs/gitops/resources/velero-crds.yaml", "kubectl apply -f /home/vagrant/configs/gitops/resources/velero-crds.yaml"),
        "Application prunes": edit("crdapp", "prune: false", "prune: true"),
        "Application gets a finalizer": edit("crdapp", "spec:\n  project", "  finalizers:\n    - resources-finalizer.argocd.argoproj.io\nspec:\n  project"),
        "Application loses server-side apply": edit("crdapp", "      - ServerSideApply=true\n", "      - CreateNamespace=true\n"),
        "Application wave after velero": edit("crdapp", 'sync-wave: "0"', 'sync-wave: "2"'),
        "Application includes everything": edit("crdapp", 'include: "velero-crds.yaml"', 'include: "*.yaml"'),
        "waves registration removed": edit("waves", '"velero-crds"', '"velero-crds-x"'),
    }


def main():
    root = Path(__file__).resolve().parents[3]
    src = {key: (root / path).read_text() for key, path in FILES.items()}
    base = root / "gitops/resources"
    src["resources"] = {str(p.relative_to(base)): p.read_text() for p in sorted(base.rglob("*")) if p.suffix in (".yaml", ".yml")}
    errors = check(src)
    if errors:
        print("\n".join(errors))
        return 1
    if "--mutation-verify" in sys.argv:
        broken = mutations(src)
        for name, mutated in broken.items():
            if not check(mutated):
                print(f"FAIL: mutation not rejected: {name}")
                return 1
        print(f"PASS: {len(broken)} mutations rejected")
    print("velero CRDs match the pinned server tag and ownership wiring ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
