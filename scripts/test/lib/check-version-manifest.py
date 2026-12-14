#!/usr/bin/env python3
"""R488 (D-VERSION-MANIFEST, P0): versions/*.yaml hold the authoritative version of a component and list every
place the repo repeats it (sinks). This check runs scripts/versions/manifest.py over the real tree and requires
- every manifest to pass the schema (unknown keys, kind, name == file name, duplicate YAML keys, one sha256 per
  arch, no pending- placeholder, anchored sink patterns with at least one placeholder, existing sink paths),
- every sink to carry the authoritative value AND no line a sink pattern matches to carry any other value
  (a leftover old pin next to the new one fails),
- the cross-checks (platform Kubernetes default == kubernetes.yaml, minors == kubeadm-images.tsv),
- R488 to stay wired into regression-check-kakao.sh and versions/** to stay a high-risk path.
P0 reads only: nothing is generated from the manifests (R489/R492 are reserved for P2).
--mutation-verify proves each rule fires on an in-memory copy. Run from the repo root."""
import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("version_manifest", ROOT / "scripts/versions/manifest.py")
vm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vm)

EXTRA = ["scripts/test/regression-check-kakao.sh", ".agents/evals/risk-policy.json", "AGENTS.md"]
REG = "scripts/test/regression-check-kakao.sh"
RISK = ".agents/evals/risk-policy.json"
HELM = "versions/helm.yaml"
PLATFORM = "versions/platform.yaml"
KUBE = "versions/kubernetes.yaml"
SH07 = "scripts/airgap/07-save-binaries.sh"
HELM_PIN = 'HELM_VERSION="${HELM_VERSION:-v4.3.3}"'
VALKEY_DIGEST = "valkey:9.2.2-alpine@sha256:ae04"


def wiring_errors(files):
    errs = []
    reg = files.get(REG, "")
    lines = reg.splitlines()
    idx = [i for i, ln in enumerate(lines) if ln.lstrip().startswith("check R488 ")]
    if len(idx) != 1:
        errs.append(f"R488 must be registered exactly once in {REG}, found {len(idx)}")
    elif "scripts/test/lib/check-version-manifest.py --mutation-verify" not in lines[idx[0] + 1]:
        errs.append(f"R488 in {REG} must run check-version-manifest.py --mutation-verify on the next line")
    if '"pattern": "versions/**"' not in files.get(RISK, ""):
        errs.append(f"{RISK} must classify versions/** as high risk (a manifest edit needs a trace)")
    if "docs/common/version-manifest.md" not in files.get("AGENTS.md", ""):
        errs.append("AGENTS.md must link docs/common/version-manifest.md under Load on demand")
    return errs


def all_errors(manifests, files):
    return vm.run_checks(manifests, files) + wiring_errors(files)


# (name, target, path, old, new, reason). target: "m" manifest text, "f" sink/wiring file text, "d" delete a manifest.
def mutations():
    return [
        ("helm default in 07-save-binaries only", "f", SH07, HELM_PIN, HELM_PIN.replace("v4.3.3", "v4.3.2"), "stale value 'v4.3.2'"),
        ("manifest version raised, sinks not", "m", HELM, "version: v4.3.3\n", "version: v4.3.4\n", "expected >= 1"),
        ("old pin line beside the new one", "f", SH07, HELM_PIN + "\n", HELM_PIN + "\n" + HELM_PIN.replace("v4.3.3", "v4.3.2") + "\n", "stale value 'v4.3.2'"),
        ("sink line turned into a comment", "f", SH07, HELM_PIN, "# v4.3.3", "expected >= 1"),
        ("lint.yml HELM_SHA256 one char", "f", ".github/workflows/lint.yml", "HELM_SHA256: 6cdf79e6", "HELM_SHA256: 7cdf79e6", "stale value"),
        ("hubble-cli default only", "f", "scripts/cluster/03-cni-install.sh", 'HUBBLE_CLI_VERSION:-v1.20.5}"', 'HUBBLE_CLI_VERSION:-v1.20.4}"', "stale value 'v1.20.4'"),
        ("valkey digest in the portal manifest", "f", "gitops/charts/narwhal-platform/templates/narwhal-portal-k8s.yaml", VALKEY_DIGEST, "valkey:9.2.2-alpine@sha256:be04", "stale value"),
        ("Vagrantfile K8S_PATCH_VERSION", "f", "Vagrantfile", 'K8S_PATCH_VERSION = "1.36.8"', 'K8S_PATCH_VERSION = "1.36.7"', "stale value '1.36.7'"),
        ("compat matrix pinned csi-driver-nfs", "f", "docs/common/compatibility-matrix.json", '"csi-driver-nfs": "4.13.6"', '"csi-driver-nfs": "4.13.5"', "is '4.13.5'"),
        ("unknown manifest key", "m", HELM, "kind: binary\n", "kind: binary\nsinkz: []\n", "unknown key"),
        ("name differs from file name", "m", HELM, "name: helm\n", "name: helm2\n", "must equal the file name"),
        ("arm64 sha256 missing", "m", HELM, "      arm64: 4df87b2eb63600185b960efb3eb16524e4cc50a0165555943639fae4ca462637\n", "", "exactly one value per arch"),
        ("pending- sha256 placeholder", "m", HELM, "4df87b2eb63600185b960efb3eb16524e4cc50a0165555943639fae4ca462637", "pending-helm-arm64", "pending-"),
        ("constant sink pattern", "m", HELM, "match: '^HELM_VERSION=\"\\$\\{HELM_VERSION:-{version}\\}\"$'", "match: '^HELM_VERSION=\"\\$\\{HELM_VERSION:-v4.3.3\\}\"$'", "constant pattern"),
        ("sink path does not exist", "m", HELM, "path: scripts/airgap/07-save-binaries.sh", "path: scripts/airgap/07-save-binaries-gone.sh", "does not exist"),
        ("R488 wiring removed", "f", REG, "python3 scripts/test/lib/check-version-manifest.py --mutation-verify", ":", "R488 in"),
        ("duplicate YAML key", "m", HELM, "kind: binary\n", "kind: binary\nkind: binary\n", "duplicate key"),
        ("unknown placeholder", "m", HELM, "{version_nov}", "{version_nv}", "does not resolve"),
        ("sink pattern not anchored", "m", HELM, "match: '^HELM_VERSION=", "match: 'HELM_VERSION=", "anchored"),
        ("second valkey row with another tag", "f", "scripts/airgap/lib/image-digests.tsv", "docker.io/valkey/valkey:9.2.2-alpine\t",
         "docker.io/valkey/valkey:9.2.1-alpine\tsha256:" + "0" * 64 + "\t2026-12-01T00:00:00Z\tmanifest-pin\ndocker.io/valkey/valkey:9.2.2-alpine\t", "stale value"),
        ("risk policy lacks versions/**", "f", RISK, '"pattern": "versions/**"', '"pattern": "version/**"', "high risk"),
        ("cilium-cli VERSIONS.md only", "f", "VERSIONS.md", "| Cilium CLI | v0.20.3 |", "| Cilium CLI | v0.20.4 |", "expected >= 1"),
        ("csi-driver-nfs manual chart source only", "f", "scripts/airgap/lib/manual-chart-sources.tsv", "charts\t4.13.6", "charts\t4.13.5", "stale value '4.13.5'"),
        ("kubernetes minors key unquoted", "m", KUBE, '  "1.36":', "  1.36:", "quoted"),
        ("kubeadm-images.tsv etcd row drift", "f", "scripts/airgap/lib/kubeadm-images.tsv", "1.36\tregistry.k8s.io/etcd:3.6.8-0", "1.36\tregistry.k8s.io/etcd:3.6.9-0", "rows"),
        ("kubeadm digest line drift", "f", "scripts/airgap/lib/kubeadm-images.tsv", "pause:3.10.2=sha256:f548e0e8", "pause:3.10.2=sha256:f548e0e9", "digest line lacks"),
        ("default minor patch != version", "m", KUBE, "patch: v1.36.8", "patch: v1.36.7", "for the default minor"),
        ("platform supportedMinors lacks 1.37", "m", PLATFORM, '["1.35", "1.36", "1.37"]', '["1.35", "1.36"]', "supportedMinors"),
        ("valkey manifest deleted", "d", "versions/valkey.yaml", "", "", "versions/valkey.yaml is missing"),
        ("platform default != kubernetes.yaml", "m", PLATFORM, 'default: "1.36.8"', 'default: "1.36.7"', "!= versions/kubernetes.yaml"),
        ("docs page unlinked from AGENTS.md", "f", "AGENTS.md", "docs/common/version-manifest.md", "docs/common/version-manifests.md", "AGENTS.md must link"),
    ]


def main():
    manifests = vm.load_manifests(ROOT)
    files = vm.load_files(manifests, ROOT)
    files.update({p: (ROOT / p).read_text() for p in EXTRA})
    errs = all_errors(manifests, files)
    if errs:
        print("\n".join(f"ERROR: {e}" for e in errs))
        return 1
    if "--mutation-verify" in sys.argv:
        muts = mutations()
        for name, target, path, old, new, reason in muts:
            texts = manifests if target in ("m", "d") else files
            if old not in texts.get(path, ""):
                print(f"FAIL: mutation anchor missing: {name} ({path})")
                return 1
            m2, f2 = dict(manifests), dict(files)
            tgt = f2 if target == "f" else m2
            if target == "d":
                del tgt[path]
            else:
                tgt[path] = texts[path].replace(old, new, 1)
            got = all_errors(m2, f2)
            if not any(reason in e for e in got):
                print(f"FAIL: mutation not rejected for '{reason}': {name} -> {got[:3]}")
                return 1
        print(f"mutations: {len(muts)} rejected")
    print(f"PASS: R488 version manifest ({len(manifests)} manifests; every sink carries the authoritative value and no leftover old pin)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
