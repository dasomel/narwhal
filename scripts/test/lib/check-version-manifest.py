#!/usr/bin/env python3
"""R488 (D-VERSION-MANIFEST, P0): versions/*.yaml hold the authoritative version of a component and list every
place the repo repeats it (sinks). This check runs scripts/versions/manifest.py over the real tree and requires
- every manifest to pass the schema (unknown keys, kind, name == file name, duplicate YAML keys, one sha256 per
  arch, no pending- placeholder, anchored sink patterns with at least one placeholder, existing sink paths),
- every sink to carry the authoritative value AND no line a sink pattern matches to carry any other value
  (a leftover old pin next to the new one fails),
- the cross-checks (platform Kubernetes default == kubernetes.yaml, minors == kubeadm-images.tsv),
- R488 to stay wired into regression-check-kakao.sh and versions/** to stay a high-risk path.
The sinks are only read here; R489 (check-version-manifest-gen.py) covers the VERSIONS.md tables generated from the manifests.
--mutation-verify proves each rule fires on an in-memory copy. Run from the repo root."""
import importlib.util
import re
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


def bump(s, delta):
    """Change the last digit run of s by delta (a.b.3 -> a.b.2)."""
    m = list(re.finditer(r"\d+", s))[-1]
    return s[:m.start()] + str(int(m.group()) + delta) + s[m.end():]


def stale(s):
    """A value that differs from s deterministically: decrement the last number, or raise it when it is 0."""
    return bump(s, -1 if int(re.findall(r"\d+", s)[-1]) > 0 else 1)


def flip(s):
    """s with its last hex character changed (a hash prefix that no longer matches)."""
    return s[:-1] + "0123456789abcdef"[("0123456789abcdef".index(s[-1]) + 1) % 16]


# (name, target, path, old, new, reason). target: "m" manifest text, "f" sink/wiring file text, "d" delete a manifest.
# Every anchor/old/new is built from the manifests' current values, so a version bump never touches this file.
def mutations(manifests):
    doc = {Path(p).stem: vm.parse(t) for p, t in manifests.items()}
    hv, hub, cc, cv = (doc[n]["version"] for n in ("helm", "hubble-cli", "cilium-cli", "csi-driver-nfs"))
    vv, kv = doc["valkey"]["version"], doc["kubernetes"]["version"]
    amd, arm = (doc["helm"]["files"][0]["sha256"][a] for a in ("amd64", "arm64"))
    vdig = doc["valkey"]["images"][0]["digest"]
    kd = doc["platform"]["kubernetes"]["default"]
    minors = doc["platform"]["kubernetes"]["supportedMinors"]
    minor = vm.minor_of(kd)
    imgs = {i["ref"].split("/")[-1].split(":")[0]: i for i in doc["kubernetes"]["minors"][minor]["images"]}
    etcd_ref, etcd_tag = imgs["etcd"]["ref"], imgs["etcd"]["ref"].rsplit(":", 1)[1]
    pause_tag = imgs["pause"]["ref"].rsplit(":", 1)[1]
    etcd_core, etcd_rev = etcd_tag.rsplit("-", 1)
    helm_pin = 'HELM_VERSION="${HELM_VERSION:-' + hv + '}"'
    helm_pin_stale = helm_pin.replace(hv, stale(hv))
    helm_match = "match: '^HELM_VERSION=\"\\$\\{HELM_VERSION:-{version}\\}\"$'"
    keep = "docker.io/valkey/valkey:" + vv + "\t"
    return [
        ("helm default in 07-save-binaries only", "f", SH07, helm_pin, helm_pin_stale, f"stale value '{stale(hv)}'"),
        ("manifest version raised, sinks not", "m", HELM, f"version: {hv}\n", f"version: {bump(hv, 1)}\n", "expected >= 1"),
        ("old pin line beside the new one", "f", SH07, helm_pin + "\n", helm_pin + "\n" + helm_pin_stale + "\n", f"stale value '{stale(hv)}'"),
        ("sink line turned into a comment", "f", SH07, helm_pin, f"# {hv}", "expected >= 1"),
        ("lint.yml HELM_SHA256 one char", "f", ".github/workflows/lint.yml", f"HELM_SHA256: {amd[:8]}", f"HELM_SHA256: {flip(amd[:8])}", "stale value"),
        ("hubble-cli default only", "f", "scripts/cluster/03-cni-install.sh", f'HUBBLE_CLI_VERSION:-{hub}}}"', f'HUBBLE_CLI_VERSION:-{stale(hub)}}}"', f"stale value '{stale(hub)}'"),
        ("valkey digest in the portal manifest", "f", "gitops/charts/narwhal-platform/templates/narwhal-portal-k8s.yaml", f"valkey:{vv}@{vdig[:11]}", f"valkey:{vv}@{flip(vdig[:11])}", "stale value"),
        ("Vagrantfile K8S_PATCH_VERSION", "f", "Vagrantfile", f'K8S_PATCH_VERSION = "{kv}"', f'K8S_PATCH_VERSION = "{stale(kv)}"', f"stale value '{stale(kv)}'"),
        ("compat matrix pinned csi-driver-nfs", "f", "docs/common/compatibility-matrix.json", f'"csi-driver-nfs": "{cv}"', f'"csi-driver-nfs": "{stale(cv)}"', f"is '{stale(cv)}'"),
        ("unknown manifest key", "m", HELM, "kind: binary\n", "kind: binary\nsinkz: []\n", "unknown key"),
        ("name differs from file name", "m", HELM, "name: helm\n", "name: helm2\n", "must equal the file name"),
        ("arm64 sha256 missing", "m", HELM, f"      arm64: {arm}\n", "", "exactly one value per arch"),
        ("pending- sha256 placeholder", "m", HELM, arm, "pending-helm-arm64", "pending-"),
        ("constant sink pattern", "m", HELM, helm_match, helm_match.replace("{version}", hv), "constant pattern"),
        ("sink path does not exist", "m", HELM, "path: scripts/airgap/07-save-binaries.sh", "path: scripts/airgap/07-save-binaries-gone.sh", "does not exist"),
        ("R488 wiring removed", "f", REG, "python3 scripts/test/lib/check-version-manifest.py --mutation-verify", ":", "R488 in"),
        ("duplicate YAML key", "m", HELM, "kind: binary\n", "kind: binary\nkind: binary\n", "duplicate key"),
        ("unknown placeholder", "m", HELM, "{version_nov}", "{version_nv}", "does not resolve"),
        ("sink pattern not anchored", "m", HELM, "match: '^HELM_VERSION=", "match: 'HELM_VERSION=", "anchored"),
        ("second valkey row with another tag", "f", "scripts/airgap/lib/image-digests.tsv", keep,
         "docker.io/valkey/valkey:" + stale(vv) + "\tsha256:" + "0" * 64 + "\t2026-12-01T00:00:00Z\tmanifest-pin\n" + keep, "stale value"),
        ("risk policy lacks versions/**", "f", RISK, '"pattern": "versions/**"', '"pattern": "version/**"', "high risk"),
        ("cilium-cli VERSIONS.md only", "f", "VERSIONS.md", f"| Cilium CLI | {cc} |", f"| Cilium CLI | {stale(cc)} |", "expected >= 1"),
        ("csi-driver-nfs manual chart source only", "f", "scripts/airgap/lib/manual-chart-sources.tsv", f"charts\t{cv}", f"charts\t{stale(cv)}", f"stale value '{stale(cv)}'"),
        ("kubernetes minors key unquoted", "m", KUBE, f'  "{minor}":', f"  {minor}:", "quoted"),
        ("kubeadm-images.tsv etcd row drift", "f", "scripts/airgap/lib/kubeadm-images.tsv", f"{minor}\t{etcd_ref}", f"{minor}\tregistry.k8s.io/etcd:{bump(etcd_core, 1)}-{etcd_rev}", "rows"),
        ("kubeadm digest line drift", "f", "scripts/airgap/lib/kubeadm-images.tsv", f"pause:{pause_tag}={imgs['pause']['digest'][:15]}", f"pause:{pause_tag}={flip(imgs['pause']['digest'][:15])}", "digest line lacks"),
        ("default minor patch != version", "m", KUBE, f"patch: {doc['kubernetes']['minors'][minor]['patch']}", f"patch: {stale(doc['kubernetes']['minors'][minor]['patch'])}", "for the default minor"),
        (f"platform supportedMinors lacks {minors[-1]}", "m", PLATFORM, "[" + ", ".join(f'"{m}"' for m in minors) + "]", "[" + ", ".join(f'"{m}"' for m in minors[:-1]) + "]", "supportedMinors"),
        ("valkey manifest deleted", "d", "versions/valkey.yaml", "", "", "versions/valkey.yaml is missing"),
        ("platform default != kubernetes.yaml", "m", PLATFORM, f'default: "{kd}"', f'default: "{stale(kd)}"', "!= versions/kubernetes.yaml"),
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
        muts = mutations(manifests)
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
