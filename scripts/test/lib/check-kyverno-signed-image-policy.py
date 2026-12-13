#!/usr/bin/env python3
"""Assert Kyverno has a valid verify-image-signatures policy configured for supply chain verification (narwhal#35).

Validates that gitops/resources/kyverno-policies.yaml contains a policies.kyverno.io/v1
ImageValidatingPolicy named 'verify-image-signatures' (the CEL successor of the legacy
`verifyImages` ClusterPolicy, D-KYV-CEL) that configures a Cosign public-key attestor, SBOM
attestation predicate validation, and tag-compatible Audit scope (narwhal#683).
"""
import sys
from pathlib import Path
import yaml

DEFAULT_PATH = Path("gitops/resources/kyverno-policies.yaml")
KEY_PATH = Path(__file__).resolve().parents[3] / "scripts/airgap/keys/cosign.pub"


def load_policies(path: Path) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return [doc for doc in yaml.safe_load_all(f) if isinstance(doc, dict)]


def main() -> int:
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_PATH
    if not path.exists():
        print(f"ERROR: policy file does not exist: {path}", file=sys.stderr)
        return 1

    docs = load_policies(path)
    policy = next((d for d in docs if d.get("kind") == "ImageValidatingPolicy" and d.get("metadata", {}).get("name") == "verify-image-signatures"), None)

    if not policy:
        print(f"VIOLATION: ImageValidatingPolicy 'verify-image-signatures' not found in {path}", file=sys.stderr)
        return 1
    if policy.get("apiVersion") != "policies.kyverno.io/v1":
        print(f"VIOLATION: apiVersion must be policies.kyverno.io/v1, got {policy.get('apiVersion')!r}", file=sys.stderr)
        return 1

    spec = policy.get("spec", {})
    mode = spec.get("validationActions")
    if mode != ["Audit"]:
        print(f"VIOLATION: validationActions must remain ['Audit'], got {mode!r}", file=sys.stderr)
        return 1

    # D-KYVERNO-VERIFY-SCOPE: pin the signed repository and namespace coverage; widening
    # creates unsigned-image noise. Cost: new signed images require an explicit update.
    # Escape hatch: extend this contract alongside a reviewed signing workflow.
    rules = (spec.get("matchConstraints") or {}).get("resourceRules")
    if rules != [{"apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE", "UPDATE"], "resources": ["pods"]}]:
        print("VIOLATION: signature policy must match Pods without additional restrictions", file=sys.stderr)
        return 1
    expected_selector = {"matchExpressions": [{"key": "kubernetes.io/metadata.name", "operator": "NotIn", "values": [
        "kube-system", "istio-system", "platform-system", "security-system",
    ]}]}
    if spec["matchConstraints"].get("namespaceSelector") != expected_selector:
        print("VIOLATION: signature namespace exclusions must preserve devtools coverage", file=sys.stderr)
        return 1

    if [m.get("glob") for m in spec.get("matchImageReferences", [])] != ["ghcr.io/dasomel/narwhal-portal:*", "ghcr.io/dasomel/narwhal-portal@sha256:*"]:
        print("VIOLATION: matchImageReferences must cover only narwhal-portal tags and digests", file=sys.stderr)
        return 1
    cfg = spec.get("validationConfigurations") or {}
    if any(cfg.get(field) is not False for field in ("mutateDigest", "verifyDigest", "required")):
        print("VIOLATION: tag-compatible Audit requires mutateDigest/verifyDigest/required false", file=sys.stderr)
        return 1

    attestors = spec.get("attestors") or []
    if len(attestors) != 1 or attestors[0].get("name") != "cosign" or not (attestors[0].get("cosign") or {}).get("key", {}).get("data"):
        print("VIOLATION: one cosign attestor with an inline key.data public key is required", file=sys.stderr)
        return 1
    cosign = attestors[0]["cosign"]

    attestations = spec.get("attestations") or []
    if not attestations:
        print("VIOLATION: attestations (SBOM predicate verification) missing in the policy", file=sys.stderr)
        return 1
    if [(a.get("name"), (a.get("intoto") or {}).get("type")) for a in attestations] != [("sbom", "https://cyclonedx.org/bom")]:
        print("VIOLATION: CycloneDX attestation predicate must be https://cyclonedx.org/bom (D-CYCLONEDX-PREDICATE)", file=sys.stderr)
        return 1

    # Both checks must actually run: a signature AND the SBOM attestation, against the cosign attestor.
    text = " ".join(v.get("expression", "") for v in spec.get("validations", []))
    if "verifyImageSignatures(" not in text or "verifyAttestationSignatures(" not in text or "attestors.cosign" not in text or "attestations.sbom" not in text:
        print("VIOLATION: validations must call verifyImageSignatures and verifyAttestationSignatures with attestors.cosign / attestations.sbom", file=sys.stderr)
        return 1

    # D-REKOR: the cluster is air-gapped and cannot reach Rekor, so the key attestor must skip
    # the tlog/SCT lookup (CI still uploads to public Rekor for online consumers).
    ctlog = cosign.get("ctlog") or {}
    if ctlog.get("insecureIgnoreTlog") is not True or ctlog.get("insecureIgnoreSCT") is not True:
        print("VIOLATION: the key attestor must set ctlog.insecureIgnoreTlog and ctlog.insecureIgnoreSCT to true (air-gap, D-REKOR)", file=sys.stderr)
        return 1

    # Fail closed: a missing committed key must not silently skip the drift check.
    if not KEY_PATH.is_file():
        print(f"VIOLATION: committed cosign public key {KEY_PATH} is missing", file=sys.stderr)
        return 1
    want = KEY_PATH.read_text(encoding="utf-8").strip()
    if cosign["key"]["data"].strip() != want:
        print(f"VIOLATION: key.data differs from {KEY_PATH} (inline key must match the committed key)", file=sys.stderr)
        return 1

    print(f"OK: verify-image-signatures policy in {path} is valid (actions: {mode})", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
