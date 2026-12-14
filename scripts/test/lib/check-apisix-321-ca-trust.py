#!/usr/bin/env python3
"""R487: APISIX 3.21.0 / chart 3.1.0 upgrade and 3.16+ openid-connect CA-trust cap lift.

Pins:
1. GitOps apisix.yaml and bootstrap 08-1-networking.sh both pin chart 3.1.0 and
   init-conf image apache/apisix:3.21.0-ubuntu (matching chart 3.1.0's default main
   image; no dead apisix.image.tag override in 08-1-networking.sh).
2. 3.16+ openid-connect ssl_verify=true default is satisfied without disabling TLS
   verification: both GitOps and bootstrap mount narwhal-root-ca-secret (tls.crt only)
   readOnly at /usr/local/apisix/conf/cert/narwhal and set
   apisix.ssl.ssl_trusted_certificate=/usr/local/apisix/conf/cert/narwhal/tls.crt;
   no gitops/ YAML or scripts/cluster/*.sh sets ssl_verify to false in any form
   (`ssl_verify: false`, `"false"`, `ssl_verify=false`, `"ssl_verify": false`).
3. 3.21.0 admin_key requirement (#14203): every configured admin_key entry in
   apisix.yaml sets an explicit role ('admin' or 'viewer'), and chart 3.0+
   auto-generated keys are suppressed via apisix.admin.credentials.secretName.
4. Chart 3.1.0 podLabels: apisix.yaml sets top-level podLabels with
   istio.io/dataplane-mode=none so Deployment/apisix renders the mesh opt-out.
5. Parity with VERSIONS.md, scripts/airgap/images.txt, image-digests.tsv, and
   configs/license-policy.json.
6. Offline helm template render when apisix-3.1.0.tgz is present in an airgap bundle
   or passed via --chart.
"""
from __future__ import annotations

import argparse
import glob
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
EXPECTED_CHART = "3.1.0"
EXPECTED_APP = "3.21.0"
EXPECTED_IMAGE = f"apache/apisix:{EXPECTED_APP}-ubuntu"
EXPECTED_CA_PATH = "/usr/local/apisix/conf/cert/narwhal/tls.crt"

FILES = {
    "apisix_yaml": "gitops/charts/narwhal-apps/templates/apisix.yaml",
    "net_sh": "scripts/cluster/08-1-networking.sh",
    "routes": "gitops/charts/narwhal-platform/templates/apisix-routes.yaml",
    "versions": "VERSIONS.md",
    "images": "scripts/airgap/images.txt",
    "digests": "scripts/airgap/lib/image-digests.tsv",
    "license": "configs/license-policy.json",
    "reg": "scripts/test/regression-check-kakao.sh",
    "seq": "docs/common/apisix-upgrade-sequence.md",
    "seq_ko": "docs/common/apisix-upgrade-sequence-ko.md",
}
# Rollback runbook anchors: 3.21 re-saves plugin secrets as $ENC$v1$ (apache/apisix#14162).
SEQ_ANCHORS = (
    "$ENC$v1$",
    "apisix-etcd-tls-rollout.sh backup",
    "recover_aborted",
    "--check-divergence",
    "test-sso.sh",
)

# ssl_verify set to false in YAML, quoted-YAML, JSON or shell-assignment form.
SSL_VERIFY_OFF = re.compile(r"""["']?ssl_verify["']?\s*[:=]\s*["']?false["']?(?![\w-])""", re.I)
# Guard script that names the forbidden pattern in its own grep/message text.
SSL_VERIFY_SCAN_EXEMPT = {"scripts/cluster/preflight-keycloak-oidc-tls.sh"}

ERRORS = (AssertionError, KeyError, TypeError, ValueError, yaml.YAMLError, json.JSONDecodeError)


def ssl_verify_off_lines(text: str) -> list[str]:
    return [
        ln for ln in text.splitlines()
        if not ln.lstrip().startswith("#") and SSL_VERIFY_OFF.search(ln)
    ]


def scan_ssl_verify_off(root: Path) -> list[str]:
    paths = [p for ext in ("yaml", "yml", "tpl") for p in (root / "gitops").rglob(f"*.{ext}")]
    paths += (root / "scripts/cluster").glob("*.sh")
    hits = []
    for path in sorted(paths):
        rel = path.relative_to(root).as_posix()
        if rel in SSL_VERIFY_SCAN_EXEMPT:
            continue
        hits += [f"{rel}: {ln.strip()}" for ln in ssl_verify_off_lines(path.read_text(encoding="utf-8", errors="replace"))]
    return hits


def _extract_gitops_doc(text: str) -> dict:
    cleaned = re.sub(r"\{\{-?\s*/\*.*?\*/\s*-?\}\}", "", text, flags=re.S)
    cleaned = re.sub(r"(?m)^\s*\{\{-?\s*(?:if|else|end)\b.*?-?\}\}\s*$", "", cleaned)
    cleaned = re.sub(r"\{\{.*?\}\}", "placeholder", cleaned)
    return yaml.safe_load(cleaned)


def _extract_bootstrap_values(text: str) -> dict:
    marker = "cat > /tmp/apisix-values.yaml << 'EOF'\n"
    assert text.count(marker) == 1, "08-1-networking.sh: expected one apisix-values heredoc"
    body = text.split(marker, 1)[1].split("\nEOF\n", 1)[0]
    return yaml.safe_load(body.replace("${POD_NETWORK_CIDR}", "10.244.0.0/16"))


def _check_ca_mount(vals: dict, label: str) -> None:
    vols = {v["name"]: v for v in (vals.get("extraVolumes") or []) if isinstance(v, dict) and "name" in v}
    ca_vol = vols.get("narwhal-root-ca") or {}
    sec = ca_vol.get("secret") or {}
    assert sec.get("secretName") == "narwhal-root-ca-secret", f"{label}: narwhal-root-ca secretName missing"
    assert sec.get("items") == [{"key": "tls.crt", "path": "tls.crt"}], f"{label}: narwhal-root-ca must mount tls.crt only"
    mounts = [m for m in (vals.get("extraVolumeMounts") or []) if isinstance(m, dict)]
    matched = [m for m in mounts if m.get("name") == "narwhal-root-ca"]
    assert len(matched) == 1, f"{label}: expected 1 narwhal-root-ca mount"
    assert matched[0].get("mountPath") == "/usr/local/apisix/conf/cert/narwhal", f"{label}: unexpected CA mountPath"
    assert matched[0].get("readOnly") is True, f"{label}: narwhal-root-ca mount must be readOnly"


def verify(root: Path) -> None:
    apisix_text = (root / FILES["apisix_yaml"]).read_text(encoding="utf-8")
    net_text = (root / FILES["net_sh"]).read_text(encoding="utf-8")
    versions_text = (root / FILES["versions"]).read_text(encoding="utf-8")
    images_text = (root / FILES["images"]).read_text(encoding="utf-8")
    digests_text = (root / FILES["digests"]).read_text(encoding="utf-8")
    license_doc = json.loads((root / FILES["license"]).read_text(encoding="utf-8"))
    reg_text = (root / FILES["reg"]).read_text(encoding="utf-8")

    app_doc = _extract_gitops_doc(apisix_text)
    src = app_doc["spec"]["source"]
    assert str(src.get("targetRevision")) == EXPECTED_CHART, f"apisix.yaml targetRevision != {EXPECTED_CHART}"
    gvals = src["helm"]["valuesObject"]

    assert (gvals.get("podLabels") or {}).get("istio.io/dataplane-mode") == "none", (
        "apisix.yaml: top-level podLabels must set istio.io/dataplane-mode=none for chart 3.1.0"
    )
    inits = gvals.get("extraInitContainers") or []
    assert inits and inits[0].get("image") == EXPECTED_IMAGE, f"apisix.yaml init-conf image != {EXPECTED_IMAGE}"
    _check_ca_mount(gvals, "apisix.yaml")

    full_cfg = (gvals.get("apisix") or {}).get("fullCustomConfig", {}).get("config", {})
    ca_cfg = ((full_cfg.get("apisix") or {}).get("ssl") or {}).get("ssl_trusted_certificate")
    assert ca_cfg == EXPECTED_CA_PATH, f"apisix.yaml ssl_trusted_certificate={ca_cfg!r} != {EXPECTED_CA_PATH!r}"

    admin_keys = ((full_cfg.get("deployment") or {}).get("admin") or {}).get("admin_key") or []
    assert len(admin_keys) >= 2, "apisix.yaml: expected admin and viewer admin_key entries"
    roles = {entry.get("role") for entry in admin_keys if isinstance(entry, dict)}
    assert roles == {"admin", "viewer"}, f"apisix.yaml: admin_key roles must be admin+viewer (#14203), got {roles!r}"
    for entry in admin_keys:
        assert entry.get("role") in ("admin", "viewer"), f"apisix.yaml: invalid admin_key role {entry!r}"
        assert isinstance(entry.get("key"), str) and entry["key"], f"apisix.yaml: admin_key must be non-empty string"

    creds = ((gvals.get("apisix") or {}).get("admin") or {}).get("credentials") or {}
    assert creds.get("secretName") == "apisix-admin-key", "apisix.yaml: apisix.admin.credentials.secretName missing"

    bvals = _extract_bootstrap_values(net_text)
    assert "image" not in (bvals.get("apisix") or {}), "08-1-networking.sh: remove dead apisix.image override"
    binits = bvals.get("extraInitContainers") or []
    assert binits and binits[0].get("image") == EXPECTED_IMAGE, f"08-1 init-conf image != {EXPECTED_IMAGE}"
    _check_ca_mount(bvals, "08-1-networking.sh")
    assert f"--version {EXPECTED_CHART}" in net_text, f"08-1-networking.sh: missing --version {EXPECTED_CHART}"
    assert f'.apisix.ssl.ssl_trusted_certificate = "{EXPECTED_CA_PATH}"' in net_text, (
        "08-1-networking.sh: missing yq ssl_trusted_certificate patch"
    )

    hits = scan_ssl_verify_off(root)
    assert not hits, f"ssl_verify must never be false in gitops/ or scripts/cluster/*.sh: {hits[:3]!r}"

    assert f"| APISIX | {EXPECTED_APP} (app) / {EXPECTED_CHART} (chart) |" in versions_text, (
        "VERSIONS.md APISIX row mismatch"
    )
    assert "NOT 3.16" not in versions_text, "VERSIONS.md still carries stale NOT 3.16 cap"
    assert EXPECTED_IMAGE in images_text.splitlines(), f"images.txt missing {EXPECTED_IMAGE}"
    assert any(line.startswith(f"{EXPECTED_IMAGE}\tsha256:") for line in digests_text.splitlines()), (
        f"image-digests.tsv missing sha256 pin for {EXPECTED_IMAGE}"
    )
    artifacts = {e.get("artifact") for e in license_doc.get("review_exceptions", [])}
    assert f"apisix@{EXPECTED_CHART}" in artifacts, f"configs/license-policy.json missing apisix@{EXPECTED_CHART}"
    for key in ("seq", "seq_ko"):
        text = (root / FILES[key]).read_text(encoding="utf-8")
        for anchor in SEQ_ANCHORS:
            assert anchor in text, f"{FILES[key]}: rollback runbook missing {anchor!r}"
    assert "check R487 " in reg_text, "regression-check-kakao.sh missing R487 wiring"


def _find_chart(root: Path, explicit: str | None) -> Path | None:
    if explicit:
        p = Path(explicit)
        if not p.exists():
            raise AssertionError(f"explicit --chart not found: {p}")
        return p
    for base in (root, root.parent / "narwhal", root.parents[2]):
        matches = sorted(glob.glob(str(base / f"narwhal-airgap-bundle-*/charts/apisix-{EXPECTED_CHART}.tgz")))
        if matches:
            return Path(matches[0])
    return None


def verify_helm_render(root: Path, explicit_chart: str | None) -> bool:
    chart = _find_chart(root, explicit_chart)
    if not chart:
        return False
    apps_out = subprocess.run(
        [
            "helm", "template", "narwhal-apps", str(root / "gitops/charts/narwhal-apps"),
            "--set", "baseDomain=local.narwhal.internal",
            "--show-only", "templates/apisix.yaml",
        ],
        capture_output=True, text=True, check=True,
    ).stdout
    vals = yaml.safe_load(apps_out)["spec"]["source"]["helm"]["valuesObject"]
    with tempfile.NamedTemporaryFile("w", suffix=".yaml") as f:
        yaml.safe_dump(vals, f, sort_keys=False)
        f.flush()
        rendered = subprocess.run(
            ["helm", "template", "apisix", str(chart), "-n", "platform-system", "-f", f.name],
            capture_output=True, text=True, check=True,
        ).stdout
    docs = [d for d in yaml.safe_load_all(rendered) if d]
    secrets = [d for d in docs if d.get("kind") == "Secret"]
    assert not secrets, f"chart 3.1.0 must not render generated admin Secret when secretName is set: {secrets!r}"
    dep = next(d for d in docs if d.get("kind") == "Deployment")
    labels = dep["spec"]["template"]["metadata"]["labels"]
    assert labels.get("istio.io/dataplane-mode") == "none", "rendered Deployment/apisix missing dataplane-mode=none"
    main_c = dep["spec"]["template"]["spec"]["containers"][0]
    assert main_c["image"] == EXPECTED_IMAGE, f"rendered main image {main_c['image']!r} != {EXPECTED_IMAGE!r}"
    cm = next(d for d in docs if d.get("kind") == "ConfigMap" and d["metadata"]["name"] == "apisix")
    cfg = yaml.safe_load(cm["data"]["config.yaml"])
    assert cfg["apisix"]["ssl"]["ssl_trusted_certificate"] == EXPECTED_CA_PATH
    return True


def mutation_verify(root: Path) -> int:
    sources = {k: (root / rel).read_text(encoding="utf-8") for k, rel in FILES.items()}
    mutations = [
        ("apisix_yaml", f'targetRevision: "{EXPECTED_CHART}"', 'targetRevision: "2.13.0"'),
        ("apisix_yaml", f'image: "{EXPECTED_IMAGE}"', 'image: "apache/apisix:3.15.0-ubuntu"'),
        ("apisix_yaml", '        podLabels:\n          istio.io/dataplane-mode: "none"\n', ""),
        ("apisix_yaml", f"ssl_trusted_certificate: {EXPECTED_CA_PATH}", "ssl_trusted_certificate: /etc/ssl/other.crt"),
        ("apisix_yaml", "                      role: viewer\n", ""),
        ("apisix_yaml", "              secretName: apisix-admin-key", "              secretName: ''"),
        ("net_sh", f"--version {EXPECTED_CHART}", "--version 2.13.0"),
        ("net_sh", f'image: "{EXPECTED_IMAGE}"', 'image: "apache/apisix:3.15.0-ubuntu"'),
        ("net_sh", "apisix:\n  enabled: true\n", 'apisix:\n  enabled: true\n  image:\n    tag: "3.21.0-debian"\n'),
        ("net_sh", f'.apisix.ssl.ssl_trusted_certificate = "{EXPECTED_CA_PATH}"', '.apisix.ssl.ssl_trusted_certificate = ""'),
        ("routes", "            bearer_only: false\n", "            bearer_only: false\n            ssl_verify: false\n"),
        ("routes", "            bearer_only: false\n", '            bearer_only: false\n            ssl_verify: "false"\n'),
        ("routes", "            bearer_only: false\n", '            bearer_only: false\n            "ssl_verify": false\n'),
        ("apisix_yaml", "        extraVolumeMounts:\n", "        extraVolumeMounts:\n          - ssl_verify: false\n"),
        ("net_sh", "kubectl create secret generic apisix-admin-key", "export ssl_verify=false\nkubectl create secret generic apisix-admin-key"),
        ("apisix_yaml", "            mountPath: /usr/local/apisix/conf/cert/narwhal\n            readOnly: true\n", "            mountPath: /usr/local/apisix/conf/cert/narwhal\n"),
        ("net_sh", "    mountPath: /usr/local/apisix/conf/cert/narwhal\n    readOnly: true\n", "    mountPath: /usr/local/apisix/conf/cert/narwhal\n"),
        ("apisix_yaml", "              optional: true\n              items:\n                - key: tls.crt\n                  path: tls.crt\n", "              optional: true\n"),
        ("net_sh", "      secretName: narwhal-root-ca-secret\n      items:\n        - key: tls.crt\n          path: tls.crt\n", "      secretName: narwhal-root-ca-secret\n"),
        ("versions", f"| APISIX | {EXPECTED_APP} (app) / {EXPECTED_CHART} (chart) |", "| APISIX | 3.15.0 (app) / 2.13.0 (chart) |"),
        ("versions", "Cap lifted 2026-12-14", "NOT 3.16 cap still active"),
        ("images", EXPECTED_IMAGE, "apache/apisix:3.15.0-ubuntu"),
        ("digests", f"{EXPECTED_IMAGE}\tsha256:", "apache/apisix:3.15.0-ubuntu\tsha256:"),
        ("license", f'"apisix@{EXPECTED_CHART}"', '"apisix@2.13.0"'),
        ("reg", "check R487 ", "check R9997 "),
        ("seq", "apisix-etcd-tls-rollout.sh backup", "apisix-etcd-tls-rollout.sh preflight"),
        ("seq", "recover_aborted", "recover_other"),
        ("seq_ko", "$ENC$v1$", "$ENC$"),
        ("seq_ko", "test-sso.sh", "test-other.sh"),
    ]
    for off in ("ssl_verify: false", 'ssl_verify: "false"', "ssl_verify=false", '"ssl_verify": false', "ssl_verify: False"):
        assert ssl_verify_off_lines(f"  x: 1\n  {off}\n"), f"scanner missed {off!r}"
    for ok in ("ssl_verify: true", "# ssl_verify: false", "ssl_verify: falsey"):
        assert not ssl_verify_off_lines(ok), f"scanner false positive on {ok!r}"
    with tempfile.TemporaryDirectory() as tmp:
        fixture = Path(tmp)
        for rel in FILES.values():
            (fixture / rel).parent.mkdir(parents=True, exist_ok=True)
        for key, old, new in mutations:
            for k, rel in FILES.items():
                (fixture / rel).write_text(sources[k], encoding="utf-8")
            assert old in sources[key], f"mutation anchor missing in {key}: {old!r}"
            (fixture / FILES[key]).write_text(sources[key].replace(old, new, -1 if key.startswith("seq") else 1), encoding="utf-8")
            try:
                verify(fixture)
            except ERRORS:
                continue
            raise AssertionError(f"mutation survived: {key}: {old!r}")
    return len(mutations)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mutation-verify", action="store_true")
    parser.add_argument("--chart", help="Path to local apisix-3.1.0 chart dir or tgz for offline render check")
    args = parser.parse_args()

    verify(ROOT)
    rendered = verify_helm_render(ROOT, args.chart)
    if args.mutation_verify:
        count = mutation_verify(ROOT)
        suffix = " + offline helm render" if rendered else ""
        print(f"PASS: R487 APISIX {EXPECTED_APP}/{EXPECTED_CHART} CA-trust & cap-lift verified ({count} mutations caught{suffix})")
    else:
        print(f"PASS: R487 APISIX {EXPECTED_APP}/{EXPECTED_CHART} CA-trust & cap-lift verified")
    return 0


if __name__ == "__main__":
    sys.exit(main())
