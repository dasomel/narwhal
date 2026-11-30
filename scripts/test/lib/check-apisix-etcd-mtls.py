#!/usr/bin/env python3
"""R400: KISA-ETCD-02 Stage 2 (apisix-etcd HTTPS-only mTLS + APISIX client cert + bootstrap parity).

Pins:
1. gitops/charts/narwhal-platform/templates/apisix-infra.yaml:
   - Certificate/platform-system/apisix-etcd-tls (narwhal-ca-issuer, duration 8760h,
     renewBefore 720h, sync-wave -1, usages include server auth + client auth for etcd
     v3.5.31 internal gRPC-gateway self-dial, dnsNames includes dialed service FQDN,
     ipAddresses includes 127.0.0.1 for loopback probe).
   - Certificate/platform-system/apisix-etcd-client-tls (separate client-only cert,
     narwhal-ca-issuer, duration 8760h, renewBefore 720h, sync-wave -1, client auth
     only, never server auth).
   - Deployment/platform-system/apisix-etcd container 'etcd':
     * --listen-client-urls is HTTPS-only (https://0.0.0.0:2379; no http://, no
       --listen-client-http-urls, no --config-file).
     * --advertise-client-urls uses https://apisix-etcd.platform-system.svc.cluster.local:2379.
     * --client-cert-auth=true, --trusted-ca-file=/etc/etcd/tls/ca.crt,
       --cert-file=/etc/etcd/tls/tls.crt, --key-file=/etc/etcd/tls/tls.key.
     * Secret apisix-etcd-tls mounted readOnly: true at /etc/etcd/tls (not optional).
     * readinessProbe uses etcdctl over https://127.0.0.1:2379 with --cacert/--cert/--key.
2. gitops/charts/narwhal-apps/templates/apisix.yaml (rendered for vagrant & kakao, plus
   bundled apisix-2.13.0.tgz when present):
   - deployment.etcd.host and externalEtcd.host use https://apisix-etcd.platform-system.svc.cluster.local:2379
     (cross-checked against apisix-etcd-tls dnsNames; no http://).
   - deployment.etcd.tls sets cert/key under /etc/apisix/etcd-tls, verify: true (never false),
     and sni matching apisix-etcd-tls dnsNames.
   - apisix.ssl.ssl_trusted_certificate is /usr/local/apisix/conf/cert/narwhal/tls.crt.
   - narwhal-root-ca Secret volume projects ONLY tls.crt (never Root CA tls.key) readOnly: true.
   - apisix-etcd-client-tls Secret volume is mounted readOnly: true at /etc/apisix/etcd-tls
     and is not optional.
3. scripts/cluster/08-1-networking.sh:
   - Installs cert-manager + narwhal-ca-issuer BEFORE apisix-infra.yaml and APISIX so fresh
     installs boot directly into HTTPS-only mTLS with no HTTP window or manual step.
   - Applies apisix-infra.yaml and waits for apisix-etcd-tls, apisix-etcd-client-tls,
     narwhal-wildcard-tls, and deployment/apisix-etcd without swallowing errors (no || true).
   - /tmp/apisix-values.yaml mounts narwhal-root-ca (tls.crt only, readOnly) and
     apisix-etcd-client-tls (readOnly, non-optional) and sets externalEtcd.host to https://.
   - ConfigMap patch configures ssl_trusted_certificate, HTTPS deployment.etcd.host, and
     deployment.etcd.tls (verify=true, cert/key/sni matching GitOps) with no http://apisix-etcd.
4. docs/common/apisix-etcd-recovery.md, docs/runbooks/apisix-etcd-tls.md, and
   scripts/test/regression-check-kakao.sh R400 wiring.
"""

from __future__ import annotations

import copy
import glob
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable
from urllib.parse import urlparse

import yaml

ROOT = Path(__file__).resolve().parents[3]

FILES = {
    "infra": ROOT / "gitops/charts/narwhal-platform/templates/apisix-infra.yaml",
    "apisix": ROOT / "gitops/charts/narwhal-apps/templates/apisix.yaml",
    "net_sh": ROOT / "scripts/cluster/08-1-networking.sh",
    "rollout_sh": ROOT / "scripts/ops/apisix-etcd-tls-rollout.sh",
    "patch_py": ROOT / "scripts/ops/lib/apisix-etcd-tls-patch.py",
    "recovery": ROOT / "docs/common/apisix-etcd-recovery.md",
    "runbook": ROOT / "docs/runbooks/apisix-etcd-tls.md",
    "reg": ROOT / "scripts/test/regression-check-kakao.sh",
}

EXPECTED_ETCD_HOST = "apisix-etcd.platform-system.svc.cluster.local"
EXPECTED_ETCD_URL = f"https://{EXPECTED_ETCD_HOST}:2379"
EXPECTED_CA_PATH = "/usr/local/apisix/conf/cert/narwhal/tls.crt"
EXPECTED_CLIENT_CERT = "/etc/apisix/etcd-tls/tls.crt"
EXPECTED_CLIENT_KEY = "/etc/apisix/etcd-tls/tls.key"


def _strip_comments(text: str) -> str:
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


def _parse_infra_docs(text: str) -> list[dict]:
    cleaned = re.sub(r"\{\{.*?\}\}", "local.narwhal.internal", text)
    return [d for d in yaml.safe_load_all(cleaned) if isinstance(d, dict)]


def _parse_apisix_values(text: str) -> dict:
    cleaned = re.sub(r"\{\{-?\s*/\*.*?\*/\s*-?\}\}", "", text, flags=re.S)
    cleaned = re.sub(r"(?m)^\s*\{\{-?\s*(?:if|else|end)\b.*?-?\}\}\s*$", "", cleaned)
    cleaned = re.sub(r"\{\{.*?\}\}", "placeholder", cleaned)
    doc = yaml.safe_load(cleaned)
    return (doc.get("spec") or {}).get("source", {}).get("helm", {}).get("valuesObject") or {}


def _flag_values(tokens: list[str], flag: str) -> list[str]:
    vals: list[str] = []
    for i, tok in enumerate(tokens):
        if tok.startswith(f"{flag}="):
            vals.append(tok.split("=", 1)[1])
        elif tok == flag and i + 1 < len(tokens) and not tokens[i + 1].startswith("-"):
            vals.append(tokens[i + 1])
    return vals


def _flag_enabled(tokens: list[str], flag: str) -> bool:
    for i, tok in enumerate(tokens):
        if tok == flag:
            if i + 1 < len(tokens) and not tokens[i + 1].startswith("-"):
                return tokens[i + 1].lower() not in ("false", "0", "")
            return True
        if tok.startswith(f"{flag}="):
            return tok.split("=", 1)[1].lower() not in ("false", "0", "")
    return False


def _check_infra(text: str, errors: list[str]) -> set[str]:
    docs = _parse_infra_docs(text)
    server_dns: set[str] = set()

    certs = {
        (d.get("metadata") or {}).get("name"): d
        for d in docs
        if d.get("kind") == "Certificate"
        and (d.get("metadata") or {}).get("namespace") == "platform-system"
    }

    srv = certs.get("apisix-etcd-tls")
    if not srv:
        errors.append("apisix-infra.yaml missing Certificate platform-system/apisix-etcd-tls")
    else:
        ann = (srv.get("metadata") or {}).get("annotations") or {}
        if ann.get("argocd.argoproj.io/sync-wave") != "-1":
            errors.append("Certificate/apisix-etcd-tls must set argocd.argoproj.io/sync-wave: '-1'")
        spec = srv.get("spec") or {}
        if spec.get("secretName") != "apisix-etcd-tls":
            errors.append("Certificate/apisix-etcd-tls must write Secret apisix-etcd-tls")
        if spec.get("issuerRef") != {"name": "narwhal-ca-issuer", "kind": "ClusterIssuer"}:
            errors.append("Certificate/apisix-etcd-tls must reference ClusterIssuer narwhal-ca-issuer")
        if spec.get("duration") != "8760h" or spec.get("renewBefore") != "720h":
            errors.append("Certificate/apisix-etcd-tls must declare duration: 8760h and renewBefore: 720h")
        usages = set(spec.get("usages") or [])
        if "server auth" not in usages or "client auth" not in usages:
            errors.append(
                "Certificate/apisix-etcd-tls usages must include both 'server auth' and 'client auth' (required for etcd gRPC-gateway self-dial and probe)"
            )
        dns_names = set(spec.get("dnsNames") or [])
        server_dns = dns_names
        if EXPECTED_ETCD_HOST not in dns_names:
            errors.append(f"Certificate/apisix-etcd-tls dnsNames must include {EXPECTED_ETCD_HOST!r}")
        ips = set(spec.get("ipAddresses") or [])
        if "127.0.0.1" not in ips:
            errors.append("Certificate/apisix-etcd-tls ipAddresses must include 127.0.0.1 for loopback probe")

    cli = certs.get("apisix-etcd-client-tls")
    if not cli:
        errors.append("apisix-infra.yaml missing Certificate platform-system/apisix-etcd-client-tls")
    else:
        ann = (cli.get("metadata") or {}).get("annotations") or {}
        if ann.get("argocd.argoproj.io/sync-wave") != "-1":
            errors.append("Certificate/apisix-etcd-client-tls must set argocd.argoproj.io/sync-wave: '-1'")
        spec = cli.get("spec") or {}
        if spec.get("secretName") != "apisix-etcd-client-tls":
            errors.append("Certificate/apisix-etcd-client-tls must write Secret apisix-etcd-client-tls")
        if spec.get("issuerRef") != {"name": "narwhal-ca-issuer", "kind": "ClusterIssuer"}:
            errors.append("Certificate/apisix-etcd-client-tls must reference ClusterIssuer narwhal-ca-issuer")
        if spec.get("duration") != "8760h" or spec.get("renewBefore") != "720h":
            errors.append("Certificate/apisix-etcd-client-tls must declare duration: 8760h and renewBefore: 720h")
        usages = set(spec.get("usages") or [])
        if "client auth" not in usages or "server auth" in usages:
            errors.append("Certificate/apisix-etcd-client-tls must be client-auth only (no server auth)")

    deps = [
        d for d in docs
        if d.get("kind") == "Deployment"
        and (d.get("metadata") or {}).get("namespace") == "platform-system"
        and (d.get("metadata") or {}).get("name") == "apisix-etcd"
    ]
    if len(deps) != 1:
        errors.append(f"apisix-infra.yaml expected 1 Deployment platform-system/apisix-etcd (got {len(deps)})")
        return server_dns

    pod_spec = (deps[0].get("spec") or {}).get("template", {}).get("spec") or {}
    c = next((x for x in (pod_spec.get("containers") or []) if x.get("name") == "etcd"), None)
    if not c:
        errors.append("apisix-etcd missing container 'etcd'")
        return server_dns

    tokens = [str(x) for x in (c.get("command") or []) + (c.get("args") or [])]
    if any(t == "--config-file" or t.startswith("--config-file=") for t in tokens):
        errors.append("apisix-etcd must not pass --config-file (flags must stay explicit)")
    if any(t == "--listen-client-http-urls" or t.startswith("--listen-client-http-urls=") for t in tokens):
        errors.append("apisix-etcd must not set --listen-client-http-urls")

    listen_urls = [u.strip() for v in _flag_values(tokens, "--listen-client-urls") for u in v.split(",") if u.strip()]
    if listen_urls != ["https://0.0.0.0:2379"]:
        errors.append(f"apisix-etcd --listen-client-urls must be HTTPS-only ['https://0.0.0.0:2379'] (got {listen_urls!r})")

    adv_urls = [u.strip() for v in _flag_values(tokens, "--advertise-client-urls") for u in v.split(",") if u.strip()]
    if adv_urls != [EXPECTED_ETCD_URL]:
        errors.append(f"apisix-etcd --advertise-client-urls must be [{EXPECTED_ETCD_URL!r}] (got {adv_urls!r})")

    if not _flag_enabled(tokens, "--client-cert-auth"):
        errors.append("apisix-etcd must enable --client-cert-auth")
    if _flag_values(tokens, "--trusted-ca-file") != ["/etc/etcd/tls/ca.crt"]:
        errors.append("apisix-etcd must set --trusted-ca-file=/etc/etcd/tls/ca.crt")
    if _flag_values(tokens, "--cert-file") != ["/etc/etcd/tls/tls.crt"]:
        errors.append("apisix-etcd must set --cert-file=/etc/etcd/tls/tls.crt")
    if _flag_values(tokens, "--key-file") != ["/etc/etcd/tls/tls.key"]:
        errors.append("apisix-etcd must set --key-file=/etc/etcd/tls/tls.key")

    vols = {v.get("name"): v for v in (pod_spec.get("volumes") or []) if isinstance(v, dict)}
    tls_vol = vols.get("tls")
    tls_sec = (tls_vol or {}).get("secret") if isinstance(tls_vol, dict) else None
    if not tls_sec or tls_sec.get("secretName") != "apisix-etcd-tls" or tls_sec.get("optional") is True:
        errors.append("apisix-etcd volume 'tls' must reference required Secret apisix-etcd-tls")

    mounts = {m.get("mountPath"): m for m in (c.get("volumeMounts") or []) if isinstance(m, dict)}
    tls_m = mounts.get("/etc/etcd/tls")
    if not tls_m or tls_m.get("name") != "tls" or tls_m.get("readOnly") is not True:
        errors.append("apisix-etcd must mount volume 'tls' at /etc/etcd/tls readOnly: true")

    probe_cmd = (((c.get("readinessProbe") or {}).get("exec") or {}).get("command") or [])
    if (
        "--endpoints=https://127.0.0.1:2379" not in probe_cmd
        or "--cacert=/etc/etcd/tls/ca.crt" not in probe_cmd
        or "--cert=/etc/etcd/tls/tls.crt" not in probe_cmd
        or "--key=/etc/etcd/tls/tls.key" not in probe_cmd
    ):
        errors.append(f"apisix-etcd readinessProbe must use HTTPS+mTLS etcdctl flags (got {probe_cmd!r})")

    return server_dns


def _check_apisix_gitops(text: str, server_dns: set[str], errors: list[str]) -> None:
    vals = _parse_apisix_values(text)
    full_cfg = (((vals.get("apisix") or {}).get("fullCustomConfig") or {}).get("config") or {})

    ssl_ca = (((full_cfg.get("apisix") or {}).get("ssl") or {}).get("ssl_trusted_certificate"))
    if ssl_ca != EXPECTED_CA_PATH:
        errors.append(f"apisix.yaml ssl_trusted_certificate must be {EXPECTED_CA_PATH!r} (got {ssl_ca!r})")

    etcd_cfg = ((full_cfg.get("deployment") or {}).get("etcd") or {})
    hosts = etcd_cfg.get("host") or []
    if hosts != [EXPECTED_ETCD_URL]:
        errors.append(f"apisix.yaml deployment.etcd.host must be [{EXPECTED_ETCD_URL!r}] (got {hosts!r})")
    for h in hosts:
        parsed = urlparse(str(h))
        if parsed.scheme != "https":
            errors.append(f"apisix.yaml deployment.etcd.host must use https:// (got {h!r})")
        if server_dns and parsed.hostname not in server_dns:
            errors.append(f"apisix.yaml etcd host {parsed.hostname!r} missing from apisix-etcd-tls dnsNames")

    tls = etcd_cfg.get("tls") or {}
    if tls.get("cert") != EXPECTED_CLIENT_CERT or tls.get("key") != EXPECTED_CLIENT_KEY:
        errors.append(f"apisix.yaml deployment.etcd.tls cert/key mismatch (got {tls!r})")
    if tls.get("verify") is not True:
        errors.append(f"apisix.yaml deployment.etcd.tls.verify must be true (got {tls.get('verify')!r})")
    if tls.get("sni") != EXPECTED_ETCD_HOST or (server_dns and tls.get("sni") not in server_dns):
        errors.append(f"apisix.yaml deployment.etcd.tls.sni must match {EXPECTED_ETCD_HOST!r} (got {tls.get('sni')!r})")

    ext_hosts = (vals.get("externalEtcd") or {}).get("host") or []
    if ext_hosts != [EXPECTED_ETCD_URL]:
        errors.append(f"apisix.yaml externalEtcd.host must match [{EXPECTED_ETCD_URL!r}] (got {ext_hosts!r})")

    vols = {v.get("name"): v for v in (vals.get("extraVolumes") or []) if isinstance(v, dict)}
    ca_sec = (vols.get("narwhal-root-ca") or {}).get("secret") or {}
    if ca_sec.get("secretName") != "narwhal-root-ca-secret" or ca_sec.get("items") != [{"key": "tls.crt", "path": "tls.crt"}]:
        errors.append("apisix.yaml narwhal-root-ca volume must project ONLY tls.crt from narwhal-root-ca-secret")

    cli_sec = (vols.get("apisix-etcd-client-tls") or {}).get("secret") or {}
    if cli_sec.get("secretName") != "apisix-etcd-client-tls" or cli_sec.get("optional") is True:
        errors.append("apisix.yaml apisix-etcd-client-tls volume must reference required Secret apisix-etcd-client-tls")

    mounts = {m.get("mountPath"): m for m in (vals.get("extraVolumeMounts") or []) if isinstance(m, dict)}
    cli_m = mounts.get("/etc/apisix/etcd-tls")
    if not cli_m or cli_m.get("name") != "apisix-etcd-client-tls" or cli_m.get("readOnly") is not True:
        errors.append("apisix.yaml must mount apisix-etcd-client-tls at /etc/apisix/etcd-tls readOnly: true")
    ca_m = mounts.get("/usr/local/apisix/conf/cert/narwhal")
    if not ca_m or ca_m.get("name") != "narwhal-root-ca" or ca_m.get("readOnly") is not True:
        errors.append("apisix.yaml must mount narwhal-root-ca at /usr/local/apisix/conf/cert/narwhal readOnly: true")


def _extract_for_loop(code: str, start_re: str) -> tuple[int, int, str, str] | None:
    """Return (start, end, iter_items, full_block) for the balanced shell for..done loop."""
    m = re.search(start_re, code)
    if not m:
        return None
    depth = 0
    for tok in re.finditer(r"(?m)(?:^[ \t]*|[;&|][ \t]*)(for|while|until|done)\b", code[m.start():]):
        word = tok.group(1)
        if word in ("for", "while", "until"):
            depth += 1
        elif word == "done":
            depth -= 1
            if depth == 0:
                end = m.start() + tok.end()
                return (m.start(), end, m.group(1), code[m.start():end])
    return None


def _check_bootstrap(net_sh: str, errors: list[str]) -> None:
    code = _strip_comments(net_sh)
    cm_idx = code.find("helm upgrade --install cert-manager")
    issuer_idx = code.find("name: narwhal-ca-issuer")
    infra_idx = code.find("templates/apisix-infra.yaml")
    etcd_wait_m = re.search(r"kubectl\s+wait\s+--for=condition=Available\s+deployment/apisix-etcd\b", code)
    etcd_wait_idx = etcd_wait_m.start() if etcd_wait_m else -1
    apisix_idx = code.find('helm upgrade --install apisix "$(chart apisix)"')

    if min(cm_idx, issuer_idx, infra_idx, etcd_wait_idx, apisix_idx) < 0:
        errors.append("08-1-networking.sh missing expected cert-manager / apisix-infra / apisix-etcd wait / apisix install blocks")
    else:
        if not (cm_idx < issuer_idx < infra_idx < etcd_wait_idx < apisix_idx):
            errors.append(
                "08-1-networking.sh must install cert-manager and narwhal-ca-issuer BEFORE apisix-infra.yaml, apisix-etcd readiness wait, and APISIX"
            )

    if "http://apisix-etcd" in code:
        errors.append("08-1-networking.sh still contains plain http://apisix-etcd URL")

    for line in code.splitlines():
        if "templates/apisix-infra.yaml" in line and "|| true" in line:
            errors.append("08-1-networking.sh must not swallow apisix-infra.yaml apply errors with || true")
        if "deployment/apisix-etcd" in line and "kubectl wait" in line and "|| true" in line:
            errors.append("08-1-networking.sh must not swallow apisix-etcd readiness wait errors with || true")

    for label, flag_var, target_needle in (
        ("apisix-infra.yaml apply", "APISIX_INFRA_OK", "templates/apisix-infra.yaml"),
        ("apisix-etcd Available wait", "ETCD_WAIT_OK", "deployment/apisix-etcd"),
    ):
        m = re.search(
            rf"{flag_var}=false\s+for\s+attempt\s+in\s+[0-9 ]+;\s*do\b(.*?)\bdone\s+if\s+\[\s*\"\$\{{{flag_var}\}}\"\s*!=\s*true\s*\];\s*then(.*?)\bfi\b",
            code,
            flags=re.S,
        )
        if not m or target_needle not in m.group(1) or not re.search(r"\bexit\s+1\b", m.group(2)):
            errors.append(
                f"08-1-networking.sh must wrap {label} in a bounded retry loop ({flag_var}) that fails closed (exit 1)"
            )

    cert_loop = _extract_for_loop(code, r"for\s+_cert\s+in\s+([^;]+);\s*do\b")
    if not cert_loop:
        errors.append("08-1-networking.sh missing balanced Certificate readiness wait loop before starting APISIX")
    else:
        loop_start, loop_end, raw_items, loop_body = cert_loop
        waited_certs = set(raw_items.split())
        for cert_name in ("narwhal-wildcard-tls", "apisix-etcd-tls", "apisix-etcd-client-tls"):
            if cert_name not in waited_certs:
                errors.append(f"08-1-networking.sh must wait for Certificate {cert_name} before starting APISIX")
        if infra_idx >= 0 and etcd_wait_idx >= 0 and apisix_idx >= 0:
            if not (infra_idx < loop_start < loop_end < etcd_wait_idx < apisix_idx):
                errors.append(
                    "08-1-networking.sh Certificate readiness wait loop must appear AFTER apisix-infra.yaml apply and BEFORE apisix-etcd readiness wait and APISIX install"
                )
        if "kubectl get certificate" not in loop_body or "-n platform-system" not in loop_body:
            errors.append("08-1-networking.sh Certificate wait loop must query kubectl get certificate -n platform-system")
        if '@.type=="Ready"' not in loop_body or not re.search(
            r'\[\s*"?\$\{_STATUS\}"?\s+={1,2}\s+"True"\s*\]', loop_body
        ):
            errors.append('08-1-networking.sh Certificate wait loop must evaluate Ready condition == "True"')
        if not re.search(r"\bexit\s+1\b", loop_body):
            errors.append("08-1-networking.sh Certificate wait loop must fail loudly (exit 1) on timeout")

    marker = "cat > /tmp/apisix-values.yaml << 'EOF'\n"
    if marker not in net_sh:
        errors.append("08-1-networking.sh missing /tmp/apisix-values.yaml heredoc")
        return
    body = net_sh.split(marker, 1)[1].split("\nEOF\n", 1)[0]
    vals = yaml.safe_load(body.replace("${POD_NETWORK_CIDR}", "10.244.0.0/16"))
    ext_hosts = (vals.get("externalEtcd") or {}).get("host") or []
    if ext_hosts != [EXPECTED_ETCD_URL]:
        errors.append(f"08-1-networking.sh externalEtcd.host must be [{EXPECTED_ETCD_URL!r}] (got {ext_hosts!r})")

    vols = {v.get("name"): v for v in (vals.get("extraVolumes") or []) if isinstance(v, dict)}
    ca_sec = (vols.get("narwhal-root-ca") or {}).get("secret") or {}
    if ca_sec.get("secretName") != "narwhal-root-ca-secret" or ca_sec.get("items") != [{"key": "tls.crt", "path": "tls.crt"}]:
        errors.append("08-1-networking.sh narwhal-root-ca volume must project ONLY tls.crt")
    cli_sec = (vols.get("apisix-etcd-client-tls") or {}).get("secret") or {}
    if cli_sec.get("secretName") != "apisix-etcd-client-tls" or cli_sec.get("optional") is True:
        errors.append("08-1-networking.sh apisix-etcd-client-tls volume must reference required Secret apisix-etcd-client-tls")

    mounts = {m.get("mountPath"): m for m in (vals.get("extraVolumeMounts") or []) if isinstance(m, dict)}
    if (mounts.get("/etc/apisix/etcd-tls") or {}).get("readOnly") is not True:
        errors.append("08-1-networking.sh must mount apisix-etcd-client-tls at /etc/apisix/etcd-tls readOnly: true")
    if (mounts.get("/usr/local/apisix/conf/cert/narwhal") or {}).get("readOnly") is not True:
        errors.append("08-1-networking.sh must mount narwhal-root-ca at /usr/local/apisix/conf/cert/narwhal readOnly: true")

    for needle in (
        f'.apisix.ssl.ssl_trusted_certificate = "{EXPECTED_CA_PATH}"',
        f'.deployment.etcd.host = ["{EXPECTED_ETCD_URL}"]',
        f'.deployment.etcd.tls.cert = "{EXPECTED_CLIENT_CERT}"',
        f'.deployment.etcd.tls.key = "{EXPECTED_CLIENT_KEY}"',
        ".deployment.etcd.tls.verify = true",
        f'.deployment.etcd.tls.sni = "{EXPECTED_ETCD_HOST}"',
    ):
        if needle not in code:
            errors.append(f"08-1-networking.sh ConfigMap yq patch missing {needle!r}")


def _check_docs_and_wiring(texts: dict[str, str], errors: list[str]) -> None:
    if "--cacert=/etc/etcd/tls/ca.crt" not in texts["recovery"] or "snapshot save" not in texts["recovery"]:
        errors.append("docs/common/apisix-etcd-recovery.md must document TLS etcdctl flags and snapshot save backup")
    code_blocks = "\n".join(re.findall(r"```[^\n]*\n(.*?)```", texts["recovery"], flags=re.S))
    if re.search(r"kubectl[^\n]*\bcp\b[^\n]*(?:apisix-etcd|ETCD_POD|/var/etcd/data)", code_blocks):
        errors.append("docs/common/apisix-etcd-recovery.md must not use kubectl cp against apisix-etcd (image has no tar)")
    if "against the in-pod" in texts["recovery"].lower():
        errors.append("docs/common/apisix-etcd-recovery.md must not compare two separate snapshots against each other")

    rollout_sh = _strip_comments(texts["rollout_sh"])
    if not re.search(r"(?m)^\s*set\s+-euo\s+pipefail\b", rollout_sh):
        errors.append("scripts/ops/apisix-etcd-tls-rollout.sh must set -euo pipefail")
    if not re.search(r"(?m)^\s*umask\s+077\b", rollout_sh):
        errors.append("scripts/ops/apisix-etcd-tls-rollout.sh must enforce umask 077")
    for fn in (
        "cmd_run",
        "gitea_fetch_file",
        "push_gitops_content",
        "verify_pf_listener_pid",
        "require_argocd_converged_to_gitea",
        "wait_resource_exists",
        "wait_argocd_revision",
        "wait_rollout_new_generation",
        "probe_etcd_http",
        "probe_etcd_mtls",
        "probe_route_http_code",
        "probe_routes",
        "probe_route_propagation",
    ):
        if f"{fn}()" not in rollout_sh:
            errors.append(f"scripts/ops/apisix-etcd-tls-rollout.sh missing required gate function {fn}()")
    if re.search(r"\b(BASE_SHA|STEP1_SHA|STEP2_SHA)=", rollout_sh):
        errors.append("scripts/ops/apisix-etcd-tls-rollout.sh must not default branch commit SHAs (BASE_SHA/STEP1_SHA/STEP2_SHA)")
    if re.search(r"\bcurl\b[^\n]*\s-u\s", rollout_sh):
        errors.append("scripts/ops/apisix-etcd-tls-rollout.sh must not pass credentials via curl -u argv (use curl -K -)")
    if "-K -" not in rollout_sh:
        errors.append("scripts/ops/apisix-etcd-tls-rollout.sh must pass Gitea auth via curl -K - stdin")
    if "|| printf '000'" in rollout_sh:
        errors.append("scripts/ops/apisix-etcd-tls-rollout.sh must never concatenate curl -w output with || printf '000'")
    rb_fn = re.search(r"require_argocd_converged_to_gitea\(\)\s*\{.*?\n\}", rollout_sh, flags=re.S)
    if not rb_fn:
        errors.append("scripts/ops/apisix-etcd-tls-rollout.sh missing require_argocd_converged_to_gitea() body")
    elif '"${health}" == "Healthy"' in rb_fn.group(0):
        errors.append(
            "scripts/ops/apisix-etcd-tls-rollout.sh require_argocd_converged_to_gitea() must tolerate Degraded/Progressing health (gate on Synced + revision/blob only)"
        )
    grp = re.search(r"\nget_running_pod\(\)\s*\{.*?\n\}\n", rollout_sh, flags=re.S)
    if not grp:
        errors.append("scripts/ops/apisix-etcd-tls-rollout.sh missing get_running_pod() body")
    else:
        for needle in ('if m.get("deletionTimestamp") or', "deployment.kubernetes.io/revision", 'if (m.get("labels") or {}).get("pod-template-hash") in hashes:'):
            if needle not in grp.group(0):
                errors.append(
                    f"scripts/ops/apisix-etcd-tls-rollout.sh get_running_pod() must only return a Ready, non-terminating pod of the current ReplicaSet (missing {needle!r})"
                )
    for line in rollout_sh.splitlines():
        if "delete apisixroute" in line and "--timeout=" not in line:
            errors.append(f"scripts/ops/apisix-etcd-tls-rollout.sh kubectl delete apisixroute missing --timeout=: {line.strip()}")

    for py_fn in ("def patch_infra_step1(", "def patch_infra_step2(", "def patch_apisix_step1("):
        if py_fn not in texts["patch_py"]:
            errors.append(f"scripts/ops/lib/apisix-etcd-tls-patch.py missing {py_fn}")

    runbook_low = texts["runbook"].lower()
    for needle in (
        "apisix-etcd-tls",
        "apisix-etcd-client-tls",
        "getcertificate",
        "rollback-step2",
        "rollback-step1",
        "8760h",
        "scripts/ops/apisix-etcd-tls-rollout.sh",
        "run step1",
        "run step2",
        "verify-renewal",
        "cmctl renew",
        "trust bundle",
    ):
        if needle not in runbook_low:
            errors.append(f"docs/runbooks/apisix-etcd-tls.md missing {needle!r}")
    if "cat old_ca.crt new_ca.crt" in runbook_low or "ca-bundle-old-first" in runbook_low:
        errors.append("docs/runbooks/apisix-etcd-tls.md must not concatenate old+new Root CA into signer tls.crt")

    if "check R400 " not in texts["reg"] or "check-apisix-etcd-mtls.py --mutation-verify" not in texts["reg"]:
        errors.append("regression-check-kakao.sh must wire R400 with --mutation-verify")


def check(texts: dict[str, str]) -> list[str]:
    errors: list[str] = []
    server_dns = _check_infra(texts["infra"], errors)
    _check_apisix_gitops(texts["apisix"], server_dns, errors)
    _check_bootstrap(texts["net_sh"], errors)
    _check_docs_and_wiring(texts, errors)
    return errors


def _find_apisix_chart() -> Path | None:
    for base in (ROOT, ROOT.parent / "narwhal", ROOT.parents[2]):
        matches = sorted(glob.glob(str(base / "narwhal-airgap-bundle-*/charts/apisix-2.13.0.tgz")))
        if matches:
            return Path(matches[0])
    return None


def verify_helm_renders() -> str:
    if not shutil.which("helm"):
        return "helm renders SKIPPED (helm not installed)"

    infra_out = subprocess.run(
        [
            "helm", "template", "narwhal-platform", str(ROOT / "gitops/charts/narwhal-platform"),
            "--set", "baseDomain=local.narwhal.internal",
            "--show-only", "templates/apisix-infra.yaml",
        ],
        capture_output=True, text=True, check=True,
    ).stdout
    errs: list[str] = []
    server_dns = _check_infra(infra_out, errs)
    if errs:
        raise AssertionError("helm rendered apisix-infra.yaml failed:\n" + "\n".join(errs))

    chart_tgz = _find_apisix_chart()
    for provider, domain in (("vagrant", "local.narwhal.internal"), ("kakao", "kakao.narwhal.internal")):
        helm_cmd = [
            "helm", "template", "narwhal-apps", str(ROOT / "gitops/charts/narwhal-apps"),
            "--set", f"provider={provider}",
            "--set", f"baseDomain={domain}",
            "--show-only", "templates/apisix.yaml",
        ]
        # D-ETCD-MTLS-KAKAO-CSR-NODES: main (#825/R412) added kubelet-csr-approver.yaml which
        # fails helm template for provider=kakao when kubeletCsrNodes is empty (Helm evaluates
        # all templates before --show-only). Cost: synthetic RFC 1918 node map for offline render;
        # escape hatch: remove if kubelet-csr-approver stops requiring kubeletCsrNodes on kakao.
        if provider == "kakao":
            helm_cmd.extend(["--set-json", 'kubeletCsrNodes={"host-172-16-0-10":"172.16.0.10"}'])
        app_out = subprocess.run(
            helm_cmd,
            capture_output=True, text=True, check=True,
        ).stdout
        errs = []
        _check_apisix_gitops(app_out, server_dns, errs)
        if errs:
            raise AssertionError(f"helm rendered apisix.yaml ({provider}) failed:\n" + "\n".join(errs))

        if chart_tgz:
            vals = yaml.safe_load(app_out)["spec"]["source"]["helm"]["valuesObject"]
            with tempfile.NamedTemporaryFile("w", suffix=".yaml") as f:
                yaml.dump(vals, f)
                f.flush()
                rendered = subprocess.run(
                    [
                        "helm", "template", "apisix", str(chart_tgz),
                        "-n", "platform-system", "-f", f.name,
                        "--show-only", "templates/configmap.yaml",
                        "--show-only", "templates/deployment.yaml",
                    ],
                    capture_output=True, text=True, check=True,
                ).stdout
            docs = [d for d in yaml.safe_load_all(rendered) if isinstance(d, dict)]
            cm = next(d for d in docs if d.get("kind") == "ConfigMap")
            cfg = yaml.safe_load(cm["data"]["config.yaml"])
            assert cfg["deployment"]["etcd"]["host"] == [EXPECTED_ETCD_URL]
            assert cfg["deployment"]["etcd"]["tls"]["verify"] is True
            assert cfg["deployment"]["etcd"]["tls"]["cert"] == EXPECTED_CLIENT_CERT
            assert cfg["deployment"]["etcd"]["tls"]["key"] == EXPECTED_CLIENT_KEY
            assert cfg["deployment"]["etcd"]["tls"]["sni"] == EXPECTED_ETCD_HOST
            assert cfg["apisix"]["ssl"]["ssl_trusted_certificate"] == EXPECTED_CA_PATH
            dep = next(d for d in docs if d.get("kind") == "Deployment")
            mounts = {m["mountPath"]: m for m in dep["spec"]["template"]["spec"]["containers"][0]["volumeMounts"]}
            assert mounts["/etc/apisix/etcd-tls"]["readOnly"] is True
            assert mounts["/usr/local/apisix/conf/cert/narwhal"]["readOnly"] is True

    return "helm renders (vagrant+kakao" + ("+apisix-2.13.0.tgz)" if chart_tgz else ")")


MUTATIONS: list[tuple[str, str, str, str]] = [
    ("keep dual-stack http+https in final state", "infra", "            - --listen-client-urls=https://0.0.0.0:2379", "            - --listen-client-urls=http://0.0.0.0:2379,https://0.0.0.0:2379"),
    ("revert listen-client-urls to plain http", "infra", "            - --listen-client-urls=https://0.0.0.0:2379", "            - --listen-client-urls=http://0.0.0.0:2379"),
    ("disable client-cert-auth", "infra", "            - --client-cert-auth=true", "            - --client-cert-auth=false"),
    ("drop trusted-ca-file", "infra", "            - --trusted-ca-file=/etc/etcd/tls/ca.crt\n", ""),
    ("add --listen-client-http-urls plaintext hole", "infra", "            - --listen-client-urls=https://0.0.0.0:2379\n", "            - --listen-client-urls=https://0.0.0.0:2379\n            - --listen-client-http-urls=http://0.0.0.0:23799\n"),
    ("mount apisix-etcd-tls writable", "infra", "            - name: tls\n              mountPath: /etc/etcd/tls\n              readOnly: true", "            - name: tls\n              mountPath: /etc/etcd/tls\n              readOnly: false"),
    ("revert readinessProbe to plain HTTP etcdctl", "infra", "                - --endpoints=https://127.0.0.1:2379\n", "                - --endpoints=http://127.0.0.1:2379\n"),
    ("drop client auth EKU from apisix-etcd-tls", "infra", "    - server auth\n    - client auth\n", "    - server auth\n"),
    ("drop 127.0.0.1 IP SAN from apisix-etcd-tls", "infra", "  ipAddresses:\n    - 127.0.0.1\n", ""),
    ("drop duration on apisix-etcd-tls", "infra", "  duration: 8760h\n  renewBefore: 720h\n---", "  renewBefore: 720h\n---"),
    ("grant server auth to client cert", "infra", "  usages:\n    - digital signature\n    - key encipherment\n    - client auth\n", "  usages:\n    - digital signature\n    - key encipherment\n    - client auth\n    - server auth\n"),
    ("drop sync-wave -1 on apisix-etcd-tls", "infra", '  name: apisix-etcd-tls\n  namespace: platform-system\n  annotations:\n    argocd.argoproj.io/sync-wave: "-1"', '  name: apisix-etcd-tls\n  namespace: platform-system'),
    ("switch apisix.yaml etcd host back to http", "apisix", '                    - "https://apisix-etcd.platform-system.svc.cluster.local:2379"', '                    - "http://apisix-etcd.platform-system.svc.cluster.local:2379"'),
    ("disable etcd TLS verify in apisix.yaml", "apisix", "                    verify: true", "                    verify: false"),
    ("mismatched etcd SNI in apisix.yaml", "apisix", '                    sni: "apisix-etcd.platform-system.svc.cluster.local"', '                    sni: "wrong.example.invalid"'),
    ("mount apisix-etcd-client-tls writable in apisix.yaml", "apisix", "          - name: apisix-etcd-client-tls\n            mountPath: /etc/apisix/etcd-tls\n            readOnly: true", "          - name: apisix-etcd-client-tls\n            mountPath: /etc/apisix/etcd-tls"),
    ("make apisix-etcd-client-tls optional in apisix.yaml", "apisix", "          - name: apisix-etcd-client-tls\n            secret:\n              secretName: apisix-etcd-client-tls", "          - name: apisix-etcd-client-tls\n            secret:\n              secretName: apisix-etcd-client-tls\n              optional: true"),
    ("expose Root CA tls.key in narwhal-root-ca volume", "apisix", "              items:\n                - key: tls.crt\n                  path: tls.crt\n", ""),
    ("revert externalEtcd.host to http in apisix.yaml", "apisix", '            - "https://apisix-etcd.platform-system.svc.cluster.local:2379"', '            - "http://apisix-etcd.platform-system.svc.cluster.local:2379"'),
    ("skip verify in 08-1-networking.sh yq patch", "net_sh", ".deployment.etcd.tls.verify = true", ".deployment.etcd.tls.verify = false"),
    ("swallow apisix-infra apply errors in 08-1-networking.sh", "net_sh", '--set baseDomain="${DOMAIN}" --show-only templates/apisix-infra.yaml | kubectl apply -f -; then', '--set baseDomain="${DOMAIN}" --show-only templates/apisix-infra.yaml | kubectl apply -f - || true; then'),
    ("drop fail-closed exit on apisix-infra retry exhaustion in 08-1-networking.sh", "net_sh", '  echo "ERROR: apisix-infra.yaml apply failed after 5 attempts." >&2\n  exit 1', '  echo "ERROR: apisix-infra.yaml apply failed after 5 attempts." >&2'),
    ("swallow apisix-etcd wait errors in 08-1-networking.sh", "net_sh", 'if kubectl wait --for=condition=Available deployment/apisix-etcd -n platform-system --timeout=180s; then', 'if kubectl wait --for=condition=Available deployment/apisix-etcd -n platform-system --timeout=180s || true; then'),
    ("drop fail-closed exit on apisix-etcd wait retry exhaustion in 08-1-networking.sh", "net_sh", '  echo "ERROR: deployment/apisix-etcd not Available after 3 attempts." >&2\n  exit 1', '  echo "ERROR: deployment/apisix-etcd not Available after 3 attempts." >&2'),
    ("drop apisix-etcd-client-tls wait in 08-1-networking.sh", "net_sh", "for _cert in narwhal-wildcard-tls apisix-etcd-tls apisix-etcd-client-tls; do", "for _cert in narwhal-wildcard-tls apisix-etcd-tls; do"),
    ("weaken Ready=True check in 08-1-networking.sh cert wait loop", "net_sh", '    if [ "${_STATUS}" = "True" ]; then\n      echo "${_cert} Ready"', '    if [ -n "${_STATUS}" ]; then\n      echo "${_cert} Ready"'),
    ("invert Ready comparison = to != in 08-1-networking.sh cert wait loop", "net_sh", '    if [ "${_STATUS}" = "True" ]; then\n      echo "${_cert} Ready"', '    if [ "${_STATUS}" != "True" ]; then\n      echo "${_cert} Ready"'),
    ("drop timeout exit 1 in 08-1-networking.sh cert wait loop", "net_sh", '      echo "ERROR: ${_cert} Certificate not Ready after 3 minutes" >&2\n      exit 1', '      echo "ERROR: ${_cert} Certificate not Ready after 3 minutes" >&2\n      break'),
    ("reintroduce http://apisix-etcd in 08-1-networking.sh", "net_sh", '    - "https://apisix-etcd.platform-system.svc.cluster.local:2379"', '    - "http://apisix-etcd.platform-system.svc.cluster.local:2379"'),
    ("reintroduce kubectl cp against apisix-etcd in recovery doc", "recovery", "etcdctl snapshot status /var/etcd/data/pre-tls-backup.db --write-out=table", "kubectl -n platform-system cp ${ETCD_POD}:/var/etcd/data/pre-tls-backup.db /tmp/b.db\netcdctl snapshot status /var/etcd/data/pre-tls-backup.db --write-out=table"),
    ("reintroduce invalid old+new CA concatenation in runbook", "runbook", "trust bundle", "cat old_ca.crt new_ca.crt > ca-bundle-old-first.crt (trust bundle)"),
    ("drop wait_resource_exists gate from rollout script", "rollout_sh", "wait_resource_exists()", "wait_resource_removed()"),
    ("drop umask 077 from rollout script", "rollout_sh", "umask 077", "umask 022"),
    ("drop cmd_run orchestrator from rollout script", "rollout_sh", "cmd_run()", "cmd_noop()"),
    ("reintroduce BASE_SHA default in rollout script", "rollout_sh", 'CERT_SOURCE="${CERT_SOURCE:-${REPO_ROOT}/gitops/${FILE_INFRA}}"', 'BASE_SHA="${BASE_SHA:-c266e85b}"\nCERT_SOURCE="${CERT_SOURCE:-${REPO_ROOT}/gitops/${FILE_INFRA}}"'),
    ("reintroduce curl -u argv auth in rollout script", "rollout_sh", 'curl -sf -m 15 -K - "http://127.0.0.1:${GITEA_PF_PORT}${api_path}"', 'curl -sf -m 15 -u "gitea-admin:${pw}" "http://127.0.0.1:${GITEA_PF_PORT}${api_path}"'),
    ("drop require_argocd_converged_to_gitea from rollout script", "rollout_sh", "require_argocd_converged_to_gitea()", "require_argocd_skipped()"),
    ("block rollback on Degraded ArgoCD health in rollout script", "rollout_sh", '[[ "${sync}" == "Synced" && "${rev}" == "${gitea_head}" ]]', '[[ "${sync}" == "Synced" && "${health}" == "Healthy" && "${rev}" == "${gitea_head}" ]]'),
    ("drop push_gitops_content blob guard from rollout script", "rollout_sh", "push_gitops_content()", "push_gitops_blind()"),
    ("drop verify_pf_listener_pid from rollout script", "rollout_sh", "verify_pf_listener_pid()", "verify_pf_skipped()"),
    ("let get_running_pod return terminating pods", "rollout_sh", 'if m.get("deletionTimestamp") or', 'if False or'),
    ("let get_running_pod ignore the current ReplicaSet", "rollout_sh", 'if (m.get("labels") or {}).get("pod-template-hash") in hashes:', 'if True:'),
    ("drop patch_infra_step1 from hunk patcher", "patch_py", "def patch_infra_step1(", "def patch_infra_removed("),
    ("drop R400 wiring", "reg", "check R400 ", "check R9999 "),
]


def _mutate_move_cert_loop_after_apisix(net_sh: str) -> str:
    extracted = _extract_for_loop(net_sh, r"for\s+_cert\s+in\s+([^;]+);\s*do\b")
    if not extracted:
        raise ValueError("cert wait loop not found in 08-1-networking.sh")
    start, end, _, block = extracted
    without_loop = net_sh[:start] + net_sh[end:]
    anchor = 'echo "APISIX installed"'
    if anchor not in without_loop:
        raise ValueError("APISIX installed anchor not found in 08-1-networking.sh")
    return without_loop.replace(anchor, anchor + "\n" + block, 1)


CUSTOM_MUTATIONS: list[tuple[str, str, Callable[[str], str]]] = [
    ("move cert wait loop after APISIX install in 08-1-networking.sh", "net_sh", _mutate_move_cert_loop_after_apisix),
]


def verify_rollout_script_tests() -> str:
    test_script = ROOT / "scripts/test/lib/test-apisix-etcd-tls-rollout.sh"
    if not test_script.is_file():
        raise AssertionError(f"missing offline rollout test script: {test_script}")
    res = subprocess.run(
        ["bash", str(test_script)],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        raise AssertionError(
            f"offline rollout gate tests failed (rc={res.returncode}):\n{res.stdout}\n{res.stderr}"
        )
    return "rollout-script offline gate suite (19 suites + 3 mutation self-checks)"


def main() -> int:
    texts = {k: p.read_text(encoding="utf-8") for k, p in FILES.items()}
    errors = check(texts)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1

    render_note = verify_helm_renders()
    rollout_note = verify_rollout_script_tests()

    if "--mutation-verify" in sys.argv:
        for name, key, old, new in MUTATIONS:
            mutated = copy.deepcopy(texts)
            if old not in mutated[key]:
                print(f"FAIL: mutation target not found for {name}", file=sys.stderr)
                return 1
            mutated[key] = mutated[key].replace(old, new, 1)
            if not check(mutated):
                print(f"FAIL: mutation not rejected: {name}", file=sys.stderr)
                return 1
        for name, key, fn in CUSTOM_MUTATIONS:
            mutated = copy.deepcopy(texts)
            mutated[key] = fn(mutated[key])
            if not check(mutated):
                print(f"FAIL: mutation not rejected: {name}", file=sys.stderr)
                return 1
        total_mutations = len(MUTATIONS) + len(CUSTOM_MUTATIONS)
        print(f"PASS: R400 KISA-ETCD-02 Stage 2 apisix-etcd mTLS + {render_note} + {rollout_note} ({total_mutations} mutations rejected)")
        return 0

    print(f"PASS: R400 KISA-ETCD-02 Stage 2 apisix-etcd mTLS + {render_note} + {rollout_note}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
