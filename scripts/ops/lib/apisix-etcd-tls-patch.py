#!/usr/bin/env python3
"""Surgical etcd/TLS hunk patcher and structural validator for live Gitea GitOps files.

D-ETCD-MTLS-HUNK-PATCH: patches ONLY the etcd/TLS hunks onto the CURRENT live Gitea
content of apisix-infra.yaml and apisix.yaml (extracting the two Certificate specs from
the tracked repo apisix-infra.yaml as a single source of truth), so staged rollout works
after squash-merge with zero branch SHA defaults and preserves any unrelated edits on main.
Cost: fails closed if an expected etcd/TLS anchor line changed shape on main.
Escape hatch: inspect diff and update the live file or patcher anchors before retrying.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

import yaml

ETCD_HOST = "apisix-etcd.platform-system.svc.cluster.local"
ETCD_HTTP_URL = f"http://{ETCD_HOST}:2379"
ETCD_HTTPS_URL = f"https://{ETCD_HOST}:2379"
EXPECTED_CA_PATH = "/usr/local/apisix/conf/cert/narwhal/tls.crt"
EXPECTED_CLIENT_CERT = "/etc/apisix/etcd-tls/tls.crt"
EXPECTED_CLIENT_KEY = "/etc/apisix/etcd-tls/tls.key"


def _die(msg: str) -> None:
    print(f"ERROR: apisix-etcd-tls-patch: {msg}", file=sys.stderr)
    raise SystemExit(1)


def _split_yaml_docs(text: str) -> list[str]:
    """Split multi-doc YAML preserving comments and exact formatting per document."""
    lines = text.splitlines(keepends=True)
    docs: list[str] = []
    cur: list[str] = []
    for line in lines:
        if re.match(r"^---\s*$", line):
            if cur:
                docs.append("".join(cur))
                cur = []
            cur.append(line)
        else:
            cur.append(line)
    if cur:
        docs.append("".join(cur))
    return docs


def _parse_infra_docs(text: str) -> list[dict]:
    cleaned = re.sub(r"\{\{.*?\}\}", "local.narwhal.internal", text)
    try:
        return [d for d in yaml.safe_load_all(cleaned) if isinstance(d, dict)]
    except yaml.YAMLError as exc:
        _die(f"invalid YAML in apisix-infra.yaml: {exc}")
        raise


def _parse_apisix_values(text: str) -> dict:
    cleaned = re.sub(r"\{\{-?\s*/\*.*?\*/\s*-?\}\}", "", text, flags=re.S)
    cleaned = re.sub(r"(?m)^\s*\{\{-?\s*(?:if|else|end)\b.*?-?\}\}\s*$", "", cleaned)
    cleaned = re.sub(r"\{\{.*?\}\}", "placeholder", cleaned)
    try:
        doc = yaml.safe_load(cleaned)
    except yaml.YAMLError as exc:
        _die(f"invalid YAML in apisix.yaml: {exc}")
        raise
    if not isinstance(doc, dict):
        _die("apisix.yaml did not parse as a YAML mapping")
    return (doc.get("spec") or {}).get("source", {}).get("helm", {}).get("valuesObject") or {}


def _sub_once(text: str, pattern: str, repl: str, desc: str) -> str:
    matches = list(re.finditer(pattern, text, flags=re.M))
    if len(matches) != 1:
        _die(f"expected exactly 1 match for {desc}, found {len(matches)}")
    return re.sub(pattern, repl, text, count=1, flags=re.M)


def _extract_cert_docs(cert_source: Path) -> list[str]:
    if not cert_source.is_file():
        _die(f"certificate source file not found: {cert_source}")
    raw = cert_source.read_text(encoding="utf-8")
    wanted: dict[str, str] = {}
    for chunk in _split_yaml_docs(raw):
        parsed = _parse_infra_docs(chunk)
        if len(parsed) != 1:
            continue
        doc = parsed[0]
        meta = doc.get("metadata") or {}
        if doc.get("kind") == "Certificate" and meta.get("namespace") == "platform-system":
            name = meta.get("name")
            if name in ("apisix-etcd-tls", "apisix-etcd-client-tls"):
                doc_txt = chunk if chunk.startswith("---") else "---\n" + chunk
                if not doc_txt.endswith("\n"):
                    doc_txt += "\n"
                wanted[name] = doc_txt
    for req in ("apisix-etcd-tls", "apisix-etcd-client-tls"):
        if req not in wanted:
            _die(f"certificate source {cert_source} missing Certificate platform-system/{req}")
    return [wanted["apisix-etcd-tls"], wanted["apisix-etcd-client-tls"]]


def _validate_certs(docs: list[dict]) -> None:
    certs = {
        (d.get("metadata") or {}).get("name"): d
        for d in docs
        if d.get("kind") == "Certificate"
        and (d.get("metadata") or {}).get("namespace") == "platform-system"
    }
    for cname in ("apisix-etcd-tls", "apisix-etcd-client-tls"):
        cert = certs.get(cname)
        if not cert:
            _die(f"validated infra missing Certificate/{cname}")
        ann = (cert.get("metadata") or {}).get("annotations") or {}
        if ann.get("argocd.argoproj.io/sync-wave") != "-1":
            _die(f"Certificate/{cname} missing sync-wave '-1'")
        spec = cert.get("spec") or {}
        if spec.get("duration") != "8760h" or spec.get("renewBefore") != "720h":
            _die(f"Certificate/{cname} invalid duration/renewBefore")
        usages = set(spec.get("usages") or [])
        if cname == "apisix-etcd-tls":
            if "server auth" not in usages or "client auth" not in usages:
                _die("Certificate/apisix-etcd-tls must include server auth and client auth")
            if "127.0.0.1" not in set(spec.get("ipAddresses") or []):
                _die("Certificate/apisix-etcd-tls missing 127.0.0.1 ipAddress")
            if ETCD_HOST not in set(spec.get("dnsNames") or []):
                _die(f"Certificate/apisix-etcd-tls missing dnsName {ETCD_HOST}")
        else:
            if "client auth" not in usages or "server auth" in usages:
                _die("Certificate/apisix-etcd-client-tls must be client auth only")


def _validate_infra(text: str, mode: str) -> None:
    docs = _parse_infra_docs(text)
    _validate_certs(docs)

    deps = [
        d for d in docs
        if d.get("kind") == "Deployment"
        and (d.get("metadata") or {}).get("namespace") == "platform-system"
        and (d.get("metadata") or {}).get("name") == "apisix-etcd"
    ]
    if len(deps) != 1:
        _die(f"expected 1 Deployment platform-system/apisix-etcd, found {len(deps)}")
    pod_spec = (deps[0].get("spec") or {}).get("template", {}).get("spec") or {}
    c = next((x for x in (pod_spec.get("containers") or []) if x.get("name") == "etcd"), None)
    if not c:
        _die("Deployment/apisix-etcd missing container 'etcd'")
    tokens = [str(x) for x in (c.get("command") or []) + (c.get("args") or [])]

    expected_listen = (
        "--listen-client-urls=http://0.0.0.0:2379,https://0.0.0.0:2379"
        if mode == "dual"
        else "--listen-client-urls=https://0.0.0.0:2379"
    )
    if expected_listen not in tokens:
        _die(f"apisix-etcd missing {expected_listen}")
    if mode == "https-only" and any("http://0.0.0.0:2379" in t for t in tokens):
        _die("apisix-etcd still contains http://0.0.0.0:2379 in step2 mode")
    for req in (
        f"--advertise-client-urls={ETCD_HTTPS_URL}",
        "--cert-file=/etc/etcd/tls/tls.crt",
        "--key-file=/etc/etcd/tls/tls.key",
        "--trusted-ca-file=/etc/etcd/tls/ca.crt",
        "--client-cert-auth=true",
    ):
        if req not in tokens:
            _die(f"apisix-etcd missing required flag {req}")

    mounts = {m.get("mountPath"): m for m in (c.get("volumeMounts") or []) if isinstance(m, dict)}
    tls_m = mounts.get("/etc/etcd/tls") or {}
    if tls_m.get("name") != "tls" or tls_m.get("readOnly") is not True:
        _die("apisix-etcd missing readOnly /etc/etcd/tls volumeMount")
    vols = {v.get("name"): v for v in (pod_spec.get("volumes") or []) if isinstance(v, dict)}
    tls_sec = (vols.get("tls") or {}).get("secret") or {}
    if tls_sec.get("secretName") != "apisix-etcd-tls" or tls_sec.get("optional") is True:
        _die("apisix-etcd missing required apisix-etcd-tls secret volume")
    probe_cmd = (((c.get("readinessProbe") or {}).get("exec") or {}).get("command") or [])
    for tok in (
        "--endpoints=https://127.0.0.1:2379",
        "--cacert=/etc/etcd/tls/ca.crt",
        "--cert=/etc/etcd/tls/tls.crt",
        "--key=/etc/etcd/tls/tls.key",
    ):
        if tok not in probe_cmd:
            _die(f"apisix-etcd readinessProbe missing {tok}")


def patch_infra_step1(raw: str, cert_source: Path) -> str:
    docs = _split_yaml_docs(raw)
    if not docs:
        _die("live apisix-infra.yaml is empty")
    for d in _parse_infra_docs(raw):
        if d.get("kind") == "Certificate" and (d.get("metadata") or {}).get("name") in (
            "apisix-etcd-tls",
            "apisix-etcd-client-tls",
        ):
            _die("live apisix-infra.yaml already defines apisix-etcd TLS Certificates (not pre-TLS)")

    dep_idx = -1
    for i, chunk in enumerate(docs):
        parsed = _parse_infra_docs(chunk)
        if (
            len(parsed) == 1
            and parsed[0].get("kind") == "Deployment"
            and (parsed[0].get("metadata") or {}).get("name") == "apisix-etcd"
            and (parsed[0].get("metadata") or {}).get("namespace") == "platform-system"
        ):
            dep_idx = i
            break
    if dep_idx < 0:
        _die("live apisix-infra.yaml missing Deployment platform-system/apisix-etcd")

    dep = docs[dep_idx]
    if "--client-cert-auth" in dep or "--cert-file=" in dep:
        _die("live Deployment/apisix-etcd already has TLS flags (not pre-TLS)")

    dep = _sub_once(
        dep,
        r"^([ \t]*)- --listen-client-urls=http://0\.0\.0\.0:2379[ \t]*$",
        r"\1- --listen-client-urls=http://0.0.0.0:2379,https://0.0.0.0:2379",
        "pre-TLS --listen-client-urls",
    )
    dep = _sub_once(
        dep,
        r"^([ \t]*)- --advertise-client-urls=http://apisix-etcd\.platform-system\.svc\.cluster\.local:2379[ \t]*$",
        rf"\1- --advertise-client-urls={ETCD_HTTPS_URL}",
        "pre-TLS --advertise-client-urls",
    )
    dep = _sub_once(
        dep,
        r"^([ \t]*)- --initial-cluster-state=new[ \t]*$",
        (
            r"\1- --initial-cluster-state=new\n"
            r"\1- --cert-file=/etc/etcd/tls/tls.crt\n"
            r"\1- --key-file=/etc/etcd/tls/tls.key\n"
            r"\1- --trusted-ca-file=/etc/etcd/tls/ca.crt\n"
            r"\1- --client-cert-auth=true"
        ),
        "--initial-cluster-state=new anchor",
    )
    dep = _sub_once(
        dep,
        r"^([ \t]*)- name: data\n([ \t]*)mountPath: /var/etcd/data[ \t]*$",
        (
            r"\1- name: data\n"
            r"\2mountPath: /var/etcd/data\n"
            r"\1- name: tls\n"
            r"\2mountPath: /etc/etcd/tls\n"
            r"\2readOnly: true"
        ),
        "etcd /var/etcd/data volumeMount anchor",
    )
    dep = _sub_once(
        dep,
        r'^([ \t]*)command:\s*\["etcdctl",\s*"endpoint",\s*"health"\][ \t]*$',
        (
            r"\1command:\n"
            r"\1  - etcdctl\n"
            r"\1  - --endpoints=https://127.0.0.1:2379\n"
            r"\1  - --cacert=/etc/etcd/tls/ca.crt\n"
            r"\1  - --cert=/etc/etcd/tls/tls.crt\n"
            r"\1  - --key=/etc/etcd/tls/tls.key\n"
            r"\1  - endpoint\n"
            r"\1  - health"
        ),
        "pre-TLS etcdctl readinessProbe command",
    )
    dep = _sub_once(
        dep,
        r"^([ \t]*)- name: data\n([ \t]*)persistentVolumeClaim:\n([ \t]*)claimName: apisix-etcd-data[ \t]*$",
        (
            r"\1- name: data\n"
            r"\2persistentVolumeClaim:\n"
            r"\3claimName: apisix-etcd-data\n"
            r"\1- name: tls\n"
            r"\2secret:\n"
            r"\3secretName: apisix-etcd-tls"
        ),
        "apisix-etcd-data volume anchor",
    )
    if not dep.endswith("\n"):
        dep += "\n"

    cert_docs = _extract_cert_docs(cert_source)
    out_docs = docs[:dep_idx] + [dep] + cert_docs + docs[dep_idx + 1:]
    result = "".join(out_docs)
    _validate_infra(result, "dual")
    return result


def patch_infra_step2(raw: str) -> str:
    docs = _split_yaml_docs(raw)
    dep_idx = -1
    for i, chunk in enumerate(docs):
        parsed = _parse_infra_docs(chunk)
        if (
            len(parsed) == 1
            and parsed[0].get("kind") == "Deployment"
            and (parsed[0].get("metadata") or {}).get("name") == "apisix-etcd"
            and (parsed[0].get("metadata") or {}).get("namespace") == "platform-system"
        ):
            dep_idx = i
            break
    if dep_idx < 0:
        _die("live apisix-infra.yaml missing Deployment platform-system/apisix-etcd")

    docs[dep_idx] = _sub_once(
        docs[dep_idx],
        r"^([ \t]*)- --listen-client-urls=http://0\.0\.0\.0:2379,https://0\.0\.0\.0:2379[ \t]*$",
        r"\1- --listen-client-urls=https://0.0.0.0:2379",
        "step1 dual-stack --listen-client-urls",
    )
    result = "".join(docs)
    _validate_infra(result, "https-only")
    return result


def _validate_apisix(text: str) -> None:
    vals = _parse_apisix_values(text)
    full_cfg = (((vals.get("apisix") or {}).get("fullCustomConfig") or {}).get("config") or {})
    ssl_ca = (((full_cfg.get("apisix") or {}).get("ssl") or {}).get("ssl_trusted_certificate"))
    if ssl_ca != EXPECTED_CA_PATH:
        _die(f"apisix.yaml ssl_trusted_certificate={ssl_ca!r}, want {EXPECTED_CA_PATH!r}")
    etcd_cfg = ((full_cfg.get("deployment") or {}).get("etcd") or {})
    if etcd_cfg.get("host") != [ETCD_HTTPS_URL]:
        _die(f"apisix.yaml deployment.etcd.host={etcd_cfg.get('host')!r}, want [{ETCD_HTTPS_URL!r}]")
    tls = etcd_cfg.get("tls") or {}
    if (
        tls.get("cert") != EXPECTED_CLIENT_CERT
        or tls.get("key") != EXPECTED_CLIENT_KEY
        or tls.get("verify") is not True
        or tls.get("sni") != ETCD_HOST
    ):
        _die(f"apisix.yaml deployment.etcd.tls mismatch: {tls!r}")
    if (vals.get("externalEtcd") or {}).get("host") != [ETCD_HTTPS_URL]:
        _die("apisix.yaml externalEtcd.host mismatch")
    vols = {v.get("name"): v for v in (vals.get("extraVolumes") or []) if isinstance(v, dict)}
    ca_sec = (vols.get("narwhal-root-ca") or {}).get("secret") or {}
    if ca_sec.get("secretName") != "narwhal-root-ca-secret" or ca_sec.get("items") != [
        {"key": "tls.crt", "path": "tls.crt"}
    ]:
        _die("apisix.yaml narwhal-root-ca must project ONLY tls.crt")
    cli_sec = (vols.get("apisix-etcd-client-tls") or {}).get("secret") or {}
    if cli_sec.get("secretName") != "apisix-etcd-client-tls" or cli_sec.get("optional") is True:
        _die("apisix.yaml missing required apisix-etcd-client-tls secret volume")
    mounts = {m.get("mountPath"): m for m in (vals.get("extraVolumeMounts") or []) if isinstance(m, dict)}
    cli_m = mounts.get("/etc/apisix/etcd-tls") or {}
    if cli_m.get("name") != "apisix-etcd-client-tls" or cli_m.get("readOnly") is not True:
        _die("apisix.yaml missing readOnly /etc/apisix/etcd-tls mount")


def patch_apisix_step1(raw: str) -> str:
    if "apisix-etcd-client-tls" in raw or ETCD_HTTPS_URL in raw:
        _die("live apisix.yaml already references apisix-etcd-client-tls or https:// apisix-etcd (not pre-TLS)")

    out = _sub_once(
        raw,
        (
            r"^([ \t]*)- name: narwhal-root-ca\n"
            r"([ \t]*)secret:\n"
            r"([ \t]*)secretName: narwhal-root-ca-secret\n"
            r"((?:[ \t]*optional: (?:true|false)\n)?)"
        ),
        (
            r"\1- name: narwhal-root-ca\n"
            r"\2secret:\n"
            r"\3secretName: narwhal-root-ca-secret\n"
            r"\4"
            r"\3items:\n"
            r"\3  - key: tls.crt\n"
            r"\3    path: tls.crt\n"
            r"\1- name: apisix-etcd-client-tls\n"
            r"\2secret:\n"
            r"\3secretName: apisix-etcd-client-tls\n"
        ),
        "narwhal-root-ca extraVolumes entry",
    )
    out = _sub_once(
        out,
        (
            r"^([ \t]*)- name: narwhal-root-ca\n"
            r"([ \t]*)mountPath: /usr/local/apisix/conf/cert/narwhal\n"
            r"([ \t]*)readOnly: true[ \t]*$"
        ),
        (
            r"\1- name: narwhal-root-ca\n"
            r"\2mountPath: /usr/local/apisix/conf/cert/narwhal\n"
            r"\3readOnly: true\n"
            r"\1- name: apisix-etcd-client-tls\n"
            r"\2mountPath: /etc/apisix/etcd-tls\n"
            r"\3readOnly: true"
        ),
        "narwhal-root-ca extraVolumeMounts entry",
    )
    out = _sub_once(
        out,
        (
            r'^([ \t]*)etcd:\n'
            r'([ \t]*)host:\n'
            r'([ \t]*)- "http://apisix-etcd\.platform-system\.svc\.cluster\.local:2379"\n'
            r'([ \t]*)prefix: "/apisix"\n'
            r'([ \t]*)timeout: (\d+)[ \t]*$'
        ),
        (
            r"\1etcd:\n"
            r"\2host:\n"
            rf'\3- "{ETCD_HTTPS_URL}"' + "\n"
            r'\4prefix: "/apisix"' + "\n"
            r"\5timeout: \6\n"
            r"\2tls:\n"
            rf'\2  cert: "{EXPECTED_CLIENT_CERT}"' + "\n"
            rf'\2  key: "{EXPECTED_CLIENT_KEY}"' + "\n"
            r"\2  verify: true\n"
            rf'\2  sni: "{ETCD_HOST}"'
        ),
        "fullCustomConfig deployment.etcd block",
    )
    out = _sub_once(
        out,
        (
            r'^([ \t]*)externalEtcd:\n'
            r'([ \t]*user:[^\n]*\n)'
            r'([ \t]*)host:\n'
            r'([ \t]*)- "http://apisix-etcd\.platform-system\.svc\.cluster\.local:2379"[ \t]*$'
        ),
        (
            r"\1externalEtcd:\n"
            r"\2"
            r"\3host:\n"
            rf'\4- "{ETCD_HTTPS_URL}"'
        ),
        "externalEtcd.host block",
    )
    _validate_apisix(out)
    return out


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=("check-cert-source", "infra-step1", "infra-step2", "apisix-step1"))
    p.add_argument("--input", type=Path)
    p.add_argument("--output", type=Path)
    p.add_argument("--cert-source", type=Path)
    args = p.parse_args()

    if args.action == "check-cert-source":
        if not args.cert_source:
            _die("check-cert-source requires --cert-source")
        cert_docs = _extract_cert_docs(args.cert_source)
        _validate_certs(_parse_infra_docs("".join(cert_docs)))
        return 0

    if not args.input or not args.output:
        _die(f"{args.action} requires --input and --output")
    if not args.input.is_file():
        _die(f"input file not found: {args.input}")
    raw = args.input.read_text(encoding="utf-8")

    if args.action == "infra-step1":
        if not args.cert_source:
            _die("infra-step1 requires --cert-source")
        out = patch_infra_step1(raw, args.cert_source)
    elif args.action == "infra-step2":
        out = patch_infra_step2(raw)
    else:
        out = patch_apisix_step1(raw)

    args.output.write_text(out, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
