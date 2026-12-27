#!/usr/bin/env python3
"""R516: the Kubernetes audit log is not readable in Grafana (#1152, D-1152-TENANTS, D-1152-HIDE, D-1152-STRICT).

Usage: check-audit-tenant.py [--mutation-verify]

Reads the values as YAML, in GitOps and in the 08-2-monitoring.sh bootstrap copy:
  - Loki runs with tenants, without multi-tenant queries, and with deletion_mode filter-only;
  - every Loki destination of Alloy writes to `fake`, and the audit pipeline (and only it) moves its lines to `audit`;
  - Falcosidekick writes to `fake`; every Grafana Loki data source is fixed to `fake`, none names `audit`;
  - Grafana gives a role to cluster-admin, developer and viewer only and refuses everyone else, `guest` included;
  - loki-ingress-policy admits only the known clients (X-Scope-OrgID is no authentication);
  - the portal asks for `audit` for the audit log and `fake` for Falco events, and the GitOps pin is a release that does.
scripts/ops/hide-old-audit-log.sh is run against a stub Loki. What Loki and Grafana do with these settings was tried with
the pinned binaries by scripts/test/audit-tenant-local.py, which is not part of this suite.
"""
import copy
import http.server
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import urllib.parse
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("r457", ROOT / "scripts/test/lib/check-audit-log-pipeline.py")
r457 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r457)

APPS = "gitops/charts/narwhal-apps/templates"
FILES = {
    "loki": f"{APPS}/loki.yaml",
    "alloy": f"{APPS}/k8s-monitoring.yaml",
    "falco": f"{APPS}/falco.yaml",
    "prom": f"{APPS}/prometheus-stack.yaml",
    "ds": "gitops/resources/grafana-datasources.yaml",
    "netpol": "gitops/resources/monitoring-ingress-policy.yaml",
    "boot": "scripts/cluster/08-2-monitoring.sh",
    "audit_reader": "portal/src/lib/k8s-audit-source.ts",
    "falco_reader": "portal/src/lib/falco.ts",
    "hide": "scripts/ops/hide-old-audit-log.sh",
    "portal": "gitops/charts/narwhal-platform/templates/narwhal-portal-k8s.yaml",
}
PORTAL_FLOOR = (1, 2, 2)  # the first release that sends the tenant; an older one cannot read this Loki
PLATFORM, AUDIT = "fake", "audit"
ROLES = {"cluster-admin": "GrafanaAdmin", "developer": "Editor", "viewer": "Viewer"}
LOKI_CLIENTS = {
    ("", "alloy-logs"), ("", "waypoint"), ("", "grafana"), ("", "prometheus"), ("", "loki"),
    ("devtools", "narwhal-portal"), ("security-system", "falcosidekick"),
}


def boot_loki(text: str) -> dict:
    m = re.search(r"cat <<'LOKIVALUES' > /tmp/loki-values\.yaml\n(.*?)\nLOKIVALUES\n", text, flags=re.S)
    return yaml.safe_load(m.group(1)) if m else {}


def client(peer: dict) -> tuple[str, str]:
    ns = ((peer.get("namespaceSelector") or {}).get("matchLabels") or {}).get("kubernetes.io/metadata.name", "")
    labels = (peer.get("podSelector") or {}).get("matchLabels") or {}
    name = labels.get("app.kubernetes.io/name") or labels.get("app") or labels.get("gateway.networking.k8s.io/gateway-name") or "ANY"
    if set(peer) - {"namespaceSelector", "podSelector"} or ("namespaceSelector" in peer and not ns):
        name = "ANY"
    return ns, name


def check(t: dict[str, str]) -> list[str]:
    errors: list[str] = []

    def need(ok: bool, msg: str) -> None:
        if not ok:
            errors.append(msg)

    for label, vals in ((FILES["loki"], r457.values_object(t["loki"])), (FILES["boot"], boot_loki(t["boot"]))):
        loki = vals.get("loki") or {}
        need(loki.get("auth_enabled") is True, f"{label}: loki.auth_enabled must be true (without tenants Grafana reads the audit log)")
        need((loki.get("limits_config") or {}).get("deletion_mode") == "filter-only", f"{label}: limits_config.deletion_mode must be filter-only (a delete request must hide, not erase, audit lines)")
        need("multi_tenant_queries_enabled" not in yaml.safe_dump(vals) and "multi-tenant-queries" not in yaml.safe_dump(vals), f"{label}: multi-tenant queries must stay off")

    for label, vals in ((FILES["alloy"], r457.values_object(t["alloy"])), (FILES["boot"], r457.boot_values(t["boot"]))):
        for name, dest in (vals.get("destinations") or {}).items():
            if dest.get("type") == "loki":
                need(dest.get("tenantId") == PLATFORM, f"{label}: Loki destination {name} must have tenantId {PLATFORM}")
                need((dest.get("secret") or {}).get("embed") is True, f"{label}: Loki destination {name} needs secret.embed: true (else the chart reads tenantId from a Secret, which alloy-logs has no right to, and no log is shipped)")
        extra = r457.collector(vals).get("extraConfig") or ""
        code = re.sub(r"`.*?`", "``", re.sub(r"^\s*//.*$", "", extra, flags=re.M), flags=re.S)
        proc = re.sub(r"^\s*//.*$", "", r457.audit_blocks(extra).get("loki.process", ""), flags=re.M)
        stages = re.findall(r'stage\.tenant \{\s*value\s*=\s*"([^"]*)"\s*\}', proc)
        source = re.sub(r"^\s*//.*$", "", r457.audit_blocks(extra).get("loki.source.file", ""), flags=re.M)
        forward = re.findall(r"forward_to\s*=\s*\[([^\]]*)\]", source)
        need([f.strip() for f in forward] == ["loki.process.kube_apiserver_audit.receiver"], f"{label}: the audit file source must forward only to the audit loki.process (which sets the tenant), got {forward}")
        need(code.count("/var/log/kubernetes") == 1, f"{label}: the audit log must have exactly one reader in extraConfig")
        need(stages == [AUDIT], f'{label}: the audit loki.process must have one stage.tenant with value = "{AUDIT}", got {stages}')
        need(len(re.findall(r"stage\s*\.\s*tenant", code)) == 1, f"{label}: only the audit pipeline may set a tenant")

    # falco.yaml starts with a Helm comment block
    side = (r457.values_object(t["falco"][t["falco"].index("apiVersion:"):]).get("falcosidekick") or {}).get("config") or {}
    need((side.get("loki") or {}).get("tenant") == PLATFORM, f"{FILES['falco']}: falcosidekick loki.tenant must be {PLATFORM}")

    sources = []
    for doc in yaml.safe_load_all(t["ds"]):
        for body in ((doc or {}).get("data") or {}).values():
            sources += (yaml.safe_load(body) or {}).get("datasources") or []
    prom = r457.values_object(t["prom"])
    grafana = prom.get("grafana") or {}
    sources += grafana.get("additionalDataSources") or []
    for body in (grafana.get("datasources") or {}).values():
        sources += (body or {}).get("datasources") or []
    lokis = [s for s in sources if s.get("type") == "loki" or "loki" in str(s.get("url"))]
    need(len(lokis) >= 1, f"{FILES['ds']}: no Loki data source found")
    for s in lokis:
        js, sec = s.get("jsonData") or {}, s.get("secureJsonData") or {}
        names = [k for k, v in js.items() if k.startswith("httpHeaderName") and str(v).lower() == "x-scope-orgid"]
        got = [sec.get(k.replace("Name", "Value")) for k in names]
        need(got == [PLATFORM], f"data source {s.get('name')}: X-Scope-OrgID must be fixed to {PLATFORM} (otherwise the caller chooses the tenant), got {got}")
        need(not s.get("editable"), f"data source {s.get('name')}: must not be editable")
    need(not t["other_ds"], f"data sources belong in {FILES['ds']}, where this check reads them; also labelled grafana_datasource: {t['other_ds']}")
    need(not re.search(r"grafana\.(datasources|additionalDataSources)", uncomment(t["boot"])), f"{FILES['boot']}: data sources belong in {FILES['ds']}")

    oauth = ((prom.get("grafana") or {}).get("grafana.ini") or {}).get("auth.generic_oauth") or {}
    roles = {}
    for term in str(oauth.get("role_attribute_path", "")).split("||"):
        m = re.fullmatch(r"contains\(groups\[\*\], '([\w-]+)'\) && '(\w+)'", term.strip())
        roles[m.group(1) if m else term.strip()] = m.group(2) if m else "ANY USER"
    need(roles == ROLES, f"{FILES['prom']}: Grafana roles must be {ROLES} without a fallback, got {roles}")
    need(oauth.get("role_attribute_strict") is True, f"{FILES['prom']}: role_attribute_strict must be true (otherwise no role means Viewer)")
    need(not re.search(r"skip_org_role\w*['\"]?\s*[:=]\s*['\"]?true|GF_AUTH", uncomment(t["prom"]) + uncomment(t["boot"])), "Grafana must take the role from Keycloak at every login (no skip_org_role_sync, no GF_AUTH_* override)")
    for key in ("auth.anonymous", "users"):
        need(key not in (prom.get("grafana") or {}).get("grafana.ini", {}), f"{FILES['prom']}: grafana.ini [{key}] can give roles to unknown users; review it with R516")

    clients: set[tuple[str, str]] = set()
    for doc in yaml.safe_load_all(t["netpol"]):
        labels = (((doc or {}).get("spec") or {}).get("podSelector") or {}).get("matchLabels") or {}
        if (doc or {}).get("kind") == "NetworkPolicy" and labels.get("app.kubernetes.io/name") == "loki":
            for rule in doc["spec"].get("ingress") or []:
                clients |= {client(p) for p in rule.get("from") or [{}]}
    need(clients == LOKI_CLIENTS, f"{FILES['netpol']}: whoever reaches Loki can choose the tenant; clients must be {sorted(LOKI_CLIENTS)}, got {sorted(clients)}")

    for key, const, tenant in (("audit_reader", "AUDIT_LOKI_TENANT", AUDIT), ("falco_reader", "PLATFORM_LOKI_TENANT", PLATFORM)):
        need(re.search(rf'^(export )?const {const} = "{tenant}"$', t[key], flags=re.M) is not None and f'"X-Scope-OrgID": {const} }}' in t[key],
             f"{FILES[key]}: Loki must be asked with X-Scope-OrgID {tenant}")
    pins = re.findall(r"image: ghcr\.io/dasomel/narwhal-portal:(\S+)", t["portal"])
    versions = [tuple(map(int, p.split("."))) for p in pins if re.fullmatch(r"\d+\.\d+\.\d+", p)]
    need(len(versions) == len(pins) == 1 and versions[0] >= PORTAL_FLOOR,
         f"{FILES['portal']}: the portal pin must be {'.'.join(map(str, PORTAL_FLOOR))} or later (older ones send no tenant and get 401), got {pins}")
    return errors


def uncomment(text: str) -> str:
    return re.sub(r"^\s*#.*$", "", text, flags=re.M)


def other_datasources(files: dict[str, str]) -> str:
    """Files other than the data source file that label an object grafana_datasource."""
    return " ".join(sorted(p for p, text in files.items() if p != FILES["ds"] and "grafana_datasource" in uncomment(text)))


def deployed_files() -> dict[str, str]:
    paths = [p for d in ("gitops", "scripts/cluster", "scripts/common", "scripts/ops") for p in (ROOT / d).rglob("*")]
    return {p.relative_to(ROOT).as_posix(): p.read_text(encoding="utf-8") for p in paths if p.suffix in (".yaml", ".yml", ".sh", ".tpl", ".json", ".py")}


def run_hide(script: str) -> list[str]:
    """Run the hide script against a stub Loki; return what went wrong."""
    state: dict = {}

    class Stub(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args) -> None:
            pass

        def reply(self, code: int, body: str = "") -> None:
            self.send_response(code)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body.encode())

        def do_GET(self) -> None:
            tenant, path = self.headers.get("X-Scope-OrgID"), urllib.parse.urlparse(self.path).path
            if tenant and state["fails"] == (tenant, bool(state["posts"])):
                return self.reply(500)
            if path == "/config":
                return self.reply(200, f"limits_config:\n  deletion_mode: {state['mode']}\n")
            if state["auth"] and not tenant:
                return self.reply(401)
            has = state["audit"] if tenant == AUDIT else state["old"] and not state["posts"]
            self.reply(200, json.dumps({"status": "success", "data": {"result": [{"values": [["1", "x"]]}] if has else []}}))

        def do_POST(self) -> None:
            state["posts"].append((self.headers.get("X-Scope-OrgID"), dict(urllib.parse.parse_qsl(urllib.parse.urlparse(self.path).query))))
            self.reply(204)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Stub)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    bad: list[str] = []
    # fails: (tenant, after the POST) whose queries get HTTP 500
    ready = {"auth": True, "mode": "filter-only", "audit": True, "old": True, "fails": None}
    cases = [("hides old lines", {}, 0, 1), ("nothing to hide", {"old": False}, 0, 0), ("Loki without tenants", {"auth": False}, 1, 0),
             ("a query fails before the POST", {"fails": (PLATFORM, False)}, 1, 0), ("a query fails after the POST", {"fails": (PLATFORM, True)}, 1, 1),
             ("the audit tenant cannot be read", {"fails": (AUDIT, False)}, 1, 0),
             ("a mode that deletes", {"mode": "filter-and-delete"}, 1, 0), ("Alloy does not write to tenant audit yet", {"audit": False}, 1, 0)]
    with tempfile.NamedTemporaryFile("w", suffix=".sh") as f:
        f.write(script)
        f.flush()
        for name, over, rc, posts in cases:
            state.clear()
            state.update({**ready, **over, "posts": []})
            r = subprocess.run(["bash", f.name], env={**os.environ, "LOKI_URL": f"http://127.0.0.1:{server.server_port}", "WAIT_SECONDS": "0"}, capture_output=True, text=True)
            if (r.returncode != 0) != (rc != 0) or len(state["posts"]) != posts:
                bad.append(f"{FILES['hide']}: {name}: rc {r.returncode}, {len(state['posts'])} delete requests, expected {'an error' if rc else 'rc 0'} and {posts}: {r.stderr.strip()}")
            for tenant, q in state["posts"]:
                if tenant != PLATFORM or q.get("query") != '{job="kube-apiserver-audit"}':
                    bad.append(f"{FILES['hide']}: {name}: wrong delete request {tenant} {q}")
    server.shutdown()
    server.server_close()
    return bad


MUTATIONS: list[tuple[str, str, str, str, str]] = [
    ("GitOps Loki without tenants", "loki", "auth_enabled: true", "auth_enabled: false", "auth_enabled"),
    ("bootstrap Loki without tenants", "boot", "auth_enabled: true", "auth_enabled: false", "auth_enabled"),
    ("GitOps delete requests erase", "loki", "deletion_mode: filter-only", "deletion_mode: filter-and-delete", "deletion_mode"),
    ("bootstrap delete mode left at the default", "boot", "    deletion_mode: filter-only\n", "", "deletion_mode"),
    ("multi-tenant queries on", "loki", "auth_enabled: true", "auth_enabled: true\n          querier: {multi_tenant_queries_enabled: true}", "multi-tenant"),
    ("GitOps pod logs without a tenant", "alloy", "            tenantId: fake\n", "", "tenantId"),
    ("GitOps tenant name in a Secret Alloy cannot read", "alloy", "              embed: true\n", "              embed: false\n", "secret.embed"),
    ("bootstrap pod logs in the audit tenant", "boot", "tenantId: fake", "tenantId: audit", "tenantId"),
    ("GitOps audit log in the platform tenant", "alloy", 'value = "audit"', 'value = "fake"', "stage.tenant"),
    ("bootstrap audit tenant stage commented out", "boot", "stage.tenant {", "// stage.tenant {", "stage.tenant"),
    ("GitOps audit file sent straight to Loki", "alloy", "forward_to    = [loki.process.kube_apiserver_audit.receiver]", "forward_to    = [loki.write.loki.receiver]", "forward only to the audit"),
    ("bootstrap audit file sent straight to Loki", "boot", "forward_to    = [loki.process.kube_apiserver_audit.receiver]", "forward_to    = [loki.write.loki.receiver]", "forward only to the audit"),
    ("bootstrap audit file sent to both", "boot", "[loki.process.kube_apiserver_audit.receiver]", "[loki.process.kube_apiserver_audit.receiver, loki.write.loki.receiver]", "forward only to the audit"),
    ("a second reader of the audit file", "alloy", "              loki.source.file \"kube_apiserver_audit\" {", "              local.file_match \"x\" { path_targets = [{ \"__path__\" = \"/var/log/kubernetes/audit/audit.log\" }] }\n              loki.source.file \"kube_apiserver_audit\" {", "exactly one reader"),
    ("Falco events without a tenant", "falco", 'tenant: "fake"', 'tenant: ""', "falcosidekick"),
    ("data source without a fixed tenant", "ds", "          httpHeaderName1: X-Scope-OrgID\n", "", "X-Scope-OrgID must be fixed"),
    ("data source on the audit tenant", "ds", "httpHeaderValue1: fake", "httpHeaderValue1: audit", "X-Scope-OrgID must be fixed"),
    ("data source on both tenants", "ds", "httpHeaderValue1: fake", "httpHeaderValue1: fake|audit", "X-Scope-OrgID must be fixed"),
    ("second data source without a tenant", "ds", "      - name: Tempo\n", "      - {name: L2, type: loki, url: 'http://loki:3100'}\n      - name: Tempo\n", "data source L2"),
    ("chart value grafana.datasources without a tenant", "prom", "          grafana.ini:\n", "          datasources: {datasources.yaml: {datasources: [{name: L3, type: loki, url: 'http://loki:3100'}]}}\n          grafana.ini:\n", "data source L3"),
    ("chart value additionalDataSources without a tenant", "prom", "          grafana.ini:\n", "          additionalDataSources: [{name: L4, type: loki, url: 'http://loki:3100'}]\n          grafana.ini:\n", "data source L4"),
    ("bootstrap sets a data source by --set", "boot", "    --set grafana.initChownData.enabled=false \\\n", "    --set grafana.initChownData.enabled=false \\\n    --set grafana.additionalDataSources[0].name=L5 \\\n", "data sources belong in"),
    ("editable data source", "ds", "        url: http://loki:3100\n", "        url: http://loki:3100\n        editable: true\n", "editable"),
    ("Viewer fallback back", "prom", "contains(groups[*], 'viewer') && 'Viewer'", "'Viewer'", "without a fallback"),
    ("guest gets Viewer back", "prom", "contains(groups[*], 'viewer') && 'Viewer'", "contains(groups[*], 'viewer') && 'Viewer' || contains(groups[*], 'guest') && 'Viewer'", "without a fallback"),
    ("developer loses Editor", "prom", "contains(groups[*], 'developer') && 'Editor' || ", "", "without a fallback"),
    ("strict off", "prom", "role_attribute_strict: true", "role_attribute_strict: false", "role_attribute_strict"),
    ("roles no longer synced at login", "prom", "              role_attribute_strict: true\n", "              role_attribute_strict: true\n              skip_org_role_sync: true\n", "at every login"),
    ("roles no longer synced, set globally", "prom", "            auth:\n", "            auth:\n              oauth_skip_org_role_update_sync: true\n", "at every login"),
    ("strict mode overridden by the environment", "prom", "          grafana.ini:\n", "          env: {GF_AUTH_GENERIC_OAUTH_ROLE_ATTRIBUTE_STRICT: 'false'}\n          grafana.ini:\n", "at every login"),
    ("anonymous access", "prom", "            auth.generic_oauth:\n", "            auth.anonymous: {enabled: true}\n            auth.generic_oauth:\n", "auth.anonymous"),
    ("another pod may reach Loki", "netpol", "    # 7. Loki internal", "    - from:\n        - podSelector: {}\n    # 7. Loki internal", "clients must be"),
    ("the portal reads audit without its tenant", "audit_reader", '{ headers: { "X-Scope-OrgID": AUDIT_LOKI_TENANT } }', "{}", "asked with"),
    ("the portal reads audit in the platform tenant", "audit_reader", 'AUDIT_LOKI_TENANT = "audit"', 'AUDIT_LOKI_TENANT = "fake"', "asked with"),
    ("Falco reader without a tenant", "falco_reader", '{ headers: { "X-Scope-OrgID": PLATFORM_LOKI_TENANT } }', "{}", "asked with"),
]
HIDE_MUTATIONS = [
    ("hide: tenant check removed", '[ "${code}" = 401 ] ||', "true ||", "Loki without tenants"),
    ("hide: deletion mode check removed", '[ "${mode}" = filter-only ] ||', "true ||", "a mode that deletes"),
    ("hide: audit tenant check removed", '[ "${recent}" = yes ] ||', "true ||", "Alloy does not write"),
    ("hide: a failed query reads as no lines", '- days * DAY )))" || exit 1', '- days * DAY )))"', "a query fails before the POST"),
    ("hide: a failed query after the POST reads as done", '- days * DAY )))" || exit 1', '- days * DAY )))"', "a query fails after the POST"),
    ("hide: always adds a request", 'if [ "${visible}" = no ]; then\n', "if false; then\n", "nothing to hide"),
    ("hide: wrong tenant", "-H 'X-Scope-OrgID: fake' \"${LOKI_URL}/loki/api/v1/delete\"", "-H 'X-Scope-OrgID: audit' \"${LOKI_URL}/loki/api/v1/delete\"", "wrong delete request"),
]


def main() -> int:
    texts = {k: (ROOT / p).read_text(encoding="utf-8") for k, p in FILES.items()}
    files = deployed_files()
    texts["other_ds"] = other_datasources(files)
    errors = check(texts) + run_hide(texts["hide"])
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    if "--mutation-verify" in sys.argv:
        for name, key, old, new, reason in MUTATIONS:
            mutated = copy.copy(texts)
            if old not in mutated[key]:
                print(f"FAIL: mutation target not found for {name}", file=sys.stderr)
                return 1
            mutated[key] = mutated[key].replace(old, new, 1)
            errs = check(mutated)
            if not any(reason in e for e in errs):
                print(f"FAIL: mutation {name!r} not rejected for {reason!r}: {errs}", file=sys.stderr)
                return 1
        labelled = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\n  labels:\n    grafana_datasource: \"1\"\n"
        for path in ("gitops/resources/x.yaml", "gitops/charts/narwhal-platform/templates/x.yaml", "scripts/cluster/x.sh"):
            if not any("data sources belong in" in e for e in check({**texts, "other_ds": other_datasources({**files, path: labelled})})):
                print(f"FAIL: a labelled ConfigMap in {path} is not rejected", file=sys.stderr)
                return 1
        old_pin = re.sub(r"(narwhal-portal:)\d+\.\d+\.\d+", r"\g<1>1.2.1", texts["portal"])
        for pin in (old_pin, old_pin.replace("narwhal-portal:1.2.1", "narwhal-portal:latest")):
            if not any("portal pin must be" in e for e in check({**texts, "portal": pin})):
                print("FAIL: a portal pin below the floor is not rejected", file=sys.stderr)
                return 1
        for name, old, new, reason in HIDE_MUTATIONS:
            if texts["hide"].count(old) != 1:
                print(f"FAIL: mutation target not found for {name}", file=sys.stderr)
                return 1
            errs = run_hide(texts["hide"].replace(old, new))
            if not any(reason in e for e in errs):
                print(f"FAIL: mutation {name!r} not rejected for {reason!r}: {errs}", file=sys.stderr)
                return 1
    print(f"PASS: R516 audit log tenant split ({len(MUTATIONS) + len(HIDE_MUTATIONS) + 5} mutations rejected)" if "--mutation-verify" in sys.argv else "PASS: R516 audit log tenant split")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
