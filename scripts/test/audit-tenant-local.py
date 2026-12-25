#!/usr/bin/env python3
"""Local run of the audit log tenant split (D-1152-TENANTS, #1152). Not part of the static suite.

Usage: audit-tenant-local.py ALLOY LOKI GRAFANA_HOME

ALLOY and LOKI are the paths of the pinned release binaries, GRAFANA_HOME is the unpacked pinned Grafana (check their
checksums first). The Loki tenant settings, the Alloy audit pipeline, the Grafana data source and the Grafana role
mapping are read from this repository; a small OAuth server stands in for Keycloak. Everything listens on 127.0.0.1.
Shown: what happens to lines stored before the switch, which tenant new lines get, what each Grafana role can read with
its own X-Scope-OrgID, and what scripts/ops/hide-old-audit-log.sh does. NetworkPolicy and the mesh are not part of it.
"""
import http.cookiejar
import http.server
import importlib.util
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("cut", ROOT / "scripts/test/audit-cut-local.py")
cut = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cut)

AUDIT = '{job="kube-apiserver-audit"}'
PODS = '{namespace="demo"}'
USERS = {"admin": ["cluster-admin"], "dev": ["developer"], "view": ["viewer"], "guest": ["guest"], "nobody": [], "other": ["some-team"]}
errors: list[str] = []


def need(ok: bool, what: str) -> None:
    print(("PASS: " if ok else "FAIL: ") + what)
    if not ok:
        errors.append(what)


def call(url: str, method: str = "GET", body=None, headers: dict | None = None, opener=None) -> tuple[int, str]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with (opener or urllib.request.build_opener()).open(req, timeout=60) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


class Idp(http.server.BaseHTTPRequestHandler):
    """The code and the access token are simply the user name."""

    def log_message(self, *_args) -> None:
        pass

    def reply(self, obj: dict) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(obj).encode())

    def do_GET(self) -> None:
        url = urllib.parse.urlparse(self.path)
        if url.path == "/auth":
            q = dict(urllib.parse.parse_qsl(url.query))
            user = re.search(r"user=(\w+)", self.headers.get("Cookie", "")).group(1)
            self.send_response(302)
            self.send_header("Location", q["redirect_uri"] + "?" + urllib.parse.urlencode({"code": user, "state": q["state"]}))
            self.end_headers()
            return
        user = self.headers["Authorization"].split()[1]
        self.reply({"sub": user, "email": f"{user}@example.test", "preferred_username": user, "name": user, "groups": USERS[user]})

    def do_POST(self) -> None:
        q = dict(urllib.parse.parse_qsl(self.rfile.read(int(self.headers["Content-Length"])).decode()))
        self.reply({"access_token": q["code"], "token_type": "Bearer", "expires_in": 3600})


def main() -> int:
    alloy, loki, home = (Path(a).resolve() for a in sys.argv[1:4])
    d = Path(tempfile.mkdtemp(prefix="audit-tenant-local."))
    lp, ap, gp, ip = (cut.port() for _ in range(4))
    base, graf = f"http://127.0.0.1:{lp}", f"http://127.0.0.1:{gp}"
    values = cut.r457.values_object((ROOT / "gitops/charts/narwhal-apps/templates/loki.yaml").read_text())["loki"]
    procs: dict[str, subprocess.Popen] = {}

    def start(name: str, cmd: list[str], ready: str, env: dict | None = None) -> None:
        with open(d / f"{name}.log", "a") as out:
            procs[name] = subprocess.Popen(cmd, stdout=out, stderr=subprocess.STDOUT, cwd=d, env={"HOSTNAME": "cp-local", "HOME": str(d), **(env or {})})
        until(f"{name} ready", lambda: call(ready)[0] == 200)

    def stop(name: str) -> None:
        procs[name].terminate()
        procs[name].wait(60)

    def until(what: str, ok) -> None:
        deadline = time.time() + 120
        while time.time() < deadline:
            try:
                if ok():
                    return
            except OSError:
                pass
            time.sleep(0.5)
        raise SystemExit(f"FAIL: timeout waiting for {what}; logs in {d}")

    def start_loki(auth: bool) -> None:
        conf = {
            "auth_enabled": auth,
            "server": {"http_listen_address": "127.0.0.1", "http_listen_port": lp, "grpc_listen_address": "127.0.0.1", "grpc_listen_port": cut.port(), "log_level": "warn"},
            "common": {"path_prefix": f"{d}/loki", "replication_factor": 1, "instance_addr": "127.0.0.1", "ring": {"kvstore": {"store": "inmemory"}},
                       "storage": {"filesystem": {"chunks_directory": f"{d}/loki/c", "rules_directory": f"{d}/loki/r"}}},
            "memberlist": {"bind_addr": ["127.0.0.1"]},
            "analytics": {"reporting_enabled": False},
            "ingester": {"wal": {"enabled": False}},
            "limits_config": values["limits_config"],
            "compactor": {"retention_enabled": values["compactor"]["retention_enabled"], "delete_request_store": "filesystem"},
            "schema_config": {"configs": [{"from": "2024-01-01", "store": "tsdb", "object_store": "filesystem", "schema": "v13", "index": {"prefix": "index_", "period": "24h"}}]},
        }
        (d / "loki.yaml").write_text(yaml.safe_dump(conf))
        start("loki", [str(loki), f"-config.file={d}/loki.yaml"], f"{base}/ready")

    def lines(url: str, query: str, tenant: str | None = None, opener=None) -> tuple[int, list[str]]:
        q = urllib.parse.urlencode({"query": query, "since": "1h", "limit": 100})
        code, body = call(f"{url}/loki/api/v1/query_range?{q}", headers={"X-Scope-OrgID": tenant} if tenant else None, opener=opener)
        return code, [v[1] for s in json.loads(body)["data"]["result"] for v in s["values"]] if code == 200 else []

    def push(tenant: str | None, labels: dict, line: str) -> int:
        body = {"streams": [{"stream": labels, "values": [[str(time.time_ns()), line]]}]}
        return call(f"{base}/loki/api/v1/push", "POST", body, {"X-Scope-OrgID": tenant} if tenant else None)[0]

    try:
        print("--- before the switch: no tenants, clients already send one")
        start_loki(False)
        push(None, {"job": "kube-apiserver-audit", "node": "cp-local"}, "OLD-AUDIT")
        push(None, {"namespace": "demo", "pod": "p"}, "OLD-POD")
        need("OLD-AUDIT" in lines(base, AUDIT, "audit")[1], "a tenant header is ignored: the new portal still reads the old Loki")
        log = d / "audit.log"
        log.touch()
        conf = cut.pipeline().replace("/var/log/kubernetes/audit/audit.log", str(log)).replace('"30s"', '"1s"')
        (d / "config.alloy").write_text(conf + f'loki.write "loki" {{\n  endpoint {{\n    url = "{base}/loki/api/v1/push"\n    tenant_id = "fake"\n  }}\n}}\n')
        start("alloy", [str(alloy), "run", str(d / "config.alloy"), f"--server.http.listen-addr=127.0.0.1:{ap}", f"--storage.path={d}/alloy", "--disable-reporting"],
              f"http://127.0.0.1:{ap}/-/ready")
        time.sleep(4)

        def audit(tag: str) -> None:
            with open(log, "ab") as f:
                f.write(cut.enc(cut.event(tag)) + b"\n")

        audit("sent-before-switch")
        until("the Alloy line", lambda: any("sent-before-switch" in x for x in lines(base, AUDIT)[1]))
        call(f"{base}/flush", "POST")
        stop("loki")

        print("--- after the switch")
        start_loki(values["auth_enabled"])
        need(lines(base, AUDIT)[0] == 401, "a client without a tenant (the released portal) gets 401, not an empty list")
        need(push(None, {"namespace": "demo"}, "x") == 401, "a push without a tenant is refused")
        need(lines(base, PODS, "fake")[1] == ["OLD-POD"], "older platform logs are still there in tenant fake")
        need("OLD-AUDIT" in lines(base, AUDIT, "fake")[1], "older audit lines are still in tenant fake too (this is what must be hidden)")
        need(lines(base, AUDIT, "audit") == (200, []), "tenant audit starts empty with HTTP 200 (the portal must not call that empty)")
        audit("sent-after-switch")
        until("the new audit line in tenant audit", lambda: any("sent-after-switch" in x for x in lines(base, AUDIT, "audit")[1]))
        need(not any("sent-after-switch" in x for x in lines(base, AUDIT, "fake")[1]), "new audit lines are not in the platform tenant")
        need(push("fake", {"namespace": "demo", "pod": "p"}, "NEW-POD") == 204, "a platform push with tenant fake is accepted")
        need(lines(base, AUDIT, "audit|fake")[0] != 200, "a query over two tenants is refused")

        print("--- Grafana")
        idp = http.server.ThreadingHTTPServer(("127.0.0.1", ip), Idp)
        threading.Thread(target=idp.serve_forever, daemon=True).start()
        prov = d / "provisioning/datasources"
        prov.mkdir(parents=True)
        ds = yaml.safe_load((ROOT / "gitops/resources/grafana-datasources.yaml").read_text())["data"]["datasources.yaml"]
        (prov / "ds.yaml").write_text(ds.replace("http://loki:3100", base))
        oauth = cut.r457.values_object((ROOT / "gitops/charts/narwhal-apps/templates/prometheus-stack.yaml").read_text())["grafana"]["grafana.ini"]["auth.generic_oauth"]
        oauth = {**oauth, "client_secret": "x", "auth_url": f"http://127.0.0.1:{ip}/auth", "token_url": f"http://127.0.0.1:{ip}/token", "api_url": f"http://127.0.0.1:{ip}/userinfo"}
        ini = {"server": {"http_addr": "127.0.0.1", "http_port": gp, "root_url": graf}, "paths": {"provisioning": d / "provisioning", "logs": d / "glogs"},
               "database": {"path": d / "grafana.db"}, "analytics": {"reporting_enabled": "false", "check_for_updates": "false", "check_for_plugin_updates": "false"},
               "plugins": {"preinstall_disabled": "true"}, "auth": {"disable_login_form": "true"}, "auth.generic_oauth": oauth}
        (d / "grafana.ini").write_text("".join(f"[{s}]\n" + "".join(f"{k} = {str(v).lower() if isinstance(v, bool) else v}\n" for k, v in kv.items()) for s, kv in ini.items()))
        start("grafana", [str(home / "bin/grafana"), "server", "--homepath", str(home), "--config", str(d / "grafana.ini")], f"{graf}/api/health", {"PATH": os.environ["PATH"]})

        def login(user: str):
            jar = http.cookiejar.CookieJar()
            opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
            jar.set_cookie(http.cookiejar.Cookie(0, "user", user, None, False, "127.0.0.1", False, False, "/", True, False, None, True, None, None, {}))
            # urllib gives up on a redirect loop with HTTP 302; a refused user must end on the login page (200)
            need(call(f"{graf}/login/generic_oauth", opener=opener)[0] == 200, f"{user}: the login ends on a page")
            code, body = call(f"{graf}/api/user/orgs", opener=opener)
            return opener, json.loads(body)[0]["role"] if code == 200 else None

        sessions = {u: login(u) for u in USERS}
        roles = {u: r for u, (_, r) in sessions.items()}
        need(roles == {"admin": "Admin", "dev": "Editor", "view": "Viewer", "guest": "Viewer", "nobody": None, "other": None}, f"roles by group: {roles}")

        def grafana_can_read(opener, uid: str) -> list[str]:
            """Every way of asking for the audit tenant that returned an audit line written after the switch."""
            got = []
            proxies = [f"{graf}/api/datasources/proxy/uid/{uid}", f"{graf}/api/datasources/proxy/1"] if uid == "loki" else [f"{graf}/api/datasources/proxy/uid/{uid}"]
            query = {"from": "now-1h", "to": "now", "queries": [{"refId": "A", "datasource": {"type": "loki", "uid": uid}, "expr": AUDIT, "queryType": "range", "maxLines": 100}]}
            for tenant in (None, "audit", "audit|fake", "fake|audit"):
                h = {"X-Scope-OrgID": tenant} if tenant else {}
                hop = {**h, "Connection": "X-Scope-OrgID"}
                for headers in (h, {"x-scope-orgid": tenant or ""}, hop):
                    for p in proxies:
                        q = urllib.parse.urlencode({"query": AUDIT, "since": "1h", "X-Scope-OrgID": "audit"})
                        if "sent-after-switch" in call(f"{p}/loki/api/v1/query_range?{q}", headers=headers, opener=opener)[1]:
                            got.append(f"proxy {tenant}")
                    if "sent-after-switch" in call(f"{graf}/api/ds/query", "POST", query, headers, opener)[1]:
                        got.append(f"ds/query {tenant}")
                    if "sent-after-switch" in call(f"{graf}/api/datasources/uid/{uid}/resources/query_range?query={urllib.parse.quote(AUDIT)}", headers=headers, opener=opener)[1]:
                        got.append(f"resources {tenant}")
            return got

        def ds_query(opener, query: str) -> str:
            return call(f"{graf}/api/ds/query", "POST", {"from": "now-1h", "to": "now", "queries": [
                {"refId": "A", "datasource": {"type": "loki", "uid": "loki"}, "expr": query, "queryType": "range", "maxLines": 100}]}, opener=opener)[1]

        own = {"name": "mine", "type": "loki", "access": "proxy", "url": base, "jsonData": {"httpHeaderName1": "X-Scope-OrgID"}, "secureJsonData": {"httpHeaderValue1": "audit"}}
        for user in ("view", "guest", "dev"):
            opener = sessions[user][0]
            need("OLD-POD" in ds_query(opener, PODS) and "NEW-POD" in ds_query(opener, PODS), f"{user}: Grafana shows old and new platform logs")
            got = grafana_can_read(opener, "loki")
            need(not got, f"{user}: no way to the audit tenant through the data source {got}")
            need(call(f"{graf}/api/datasources", "POST", own, opener=opener)[0] == 403, f"{user}: may not create a data source")
            need(call(f"{graf}/api/datasources/uid/loki", "PUT", own, opener=opener)[0] == 403, f"{user}: may not change the data source")
            q = urllib.parse.urlencode({"query": PODS, "start": 1})
            codes = [call(f"{graf}/api/datasources/proxy/uid/loki/loki/api/v1/delete?{q}", m, opener=opener)[0] for m in ("POST", "PUT", "DELETE")]
            need(all(c in (400, 403) for c in codes), f"{user}: may not add or cancel a Loki delete request {codes}")
        need("OLD-AUDIT" in ds_query(sessions["view"][0], AUDIT), "before the hide step a Viewer still reads the OLD audit lines")
        code, body = call(f"{graf}/api/datasources", "POST", {**own, "uid": "mine"}, opener=sessions["admin"][0])
        print(f"KNOWN: a Grafana server admin (cluster-admin) can create a data source for the audit tenant: HTTP {code}, reads {bool(grafana_can_read(sessions['admin'][0], 'mine'))}")

        print("--- hide the old audit lines")
        hide = ["bash", str(ROOT / "scripts/ops/hide-old-audit-log.sh")]
        for run in ("first", "second"):
            t0 = time.time()
            r = subprocess.run(hide, env={**os.environ, "LOKI_URL": base}, capture_output=True, text=True)
            print(f"{run} run, {time.time() - t0:.0f} s, rc {r.returncode}: {(r.stdout + r.stderr).strip()}")
            need(r.returncode == 0, f"hide-old-audit-log.sh, {run} run")
        need(len(json.loads(call(f"{base}/loki/api/v1/delete", headers={"X-Scope-OrgID": "fake"})[1])) == 1, "two runs leave one delete request")
        for when in ("after the hide step", "after a Loki restart"):
            seen = ds_query(sessions["view"][0], AUDIT)
            need("OLD-AUDIT" not in seen and "sent-before-switch" not in seen, f"{when} a Viewer reads no old audit line")
            need("OLD-POD" in ds_query(sessions["view"][0], PODS), f"{when} the old platform logs are still readable")
            need(any("sent-after-switch" in x for x in lines(base, AUDIT, "audit")[1]), f"{when} tenant audit is untouched")
            if when == "after the hide step":
                call(f"{base}/flush", "POST")
                stop("loki")
                start_loki(True)
    finally:
        for p in reversed(list(procs.values())):
            p.terminate()
            try:
                p.wait(40)
            except subprocess.TimeoutExpired:
                p.kill()
    print("\n".join(f"FAIL: {e}" for e in errors) or f"PASS; logs in {d}")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
