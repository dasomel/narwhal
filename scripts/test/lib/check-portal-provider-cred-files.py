#!/usr/bin/env python3
"""R456 (#382, D-382-9): portal provider credentials are mounted as files and re-read on rotation.

The chart must mount narwhal-portal-secrets as a read-only directory WITHOUT subPath (kubelet does
not refresh subPath mounts, so a rotation would need a restart again), project only the six
provider keys, set each <VAR>_FILE env var to a path under that mount, keep envFrom (an older image
that ignores *_FILE keeps working during rollout), and keep the files non-world-readable.
--mutation-verify proves each assertion rejects a broken copy.
"""

import copy
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
PATH = ROOT / "gitops/charts/narwhal-platform/templates/narwhal-portal-k8s.yaml"
SECRET = "narwhal-portal-secrets"
VOLUME = "provider-credentials"
MOUNT = "/var/run/secrets/narwhal-portal/providers"
KEYS = [
    "KEYCLOAK_ADMIN_CLIENT_ID",
    "KEYCLOAK_ADMIN_CLIENT_SECRET",
    "GITEA_TOKEN",
    "ARGOCD_TOKEN",
    "APISIX_API_KEY",
    "APISIX_API_KEY_READONLY",
]


def load():
    return [d for d in yaml.safe_load_all(PATH.read_text(encoding="utf-8")) if isinstance(d, dict)]


def deployment(docs):
    found = [
        d for d in docs
        if d.get("kind") == "Deployment"
        and d["metadata"].get("namespace") == "devtools"
        and d["metadata"].get("name") == "narwhal-portal"
    ]
    return found[0] if len(found) == 1 else None


def check(docs):
    dep = deployment(docs)
    if dep is None:
        return ["Deployment devtools/narwhal-portal not found exactly once"]
    pod = dep["spec"]["template"]["spec"]
    containers = pod.get("containers") or []
    if len(containers) != 1:
        return [f"narwhal-portal expected 1 container, got {len(containers)}"]
    c = containers[0]
    errors = []

    if {"secretRef": {"name": SECRET}} not in (c.get("envFrom") or []):
        errors.append(f"envFrom secretRef {SECRET} removed (rollout-order guard: an older image needs it)")

    vols = [v for v in (pod.get("volumes") or []) if v.get("name") == VOLUME]
    if len(vols) != 1:
        errors.append(f"volume {VOLUME} expected once, got {len(vols)}")
        return errors
    sec = vols[0].get("secret")
    if not isinstance(sec, dict) or sec.get("secretName") != SECRET:
        errors.append(f"volume {VOLUME} must be the secret {SECRET}")
        return errors
    if sec.get("optional") is not True:
        errors.append(f"volume {VOLUME} must be optional: true (13-2 omits ARGOCD_TOKEN on purpose; a missing key must not block pod start)")
    mode = sec.get("defaultMode")
    if not isinstance(mode, int) or isinstance(mode, bool) or mode == 0:
        errors.append(f"volume {VOLUME} defaultMode must be set explicitly (restrictive, e.g. 0440)")
    elif mode & 0o007 or mode & 0o222 or mode > 0o440:
        errors.append(f"volume {VOLUME} defaultMode {oct(mode)} too permissive (no world access, no write, at most 0440)")
    elif not mode & 0o040:
        errors.append(f"volume {VOLUME} defaultMode {oct(mode)} lacks the group-read bit (files are root-owned; fsGroup is the only way the portal user 1001 reads them)")
    items = sec.get("items") or []
    paths = {i.get("key"): i.get("path") for i in items}
    if sorted(paths) != sorted(KEYS) or len(items) != len(KEYS):
        errors.append(f"volume {VOLUME} items must be exactly {sorted(KEYS)}, got {sorted(paths)}")
    for k, p in paths.items():
        if p != k:
            errors.append(f"volume {VOLUME} item {k} must project to path {k}, got {p}")

    mounts = [m for m in (c.get("volumeMounts") or []) if m.get("name") == VOLUME]
    if len(mounts) != 1:
        errors.append(f"volumeMount {VOLUME} expected once, got {len(mounts)}")
    else:
        m = mounts[0]
        if m.get("mountPath") != MOUNT:
            errors.append(f"volumeMount {VOLUME} mountPath must be {MOUNT}, got {m.get('mountPath')}")
        if "subPath" in m or "subPathExpr" in m:
            errors.append(f"volumeMount {VOLUME} must not use subPath (kubelet does not refresh subPath mounts)")
        if m.get("readOnly") is not True:
            errors.append(f"volumeMount {VOLUME} must be readOnly: true")
    for other in c.get("volumeMounts") or []:
        if other.get("name") != VOLUME and str(other.get("mountPath", "")).startswith(MOUNT):
            errors.append(f"volumeMount {other.get('name')} overlaps {MOUNT}")

    env = {e.get("name"): e for e in (c.get("env") or [])}
    for k in KEYS:
        e = env.get(f"{k}_FILE")
        if e is None:
            errors.append(f"env {k}_FILE missing")
        elif e.get("value") != f"{MOUNT}/{paths.get(k, k)}":
            errors.append(f"env {k}_FILE must be {MOUNT}/{paths.get(k, k)}, got {e.get('value')}")
    expected = {f"{k}_FILE" for k in KEYS}
    for name, e in env.items():
        if name not in expected and str(e.get("value", "")).startswith(MOUNT):
            errors.append(f"unexpected env {name} points into {MOUNT} (only the six provider *_FILE vars may)")

    if pod.get("securityContext", {}).get("fsGroup") != pod.get("securityContext", {}).get("runAsGroup"):
        errors.append("pod fsGroup must equal runAsGroup so the 0440 files are readable by the portal user")
    return errors


def mutate(name):
    docs = copy.deepcopy(load())
    pod = deployment(docs)["spec"]["template"]["spec"]
    c = pod["containers"][0]
    vol = next(v for v in pod["volumes"] if v["name"] == VOLUME)
    mount = next(m for m in c["volumeMounts"] if m["name"] == VOLUME)
    env = c["env"]
    if name == "envFrom removed":
        c["envFrom"] = []
    elif name == "subPath added":
        mount["subPath"] = "GITEA_TOKEN"
    elif name == "mount not readOnly":
        mount["readOnly"] = False
    elif name == "defaultMode world readable":
        vol["secret"]["defaultMode"] = 0o644
    elif name == "defaultMode group writable":
        vol["secret"]["defaultMode"] = 0o460
    elif name == "defaultMode missing":
        vol["secret"].pop("defaultMode")
    elif name == "not optional":
        vol["secret"].pop("optional")
    elif name == "wrong secret":
        vol["secret"]["secretName"] = "other-secret"
    elif name == "whole secret projected":
        vol["secret"].pop("items")
    elif name == "extra key projected":
        vol["secret"]["items"].append({"key": "OIDC_CLIENT_SECRET", "path": "OIDC_CLIENT_SECRET"})
    elif name == "key not projected":
        vol["secret"]["items"] = [i for i in vol["secret"]["items"] if i["key"] != "ARGOCD_TOKEN"]
    elif name == "file env outside mount":
        next(e for e in env if e["name"] == "GITEA_TOKEN_FILE")["value"] = "/tmp/GITEA_TOKEN"
    elif name == "file env missing":
        c["env"] = [e for e in env if e["name"] != "APISIX_API_KEY_READONLY_FILE"]
    elif name == "defaultMode owner only":
        vol["secret"]["defaultMode"] = 0o400
    elif name == "unexpected file env":
        env.append({"name": "OIDC_CLIENT_SECRET_FILE", "value": f"{MOUNT}/OIDC_CLIENT_SECRET"})
    elif name == "mount path moved":
        mount["mountPath"] = "/etc/narwhal-portal/providers"
    elif name == "volume removed":
        pod["volumes"] = [v for v in pod["volumes"] if v["name"] != VOLUME]
    elif name == "fsGroup removed":
        pod["securityContext"].pop("fsGroup")
    return docs


MUTATIONS = {
    "envFrom removed": "envFrom secretRef",
    "subPath added": "must not use subPath",
    "mount not readOnly": "must be readOnly",
    "defaultMode world readable": "too permissive",
    "defaultMode group writable": "too permissive",
    "defaultMode owner only": "lacks the group-read bit",
    "unexpected file env": "unexpected env OIDC_CLIENT_SECRET_FILE",
    "defaultMode missing": "defaultMode must be set",
    "not optional": "must be optional",
    "wrong secret": "must be the secret",
    "whole secret projected": "items must be exactly",
    "extra key projected": "items must be exactly",
    "key not projected": "items must be exactly",
    "file env outside mount": "GITEA_TOKEN_FILE must be",
    "file env missing": "APISIX_API_KEY_READONLY_FILE missing",
    "mount path moved": "mountPath must be",
    "volume removed": "volume provider-credentials expected once",
    "fsGroup removed": "fsGroup must equal runAsGroup",
}


def main():
    errors = check(load())
    if errors:
        print("\n".join(errors))
        return 1
    if "--mutation-verify" in sys.argv:
        for m, expected in MUTATIONS.items():
            got = check(mutate(m))
            if not any(expected in e for e in got):
                print(f"FAIL: mutation not rejected with '{expected}': {m} -> {got}")
                return 1
        print(f"PASS: R456 portal provider credential files ({len(MUTATIONS)} mutations rejected)")
        return 0
    print("PASS: R456 portal provider credential files pinned")
    return 0


sys.exit(main())
