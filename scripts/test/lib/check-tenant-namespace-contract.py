#!/usr/bin/env python3
"""R474: tenant namespace file contract gate (#145).

The `tenants` Application syncs gitops/resources/tenants/** under AppProject `platform`,
whose clusterResourceWhitelist includes ClusterRole/ClusterRoleBinding/Namespace/webhooks.
Nothing but a human PR review stops a tenant file from creating cluster-scoped privilege,
so this gate pins the file contract statically.

The contract is DERIVED from the portal generator, never narrower than it:
  - portal/src/lib/gitea.ts tenantManifest(): Namespace + RoleBinding + ResourceQuota
    (the check renders that template literal itself, so generator drift fails here)
  - portal/src/lib/gitea.ts tenantPath(): resources/tenants/<team>/<namespace>.yaml
  - portal/src/app/api/namespaces/route.ts: self-service names start with `dev-`
The generator emits no LimitRange/NetworkPolicy and no pod-security labels, so those kinds
are not allowed and a PSA label is only accepted as baseline|restricted when present.

Rules per file (multi-doc): allowed kinds only, exactly one Namespace, every namespaced
object in that namespace, path team == narwhal.io/team label, namespace == file stem,
RoleBinding = ClusterRole developer-workload-admin to exactly Group oidc:<team>, at least
one ResourceQuota, exact apiVersion per kind, Namespace labels from an allow-list, no duplicate
YAML keys, no reserved/duplicate namespace names, no stray files or symlinks in the directory
(ArgoCD also loads .yml/.json). The tenants Application must still scan the same path.

D-145-TENANT-CONTRACT
  Reason: ArgoCD applies tenants/** under AppProject `platform` (cluster-scoped whitelist), so a
    merged tenant file could create a ClusterRoleBinding with only human review in between.
    Moving the Application to a narrower AppProject is an owner decision and is not done here.
  Cost: the kinds, role name, fields and label allow-list are pinned in THIS file; the portal
    template is rendered so generator drift fails the gate loudly (it is not followed silently),
    and widening the portal output needs a matching edit here. The reserved-namespace list is a
    best-effort backstop (derived from the repo plus RESERVED_EXTRA); the dev- prefix rule is
    the guarantee, not the list.
  Escape hatch: edit the pinned constants here in the same PR as the generator change.
"""

from __future__ import annotations

import re
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
TENANTS_DIR = ROOT / "gitops/resources/tenants"
APP_FILE = ROOT / "gitops/charts/narwhal-apps/templates/tenants.yaml"
GENERATOR = ROOT / "portal/src/lib/gitea.ts"
ROUTE = ROOT / "portal/src/app/api/namespaces/route.ts"
TENANT_IDS = ROOT / "portal/src/lib/tenant-ids.ts"
APPS_TEMPLATES = ROOT / "gitops/charts/narwhal-apps/templates"
RESOURCES = ROOT / "gitops/resources"

ALLOWED_KINDS = {"Namespace", "RoleBinding", "ResourceQuota"}
TOP_KEYS = {
    "Namespace": {"apiVersion", "kind", "metadata"},
    "RoleBinding": {"apiVersion", "kind", "metadata", "roleRef", "subjects"},
    "ResourceQuota": {"apiVersion", "kind", "metadata", "spec"},
}
API_VERSIONS = {"Namespace": "v1", "ResourceQuota": "v1", "RoleBinding": "rbac.authorization.k8s.io/v1"}
META_KEYS = {"name", "namespace", "labels", "annotations"}
ALLOWED_ANNOTATIONS = {"argocd.argoproj.io/sync-wave"}
ROLE = "developer-workload-admin"
TEAM_LABEL = "narwhal.io/team"
PSA_ENFORCE = "pod-security.kubernetes.io/enforce"
PSA_OK = {"baseline", "restricted"}
# generator labels + the namespace OTLP opt-in (gitops/resources/dev-namespace.yaml) + PSA enforce
NS_LABELS = {TEAM_LABEL, "app.kubernetes.io/managed-by", "istio.io/dataplane-mode",
             "narwhal.io/otlp-ingest", PSA_ENFORCE}
NAME_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
# same rule as portal/src/lib/tenant-ids.ts isValidTeamId (D-991-TEAM-ID)
TEAM_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?$")
RESERVED_PREFIXES = ("kube-",)
# created outside GitOps Namespace objects (live namespaces cilium-secrets, nfs-quota-agent)
RESERVED_EXTRA = {"default", "cilium-secrets", "nfs-quota-agent"}


class UniqueKeyLoader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate mapping keys (PyYAML keeps the last, others may not)."""


def _construct_mapping(loader: yaml.SafeLoader, node: yaml.MappingNode, deep: bool = False):
    seen = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=True)
        if key in seen:
            raise yaml.YAMLError(f"duplicate key {key!r}")
        seen.add(key)
    return yaml.SafeLoader.construct_mapping(loader, node, deep)


UniqueKeyLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def render_generator(gen_text: str) -> tuple[str, str]:
    """Return (tenantManifest output for team-a/dev-alpha, tenantPath template).

    Both extractions anchor on the function declaration and the first template literal after
    `return`, so statements before `return` (validation, requester flattening) are allowed but a
    generator that stops returning a template literal fails loudly."""
    m = re.search(r"export function tenantManifest\([^)]*\): string \{(?:(?!\nexport ).)*?\n  return `(.*?)`\n\}", gen_text, re.S)
    assert m, "portal tenantManifest() template literal not found in portal/src/lib/gitea.ts"
    body = m.group(1)
    for var, val in (("requester", "alice@example.com"), ("namespace", "dev-alpha"), ("team", "team-a")):
        body = body.replace("${" + var + "}", val)
    assert "${" not in body, "tenantManifest() uses an interpolation this gate does not know"
    p = re.search(r"export function tenantPath\([^)]*\): string \{(?:(?!\nexport ).)*?\n  return `([^`]*)`\n\}", gen_text, re.S)
    assert p, "portal tenantPath() not found in portal/src/lib/gitea.ts"
    return body, p.group(1)


def reserved_namespaces() -> set[str]:
    """Platform namespaces derived from the repo: Namespace objects in gitops/resources
    (not tenants) plus every Application destination.namespace in narwhal-apps."""
    names: set[str] = set(RESERVED_EXTRA)
    for f in sorted(RESOURCES.rglob("*.yaml")):
        if TENANTS_DIR in f.parents:
            continue
        for doc in yaml.load_all(read(f), Loader=yaml.SafeLoader):
            if isinstance(doc, dict) and doc.get("kind") == "Namespace":
                names.add(doc["metadata"]["name"])
    for f in sorted(APPS_TEMPLATES.glob("*.yaml")):
        names.update(re.findall(r"^\s+namespace: ([a-z][a-z0-9-]+)\s*$", read(f), re.M))
    return names


def check_application(app_text: str, route_text: str, gen_path_tpl: str) -> list[str]:
    errs: list[str] = []
    doc = yaml.safe_load(re.sub(r"\{\{.*?\}\}", "x", app_text))
    src = doc["spec"]["source"]
    scanned = TENANTS_DIR.relative_to(ROOT / "gitops").as_posix()
    if src.get("path") != scanned:
        errs.append(f"tenants Application path {src.get('path')!r} is not the scanned {scanned!r}")
    if src.get("directory", {}).get("recurse") is not True:
        errs.append("tenants Application must keep directory.recurse: true (the gate assumes <team>/<ns>.yaml is applied)")
    if not gen_path_tpl.startswith(scanned + "/"):
        errs.append(f"portal tenantPath {gen_path_tpl!r} is outside the scanned {scanned!r}")
    if "hasTenantNamespacePrefix(" not in route_text or 'startsWith("dev-")' not in read(TENANT_IDS):
        errs.append("portal namespaces route no longer enforces the dev- prefix this gate assumes")
    return errs


def doc_errors(rel: str, text: str, reserved: set[str], seen: dict[str, str]) -> list[str]:
    errs: list[str] = []
    parts = rel.split("/")
    if len(parts) != 2 or not parts[1].endswith(".yaml") or len(parts[1]) <= len(".yaml"):
        return [f"{rel}: unexpected tenant file (only <team>/<namespace>.yaml is allowed; ArgoCD also loads .yml/.json)"]
    team_dir, stem = parts[0], parts[1][: -len(".yaml")]
    try:
        docs = [d for d in yaml.load_all(text, Loader=UniqueKeyLoader) if d is not None]
    except yaml.YAMLError as e:
        return [f"{rel}: unparseable YAML: {e}"]
    for d in docs:
        if not isinstance(d, dict) or "kind" not in d:
            errs.append(f"{rel}: document without kind")
            return errs
    kinds = [d["kind"] for d in docs]
    for d in docs:
        k = d["kind"]
        if k not in ALLOWED_KINDS:
            errs.append(f"{rel}: kind {k} not allowed (only {sorted(ALLOWED_KINDS)})")
            continue
        if d.get("apiVersion") != API_VERSIONS[k]:
            errs.append(f"{rel}: {k} apiVersion must be {API_VERSIONS[k]}, got {d.get('apiVersion')!r}")
        extra = set(d) - TOP_KEYS[k]
        if extra:
            errs.append(f"{rel}: {k} has unexpected fields {sorted(extra)}")
        meta = d.get("metadata") or {}
        if set(meta) - META_KEYS:
            errs.append(f"{rel}: {k} metadata has unexpected fields {sorted(set(meta) - META_KEYS)}")
        for a in meta.get("annotations") or {}:
            if a not in ALLOWED_ANNOTATIONS:
                errs.append(f"{rel}: {k} annotation {a} not allowed")
    if kinds.count("Namespace") != 1:
        errs.append(f"{rel}: must contain exactly one Namespace, found {kinds.count('Namespace')}")
        return errs
    nsdoc = next(d for d in docs if d["kind"] == "Namespace")
    ns = (nsdoc.get("metadata") or {}).get("name")
    labels = (nsdoc.get("metadata") or {}).get("labels") or {}
    team = labels.get(TEAM_LABEL)
    if not isinstance(ns, str) or not NAME_RE.match(ns):
        errs.append(f"{rel}: invalid namespace name {ns!r}")
        return errs
    if ns != stem:
        errs.append(f"{rel}: namespace {ns} does not match file name {stem}")
    if not ns.startswith("dev-"):
        errs.append(f"{rel}: namespace {ns} must start with dev- (portal self-service rule)")
    if ns in reserved or ns.startswith(RESERVED_PREFIXES):
        errs.append(f"{rel}: namespace {ns} is a reserved platform namespace")
    if ns in seen:
        errs.append(f"{rel}: duplicate namespace {ns} (also {seen[ns]})")
    seen.setdefault(ns, rel)
    if not isinstance(team, str) or not TEAM_RE.match(team):
        errs.append(f"{rel}: Namespace label {TEAM_LABEL} missing or invalid ({team!r})")
        return errs
    if team != team_dir:
        errs.append(f"{rel}: path team {team_dir} does not match {TEAM_LABEL} label {team}")
    if not isinstance(labels, dict) or set(labels) - NS_LABELS:
        errs.append(f"{rel}: Namespace label not allowed: {sorted(set(labels) - NS_LABELS)}")
    if "narwhal.io/otlp-ingest" in labels and labels["narwhal.io/otlp-ingest"] != "true":
        errs.append(f"{rel}: narwhal.io/otlp-ingest must be \"true\"")
    psa = labels.get(PSA_ENFORCE)
    if psa is not None and psa not in PSA_OK:
        errs.append(f"{rel}: {PSA_ENFORCE}={psa} not allowed (baseline|restricted)")
    for d in docs:
        k = d["kind"]
        if k == "Namespace":
            continue
        meta = d.get("metadata") or {}
        if meta.get("namespace") != ns:
            errs.append(f"{rel}: {k} {meta.get('name')} namespace {meta.get('namespace')!r} is not {ns}")
        if k == "RoleBinding":
            if meta.get("name") != ROLE:
                errs.append(f"{rel}: RoleBinding name must be {ROLE}")
            ref = d.get("roleRef") or {}
            if (ref.get("apiGroup"), ref.get("kind"), ref.get("name")) != ("rbac.authorization.k8s.io", "ClusterRole", ROLE):
                errs.append(f"{rel}: RoleBinding roleRef must be ClusterRole {ROLE}, got {ref}")
            want = [{"apiGroup": "rbac.authorization.k8s.io", "kind": "Group", "name": f"oidc:{team}"}]
            if d.get("subjects") != want:
                errs.append(f"{rel}: RoleBinding subjects must be exactly Group oidc:{team}, got {d.get('subjects')}")
        if k == "ResourceQuota":
            hard = (d.get("spec") or {})
            if set(hard) != {"hard"} or not hard.get("hard"):
                errs.append(f"{rel}: ResourceQuota spec must be a non-empty hard map")
    if kinds.count("RoleBinding") != 1:
        errs.append(f"{rel}: must contain exactly one RoleBinding, found {kinds.count('RoleBinding')}")
    if kinds.count("ResourceQuota") < 1:
        errs.append(f"{rel}: ResourceQuota required")
    return errs


def validate(files: dict[str, str], app_text: str, route_text: str,
             gen_path_tpl: str, reserved: set[str]) -> None:
    errs = check_application(app_text, route_text, gen_path_tpl)
    seen: dict[str, str] = {}
    for rel in sorted(files):
        if rel == "README.md":
            continue
        errs.extend(doc_errors(rel, files[rel], reserved, seen))
    assert not errs, "\n".join(errs)


def symlink_errors(root: Path) -> list[str]:
    """Any symlink (file or directory, broken or not) lets a tenant file point outside the tree."""
    return [f"{p.relative_to(root).as_posix()}: symlink not allowed under tenants/" for p in sorted(root.rglob("*")) if p.is_symlink()]


def real_files() -> dict[str, str]:
    return {p.relative_to(TENANTS_DIR).as_posix(): read(p) for p in sorted(TENANTS_DIR.rglob("*")) if p.is_file() and not p.is_symlink()}


def mutations(fixture: str) -> list[tuple[str, dict[str, str], str]]:
    """(label, files, expected reason substring) — each applied once to the valid fixture."""
    base = {"team-a/dev-alpha.yaml": fixture}
    out: list[tuple[str, dict[str, str], str]] = []

    def one(label: str, old: str, new: str, reason: str) -> None:
        assert old in fixture, f"mutation anchor missing: {label}"
        out.append((label, {"team-a/dev-alpha.yaml": fixture.replace(old, new, 1)}, reason))

    def add(label: str, doc: str, reason: str) -> None:
        out.append((label, {"team-a/dev-alpha.yaml": fixture + "---\n" + doc}, reason))

    for label, old, new, reason in (
        ("label cert-manager.io/disable-validation", "    istio.io/dataplane-mode: none\n", "    istio.io/dataplane-mode: none\n    cert-manager.io/disable-validation: \"true\"\n", "Namespace label not allowed"),
        ("label istio-injection", "    istio.io/dataplane-mode: none\n", "    istio.io/dataplane-mode: none\n    istio-injection: enabled\n", "Namespace label not allowed"),
        ("label istio.io/rev", "    istio.io/dataplane-mode: none\n", "    istio.io/dataplane-mode: none\n    istio.io/rev: canary\n", "Namespace label not allowed"),
        ("label PSA enforce-version", "    istio.io/dataplane-mode: none\n", "    istio.io/dataplane-mode: none\n    pod-security.kubernetes.io/enforce-version: v1.0\n", "Namespace label not allowed"),
        ("label PSA audit", "    istio.io/dataplane-mode: none\n", "    istio.io/dataplane-mode: none\n    pod-security.kubernetes.io/audit: privileged\n", "Namespace label not allowed"),
        ("label PSA warn", "    istio.io/dataplane-mode: none\n", "    istio.io/dataplane-mode: none\n    pod-security.kubernetes.io/warn: privileged\n", "Namespace label not allowed"),
        ("otlp-ingest not true", "    istio.io/dataplane-mode: none\n", "    istio.io/dataplane-mode: none\n    narwhal.io/otlp-ingest: \"false\"\n", "otlp-ingest must be"),
        ("Namespace foreign apiVersion", "apiVersion: v1\nkind: Namespace", "apiVersion: evil.example.com/v1\nkind: Namespace", "Namespace apiVersion must be v1"),
        ("ResourceQuota foreign apiVersion", "apiVersion: v1\nkind: ResourceQuota", "apiVersion: evil.example.com/v1\nkind: ResourceQuota", "ResourceQuota apiVersion must be v1"),
        ("RoleBinding v1beta1", "rbac.authorization.k8s.io/v1\nkind: RoleBinding", "rbac.authorization.k8s.io/v1beta1\nkind: RoleBinding", "RoleBinding apiVersion must be"),
        ("duplicate kind key", "kind: RoleBinding\n", "kind: ClusterRoleBinding\nkind: RoleBinding\n", "duplicate key 'kind'"),
    ):
        one(label, old, new, reason)
    add("ClusterRoleBinding added", "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: x\nroleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n  name: cluster-admin\nsubjects:\n  - kind: Group\n    name: oidc:team-a\n", "kind ClusterRoleBinding not allowed")
    add("ClusterRole added", "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: x\nrules: []\n", "kind ClusterRole not allowed")
    add("webhook added", "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingWebhookConfiguration\nmetadata:\n  name: x\n", "kind ValidatingWebhookConfiguration not allowed")
    add("NetworkPolicy added (portal does not emit)", "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: x\n  namespace: dev-alpha\n", "kind NetworkPolicy not allowed")
    add("second Namespace added", "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: dev-other\n  labels:\n    narwhal.io/team: team-a\n", "exactly one Namespace")
    one("team label differs from path", "narwhal.io/team: \"team-a\"\n    app.kubernetes.io/managed-by: narwhal-gitops\n    istio.io/dataplane-mode", "narwhal.io/team: \"team-b\"\n    app.kubernetes.io/managed-by: narwhal-gitops\n    istio.io/dataplane-mode", "does not match narwhal.io/team")
    out.append(("team dir and label both -x", {"-x/dev-alpha.yaml": fixture.replace("team-a", "-x")}, "label narwhal.io/team missing or invalid"))
    one("team label unquoted true (YAML bool)", 'narwhal.io/team: "team-a"\n    app.kubernetes.io/managed-by: narwhal-gitops\n    istio.io/dataplane-mode', "narwhal.io/team: true\n    app.kubernetes.io/managed-by: narwhal-gitops\n    istio.io/dataplane-mode", "label narwhal.io/team missing or invalid")
    out.append(("file under another team directory", {"team-b/dev-alpha.yaml": fixture}, "does not match narwhal.io/team"))
    out.append(("file name differs from namespace", {"team-a/dev-beta.yaml": fixture}, "does not match file name"))
    one("quota in foreign namespace", "name: dev-alpha-quota\n  namespace: dev-alpha", "name: dev-alpha-quota\n  namespace: kube-system", "namespace 'kube-system' is not dev-alpha")
    one("RoleBinding without namespace", "  name: developer-workload-admin\n  namespace: dev-alpha\n", "  name: developer-workload-admin\n", "namespace None is not dev-alpha")
    for role in ("admin", "edit", "cluster-admin"):
        one(f"roleRef {role}", "  kind: ClusterRole\n  name: developer-workload-admin", f"  kind: ClusterRole\n  name: {role}", "roleRef must be ClusterRole")
    one("roleRef kind Role", "  kind: ClusterRole\n  name: developer-workload-admin", "  kind: Role\n  name: developer-workload-admin", "roleRef must be ClusterRole")
    one("RoleBinding renamed", "  name: developer-workload-admin\n  namespace: dev-alpha", "  name: other\n  namespace: dev-alpha", "RoleBinding name must be")
    one("extra subject", '    name: "oidc:team-a"\n', '    name: "oidc:team-a"\n  - apiGroup: rbac.authorization.k8s.io\n    kind: Group\n    name: "oidc:team-b"\n', "subjects must be exactly")
    one("ServiceAccount subject", "    kind: Group\n    name: \"oidc:team-a\"", "    kind: ServiceAccount\n    name: \"oidc:team-a\"", "subjects must be exactly")
    one("system:authenticated subject", 'name: "oidc:team-a"', "name: system:authenticated", "subjects must be exactly")
    one("other team's group", 'name: "oidc:team-a"', 'name: "oidc:team-b"', "subjects must be exactly")
    qi = fixture.index("---\napiVersion: v1\nkind: ResourceQuota")
    out.append(("ResourceQuota removed", {"team-a/dev-alpha.yaml": fixture[:qi]}, "ResourceQuota required"))
    one("empty quota", "  hard:\n    requests.cpu", "  hard: {}\n  x:\n    requests.cpu", "ResourceQuota spec")
    one("PSA privileged", "    istio.io/dataplane-mode: none\n", "    istio.io/dataplane-mode: none\n    pod-security.kubernetes.io/enforce: privileged\n", "not allowed (baseline|restricted)")
    one("Namespace finalizer field", "kind: Namespace\nmetadata:", "kind: Namespace\nspec:\n  finalizers: [x]\nmetadata:", "Namespace has unexpected fields")
    one("sync-options annotation", "kind: Namespace\nmetadata:\n  name: dev-alpha\n", "kind: Namespace\nmetadata:\n  name: dev-alpha\n  annotations:\n    argocd.argoproj.io/sync-options: Replace=true\n", "annotation argocd.argoproj.io/sync-options not allowed")
    # reserved: rename the namespace consistently so only the reserved/prefix rules fire
    reserved_fix = fixture.replace("dev-alpha", "dev")
    out.append(("reserved namespace dev", {"team-a/dev.yaml": reserved_fix}, "reserved platform namespace"))
    out.append(("non dev- namespace", {"team-a/prod-x.yaml": fixture.replace("dev-alpha", "prod-x")}, "must start with dev-"))
    out.append(("duplicate namespace across teams", {"team-a/dev-alpha.yaml": fixture, "team-b/dev-alpha.yaml": fixture.replace("team-a", "team-b")}, "duplicate namespace dev-alpha"))
    out.append(("stray .yml file", {**base, "team-a/extra.yml": fixture}, "unexpected tenant file"))
    out.append(("stray json file", {**base, "team-a/extra.json": "{}"}, "unexpected tenant file"))
    out.append(("file in tenants root", {**base, "dev-x.yaml": fixture}, "unexpected tenant file"))
    out.append(("unparseable YAML", {"team-a/dev-alpha.yaml": "a: [\n"}, "unparseable YAML"))
    return out


def symlink_mutations(fixture: str) -> list[tuple[str, str]]:
    """Build each symlink case in a temp tree; return (label, error text) of symlink_errors()."""
    res = []
    for label, make in (
        ("symlink file", lambda r: (r / "team-a" / "dev-link.yaml").symlink_to(r / "team-a" / "dev-alpha.yaml")),
        ("symlink directory", lambda r: (r / "team-b").symlink_to(r / "team-a", target_is_directory=True)),
        ("broken symlink", lambda r: (r / "team-a" / "gone.yaml").symlink_to(r / "nowhere")),
    ):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "team-a").mkdir()
            (root / "team-a" / "dev-alpha.yaml").write_text(fixture)
            assert not symlink_errors(root), "symlink mutation base tree must be clean"
            make(root)
            res.append((label, "\n".join(symlink_errors(root))))
    return res


def main() -> int:
    gen_text, route_text = read(GENERATOR), read(ROUTE)
    app_text = read(APP_FILE)
    fixture, path_tpl = render_generator(gen_text)
    reserved = reserved_namespaces()
    assert {"devtools", "monitoring", "kube-system", "dev", "istio-system", "platform-system"} <= reserved, \
        f"reserved namespace derivation lost known platform namespaces: {sorted(reserved)}"
    try:
        # real tree first
        sym = symlink_errors(TENANTS_DIR)
        assert not sym, "\n".join(sym)
        validate(real_files(), app_text, route_text, path_tpl, reserved)
        # the portal generator output itself must satisfy the contract
        validate({"team-a/dev-alpha.yaml": fixture}, app_text, route_text, path_tpl, reserved)
        if "--mutation-verify" not in sys.argv:
            print("PASS: R474 tenant namespace contract")
            return 0
        muts = mutations(fixture)
        for label, files, reason in muts:
            try:
                validate(files, app_text, route_text, path_tpl, reserved)
            except AssertionError as e:
                assert reason in str(e), f"mutation {label!r} rejected for the wrong reason (want {reason!r}): {e}"
            else:
                raise AssertionError(f"mutation not rejected: {label}")
        # reserved rule alone: the fixture name starts with dev- and is otherwise valid
        try:
            validate({"team-a/dev-alpha.yaml": fixture}, app_text, route_text, path_tpl, reserved | {"dev-alpha"})
        except AssertionError as e:
            assert "reserved platform namespace" in str(e) and "must start with dev-" not in str(e), f"reserved-only mutation: {e}"
        else:
            raise AssertionError("mutation not rejected: reserved dev- namespace")
        for label, text in symlink_mutations(fixture):
            assert "symlink not allowed" in text, f"mutation not rejected: {label}"
        # Application-side mutations
        for label, app, reason in (
            ("Application path moved", app_text.replace("path: resources/tenants", "path: resources/tenants-x", 1), "is not the scanned"),
            ("Application recurse off", app_text.replace("recurse: true", "recurse: false", 1), "directory.recurse"),
        ):
            assert app != app_text, f"mutation anchor missing: {label}"
            try:
                validate({}, app, route_text, path_tpl, reserved)
            except AssertionError as e:
                assert reason in str(e), f"mutation {label!r} rejected for the wrong reason: {e}"
            else:
                raise AssertionError(f"mutation not rejected: {label}")
        # positive controls: variants the contract must keep accepting
        ok = fixture.replace("istio.io/dataplane-mode: none\n", "istio.io/dataplane-mode: none\n    pod-security.kubernetes.io/enforce: restricted\n    narwhal.io/otlp-ingest: \"true\"\n", 1)
        validate({"team-a/dev-alpha.yaml": ok, "team-b/dev-beta.yaml": fixture.replace("dev-alpha", "dev-beta").replace("team-a", "team-b")},
                 app_text, route_text, path_tpl, reserved)
        print(f"PASS: R474 tenant namespace contract ({len(muts) + 2 + 1 + 3} mutations rejected for their specific reason)")
        return 0
    except AssertionError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
