#!/usr/bin/env python3
"""Kyverno CEL policies (policies.kyverno.io/v1) keep the semantics of the ClusterPolicies they replaced.

Kyverno 1.20 stops executing kyverno.io ClusterPolicy / Policy / CleanupPolicy / PolicyException and
its chart refuses to install while they exist (D-KYV-CEL). This check holds three things:

1. Static: no legacy kyverno.io policy kind is left under gitops/, the expected policy set exists
   with the right type, action (Deny/Audit), background flag and Enforce namespace scope, every
   `<name>-ephemeral` companion repeats its base policy's check, and the image-signature
   matchConditions stay in step with matchImageReferences.
2. Behaviour: when a Kyverno CLI >= 1.19 is on PATH (KYVERNO_BIN overrides), `kyverno test` runs the
   fixtures in scripts/test/fixtures/kyverno/ (allowed/denied pods and pod controllers, mutations, the
   node guard with a mocked Node). The pods/ephemeralcontainers companions cannot be reached by the
   CLI (it never matches a subresource policy to a plain Pod), so a temp copy rewrites their
   resource rule to `pods` and replays the base policy's Pod expectations. Without the CLI the
   behaviour half is skipped and said so. KYVERNO_ONLINE=1 also runs the registry test
   (scripts/test/fixtures/kyverno/online/) that verifies a real signed portal image.
3. --mutation-verify: each broken policy/fixture below must be rejected (CLI-dependent ones only
   when the CLI is available).
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

import yaml

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
POLICY_FILES = ["gitops/resources/kyverno-policies.yaml", "gitops/resources/headlamp-policy.yaml",
                "gitops/resources/narwhal-portal-policy.yaml"]
TEST_DIR = "scripts/test/fixtures/kyverno"
MIN_CLI = (1, 19, 0)

SYSTEM5 = ["kube-system", "istio-system", "platform-system", "devtools", "security-system"]
# name -> (kind, validationActions or None, background, namespaceSelector operator, namespaces)
EXPECTED = {
    "disallow-privileged-containers": ("ValidatingPolicy", ["Deny"], True, "NotIn", SYSTEM5 + ["chaos-testing", "nfs-quota-agent"]),
    "disallow-privileged-containers-ephemeral": ("ValidatingPolicy", ["Deny"], False, "NotIn", SYSTEM5 + ["chaos-testing", "nfs-quota-agent"]),
    "disallow-host-namespaces": ("ValidatingPolicy", ["Deny"], True, "NotIn", SYSTEM5 + ["chaos-testing", "nfs-quota-agent"]),
    "disallow-host-ports": ("ValidatingPolicy", ["Deny"], True, "NotIn", SYSTEM5),
    "require-labels": ("ValidatingPolicy", ["Audit"], True, "NotIn", SYSTEM5),
    "disallow-latest-tag": ("ValidatingPolicy", ["Deny"], True, "NotIn", SYSTEM5),
    "disallow-latest-tag-ephemeral": ("ValidatingPolicy", ["Deny"], False, "NotIn", SYSTEM5),
    "restrict-image-registries": ("ValidatingPolicy", ["Audit"], True, "NotIn", SYSTEM5),
    "add-default-securitycontext": ("MutatingPolicy", None, None, "NotIn", SYSTEM5),
    "verify-image-signatures": ("ImageValidatingPolicy", ["Audit"], True, "NotIn", ["kube-system", "istio-system", "platform-system", "security-system"]),
    "restrict-tuning-job-admission": ("ValidatingPolicy", ["Deny"], False, "In", ["devtools"]),
    "restrict-tuning-job-admission-ephemeral": ("ValidatingPolicy", ["Deny"], False, "In", ["devtools"]),
    "tuning-job-control-plane-node-guard": ("ValidatingPolicy", ["Audit"], False, "In", ["devtools"]),
    "headlamp-probe-tuning": ("MutatingPolicy", None, None, "In", ["devtools"]),
}
COMPANIONS = {
    "disallow-privileged-containers-ephemeral": "disallow-privileged-containers",
    "disallow-latest-tag-ephemeral": "disallow-latest-tag",
    "restrict-tuning-job-admission-ephemeral": "restrict-tuning-job-admission",
}
# Policies that must not get pod controller autogen (legacy never generated autogen rules for them).
NO_AUTOGEN = {"disallow-host-namespaces", "disallow-host-ports", "tuning-job-control-plane-node-guard"}
# Not delivered by any Application today (check-gitops-resource-ownership.py); still a CEL type.
UNDEPLOYED = {"narwhal-portal-job-restrictions"}
# Legacy add-default-securitycontext matched CREATE only; every other policy matched CREATE and UPDATE.
CREATE_ONLY = {"add-default-securitycontext"}


def load(root, rel):
    with open(os.path.join(root, rel)) as f:
        return [d for d in yaml.safe_load_all(f) if d]


def policies(root):
    out = {}
    for rel in POLICY_FILES:
        for d in load(root, rel):
            out[d["metadata"]["name"]] = d
    return out


def legacy_scan(root):
    errors = []
    pat = re.compile(r"^\s*apiVersion:\s*kyverno\.io/v\d\w*\s*$", re.M)
    for base in ("gitops", "scripts/cluster", "scripts/airgap"):
        for dirpath, _, files in os.walk(os.path.join(root, base)):
            for fn in files:
                if not fn.endswith((".yaml", ".yml", ".sh", ".tpl")):
                    continue
                path = os.path.join(dirpath, fn)
                try:
                    text = open(path).read()
                except (OSError, UnicodeDecodeError):
                    continue
                if pat.search(text):
                    errors.append(f"legacy kyverno.io manifest still present: {os.path.relpath(path, root)}")
    return errors


def selector(spec):
    exprs = (((spec.get("matchConstraints") or {}).get("namespaceSelector") or {}).get("matchExpressions")) or []
    return exprs


def static_check(root):
    errors = legacy_scan(root)
    pols = policies(root)
    for name, d in pols.items():
        if d.get("apiVersion") != "policies.kyverno.io/v1" or d.get("kind") not in (
                "ValidatingPolicy", "MutatingPolicy", "ImageValidatingPolicy"):
            errors.append(f"{name}: {d.get('apiVersion')}/{d.get('kind')} is not a policies.kyverno.io/v1 CEL policy")
    # A Deny policy must not be silently narrowed: objectSelector, failurePolicy Ignore or a dropped UPDATE all bypass it.
    for name, d in pols.items():
        spec = d["spec"]
        mc = spec.get("matchConstraints") or {}
        if "objectSelector" in mc:
            errors.append(f"{name}: matchConstraints.objectSelector narrows the policy (legacy matched every object)")
        if spec.get("failurePolicy", "Fail") != "Fail":
            errors.append(f"{name}: failurePolicy {spec.get('failurePolicy')} must be absent or Fail")
        want_ops = ["CREATE"] if name in CREATE_ONLY else ["CREATE", "UPDATE"]
        for rule in mc.get("resourceRules", []):
            ops = rule.get("operations") or []
            if not set(want_ops) <= set(ops):
                errors.append(f"{name}: operations {ops} must include {want_ops}")
    for name in sorted(set(EXPECTED) - set(pols)):
        errors.append(f"missing policy {name}")
    for name in sorted(set(pols) - set(EXPECTED) - UNDEPLOYED):
        errors.append(f"unexpected policy {name}: add it to EXPECTED and the CLI fixtures")
    for name, (kind, actions, background, op, namespaces) in EXPECTED.items():
        d = pols.get(name)
        if not d:
            continue
        spec = d["spec"]
        if d["kind"] != kind:
            errors.append(f"{name}: kind {d['kind']}, expected {kind}")
        if actions is not None and spec.get("validationActions") != actions:
            errors.append(f"{name}: validationActions {spec.get('validationActions')}, expected {actions}")
        if background is not None and ((spec.get("evaluation") or {}).get("background") or {}).get("enabled") is not background:
            errors.append(f"{name}: evaluation.background.enabled must be {background}")
        sel = selector(spec)
        want = [{"key": "kubernetes.io/metadata.name", "operator": op, "values": namespaces}]
        if sel != want:
            errors.append(f"{name}: namespaceSelector {sel}, expected {want}")
        rules = spec["matchConstraints"]["resourceRules"]
        if len(rules) != 1:
            errors.append(f"{name}: exactly one resourceRules entry is required (pod controller autogen)")
        if (spec["matchConstraints"].get("excludeResourceRules")):
            errors.append(f"{name}: excludeResourceRules disables pod controller autogen; use namespaceSelector/matchConditions")
        resources = rules[0].get("resources", [])
        if name in COMPANIONS and resources != ["pods/ephemeralcontainers"]:
            errors.append(f"{name}: must match exactly pods/ephemeralcontainers")
        if name not in COMPANIONS and kind != "MutatingPolicy" and resources != ["pods"]:
            errors.append(f"{name}: must match exactly pods, got {resources}")
        gens = ((spec.get("autogen") or {}).get("podControllers") or {}).get("controllers")
        if name in NO_AUTOGEN and gens != []:
            errors.append(f"{name}: autogen.podControllers.controllers must be [] (legacy had no autogen rules)")
        if name not in NO_AUTOGEN and gens is not None:
            errors.append(f"{name}: autogen must stay default (legacy autogen-* rules)")
    for comp, base in COMPANIONS.items():
        if comp in pols and base in pols:
            cs, bs = pols[comp]["spec"], pols[base]["spec"]
            for field in ("validations", "matchConditions", "validationActions"):
                if cs.get(field) != bs.get(field):
                    errors.append(f"{comp}: {field} differs from {base}")
    # Enforce policies are exactly the legacy five-plus-tuning set; verify-image-signatures stays Audit.
    deny = sorted(n for n, d in pols.items() if n not in UNDEPLOYED and "Deny" in (d["spec"].get("validationActions") or []))
    want_deny = sorted(n for n, v in EXPECTED.items() if v[1] == ["Deny"])
    if deny != want_deny:
        errors.append(f"Deny policies {deny}, expected {want_deny}")
    ivp = pols.get("verify-image-signatures")
    if ivp:
        spec = ivp["spec"]
        globs = [m.get("glob") for m in spec.get("matchImageReferences", [])]
        if globs != ["ghcr.io/dasomel/narwhal-portal:*", "ghcr.io/dasomel/narwhal-portal@sha256:*"]:
            errors.append(f"verify-image-signatures: matchImageReferences {globs} is not the portal-only scope (#683)")
        cond = " ".join(c.get("expression", "") for c in spec.get("matchConditions", []))
        for g in globs:
            prefix = (g or "").rstrip("*")
            if f"'{prefix}'" not in cond:
                errors.append(f"verify-image-signatures: matchConditions must test image prefix '{prefix}'")
        vc = spec.get("validationConfigurations") or {}
        if vc != {"mutateDigest": False, "verifyDigest": False, "required": False}:
            errors.append(f"verify-image-signatures: validationConfigurations {vc} (Audit scope needs mutateDigest/verifyDigest/required false)")
    return errors


def cli_binary():
    cand = os.environ.get("KYVERNO_BIN") or shutil.which("kyverno")
    if not cand:
        return None, "kyverno CLI not found"
    out = subprocess.run([cand, "version"], capture_output=True, text=True).stdout
    m = re.search(r"Version:\s*v?(\d+)\.(\d+)\.(\d+)", out)
    if not m:
        return None, f"cannot parse `{cand} version`"
    ver = tuple(int(x) for x in m.groups())
    if ver < MIN_CLI:
        return None, f"kyverno CLI {'.'.join(map(str, ver))} < {'.'.join(map(str, MIN_CLI))}"
    return cand, ".".join(map(str, ver))


def run_cli(cli, args, cwd):
    p = subprocess.run([cli] + args, capture_output=True, text=True, cwd=cwd)
    out = p.stdout + p.stderr
    return p.returncode, out


def stage_tree(root, tmp):
    """Copy the files the fixtures reference at the same relative layout."""
    for rel in POLICY_FILES + [TEST_DIR]:
        dst = os.path.join(tmp, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        src = os.path.join(root, rel)
        if os.path.isdir(src):
            shutil.copytree(src, dst)
        elif os.path.exists(src):
            shutil.copy(src, dst)


def companion_replay(cli, tmp):
    """Replay the base policy's Pod expectations against each ephemeral companion rewritten to match `pods`."""
    errors = []
    d = os.path.join(tmp, TEST_DIR)
    docs = load(tmp, "gitops/resources/kyverno-policies.yaml")
    keep = []
    for doc in docs:
        if doc["metadata"]["name"] in COMPANIONS:
            doc["spec"]["matchConstraints"]["resourceRules"][0]["resources"] = ["pods"]
            keep.append(doc)
    if not keep:
        return ["no ephemeral companion policies found"]
    cdir = os.path.join(d, "companions")
    os.makedirs(cdir, exist_ok=True)
    with open(os.path.join(cdir, "companion-policies.yaml"), "w") as f:
        yaml.safe_dump_all(keep, f, sort_keys=False)
    kt = yaml.safe_load(open(os.path.join(d, "kyverno-test.yaml")))
    inv = {b: c for c, b in COMPANIONS.items()}
    results = []
    for r in kt["results"]:
        if r["policy"] in inv and r["kind"] == "Pod":
            r2 = dict(r)
            r2["policy"] = inv[r["policy"]]
            results.append(r2)
    # A fixture with an ephemeral container is the point of the companion; require it to be exercised.
    if not any(r["resources"] == ["priv-ephemeral-app"] for r in results):
        errors.append("fixtures lack priv-ephemeral-app for the privileged companion")
    kt.update({"metadata": {"name": "companions"}, "policies": ["companion-policies.yaml"],
               "resources": ["../resources.yaml"], "results": results})
    if "clusterResources" in kt:
        kt["clusterResources"] = ["../" + p for p in kt["clusterResources"]]
    with open(os.path.join(cdir, "kyverno-test.yaml"), "w") as f:
        yaml.safe_dump(kt, f, sort_keys=False)
    rc, out = run_cli(cli, ["test", os.path.join(d, "companions"), "--remove-color", "--fail-only"], tmp)
    if rc != 0:
        errors.append("ephemeral companion replay failed:\n" + out[-2500:])
    return errors


def behaviour_check(root, cli, online=False):
    errors = []
    with tempfile.TemporaryDirectory() as tmp:
        stage_tree(root, tmp)
        rc, out = run_cli(cli, ["test", os.path.join(tmp, TEST_DIR), "--remove-color", "--fail-only", "--require-tests"], tmp)
        if rc != 0:
            errors.append("kyverno test failed:\n" + out[-3000:])
        m = re.search(r"Test Summary: (\d+) out of (\d+) tests failed|Test Summary: (\d+) tests passed", out)
        if rc == 0 and not m:
            errors.append("kyverno test printed no summary:\n" + out[-800:])
        errors += companion_replay(cli, tmp)
        if online:
            rc, out = run_cli(cli, ["test", os.path.join(tmp, TEST_DIR, "online"), "-f", "kyverno-test-online.yaml",
                                    "--registry", "--remove-color", "--fail-only"], tmp)
            if rc != 0:
                errors.append("online image verification test failed:\n" + out[-2000:])
    return errors


def mutations(root, cli):
    """name -> function(tmp) editing a staged tree; every one must be rejected."""
    def edit_policy(rel, fn):
        def go(tmp):
            path = os.path.join(tmp, rel)
            docs = load(tmp, rel)
            fn(docs)
            with open(path, "w") as f:
                yaml.safe_dump_all(docs, f, sort_keys=False)
        return go

    def find(docs, name):
        return next(d for d in docs if d["metadata"]["name"] == name)

    kp = "gitops/resources/kyverno-policies.yaml"
    static = {
        "legacy ClusterPolicy reintroduced": lambda tmp: open(os.path.join(tmp, "gitops/resources/headlamp-policy.yaml"), "a").write(
            "---\napiVersion: kyverno.io/v1\nkind: ClusterPolicy\nmetadata:\n  name: x\nspec: {}\n"),
        "privileged policy flipped to Audit": edit_policy(kp, lambda ds: find(ds, "disallow-privileged-containers")["spec"].__setitem__("validationActions", ["Audit"])),
        "latest-tag policy removed": edit_policy(kp, lambda ds: ds.remove(find(ds, "disallow-latest-tag"))),
        "nfs-quota-agent exclusion dropped": edit_policy(kp, lambda ds: find(ds, "disallow-privileged-containers")["spec"]["matchConstraints"]["namespaceSelector"]["matchExpressions"][0]["values"].remove("nfs-quota-agent")),
        "devtools exclusion dropped from require-labels": edit_policy(kp, lambda ds: find(ds, "require-labels")["spec"]["matchConstraints"]["namespaceSelector"]["matchExpressions"][0]["values"].remove("devtools")),
        "ephemeral companion drifts from its base": edit_policy(kp, lambda ds: find(ds, "disallow-latest-tag-ephemeral")["spec"]["validations"][0].__setitem__("expression", "true")),
        "excludeResourceRules disables autogen": edit_policy(kp, lambda ds: find(ds, "disallow-latest-tag")["spec"]["matchConstraints"].__setitem__("excludeResourceRules", [{"apiGroups": [""], "apiVersions": ["v1"], "resources": ["pods"], "resourceNames": ["x"]}])),
        "host-namespaces gains autogen": edit_policy(kp, lambda ds: find(ds, "disallow-host-namespaces")["spec"].pop("autogen")),
        "signature scope widened": edit_policy(kp, lambda ds: find(ds, "verify-image-signatures")["spec"].__setitem__("matchImageReferences", [{"glob": "ghcr.io/*"}])),
        "signature policy mutates digests": edit_policy(kp, lambda ds: find(ds, "verify-image-signatures")["spec"]["validationConfigurations"].__setitem__("mutateDigest", True)),
        "signature matchConditions lose the portal prefix": edit_policy(kp, lambda ds: find(ds, "verify-image-signatures")["spec"].__setitem__("matchConditions", [{"name": "x", "expression": "true"}])),
        "objectSelector narrows a Deny policy": edit_policy(kp, lambda ds: find(ds, "disallow-privileged-containers")["spec"]["matchConstraints"].__setitem__("objectSelector", {"matchLabels": {"enforce": "yes"}})),
        "failurePolicy Ignore on a Deny policy": edit_policy(kp, lambda ds: find(ds, "disallow-latest-tag")["spec"].__setitem__("failurePolicy", "Ignore")),
        "Deny policy drops UPDATE": edit_policy(kp, lambda ds: find(ds, "disallow-host-ports")["spec"]["matchConstraints"]["resourceRules"][0].__setitem__("operations", ["CREATE"])),
        "background scan disabled": edit_policy(kp, lambda ds: find(ds, "disallow-host-ports")["spec"]["evaluation"]["background"].__setitem__("enabled", False)),
    }
    behaviour = {
        "privileged check dropped": edit_policy(kp, lambda ds: find(ds, "disallow-privileged-containers")["spec"]["validations"][0].__setitem__("expression", "true")),
        "ephemeral containers ignored by latest-tag": edit_policy(kp, lambda ds: find(ds, "disallow-latest-tag")["spec"]["validations"][0].__setitem__("expression", "object.spec.containers.all(c, !c.image.endsWith(':latest'))")),
        "latest-tag also blocks tagless images": edit_policy(kp, lambda ds: find(ds, "disallow-latest-tag")["spec"]["validations"][0].__setitem__("expression", "object.spec.containers.all(c, c.image.contains(':') && !c.image.endsWith(':latest'))")),
        "node-exporter exception dropped": edit_policy(kp, lambda ds: find(ds, "disallow-host-namespaces")["spec"].pop("matchConditions")),
        "host ports check inspects hostPort 0 as a violation": edit_policy(kp, lambda ds: find(ds, "disallow-host-ports")["spec"]["validations"][0].__setitem__("expression", "object.spec.containers.all(c, !c.?ports.orValue([]).exists(p, p.?hostPort.orValue(0) >= 0))")),
        "tuning-job service account exception dropped": edit_policy(kp, lambda ds: find(ds, "restrict-tuning-job-admission")["spec"].pop("matchConditions")),
        "seccomp mutation overwrites existing profiles": edit_policy(kp, lambda ds: find(ds, "add-default-securitycontext")["spec"].pop("matchConditions")),
        "registry allow-list loses quay.io": edit_policy(kp, lambda ds: find(ds, "restrict-image-registries")["spec"]["validations"][0].__setitem__("expression", find(ds, "restrict-image-registries")["spec"]["validations"][0]["expression"].replace("c.image.startsWith('quay.io/')", "false"))),
        "headlamp probe values changed": lambda tmp: _sub(os.path.join(tmp, "gitops/resources/headlamp-policy.yaml"), "timeoutSeconds: 5,", "timeoutSeconds: 1,"),
        "node guard stops flagging control-plane nodes": edit_policy(kp, lambda ds: find(ds, "tuning-job-control-plane-node-guard")["spec"]["validations"][0].__setitem__("expression", "true")),
        "ephemeral privileged companion checks nothing": edit_policy(kp, lambda ds: [find(ds, "disallow-privileged-containers-ephemeral")["spec"]["validations"][0].__setitem__("expression", "true"), find(ds, "disallow-privileged-containers")["spec"]["validations"][0].__setitem__("expression", "true")]),
    }
    return static, behaviour


def _sub(path, old, new):
    text = open(path).read()
    assert old in text, f"mutation needle missing in {path}: {old!r}"
    open(path, "w").write(text.replace(old, new, 1))


def verify_mutations(root, cli):
    static, behaviour = mutations(root, cli)
    survived = []
    for name, edit in static.items():
        with tempfile.TemporaryDirectory() as tmp:
            stage_tree(root, tmp)
            edit(tmp)
            if not static_check(tmp):
                survived.append(name)
    caught = len(static) - len(survived)
    if cli:
        for name, edit in behaviour.items():
            with tempfile.TemporaryDirectory() as tmp:
                stage_tree(root, tmp)
                edit(tmp)
                if not (static_check(tmp) or behaviour_check(tmp, cli)):
                    survived.append(name)
                else:
                    caught += 1
    return survived, caught


def main():
    cli, info = cli_binary()
    errors = static_check(ROOT)
    if cli:
        errors += behaviour_check(ROOT, cli, online=os.environ.get("KYVERNO_ONLINE") == "1")
    if errors:
        print("\n".join(errors))
        return 1
    if "--mutation-verify" in sys.argv:
        survived, caught = verify_mutations(ROOT, cli)
        if survived:
            print("mutations not caught: " + "; ".join(survived))
            return 1
        print(f"ok: {caught} mutations caught" + ("" if cli else " (behaviour mutations skipped: " + info + ")"))
    if cli:
        print(f"kyverno CEL policies ok (static + kyverno test with CLI {info})")
    else:
        print(f"kyverno CEL policies ok (static only; behaviour fixtures skipped: {info})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
