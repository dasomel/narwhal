#!/usr/bin/env python3
"""R509: exec/attach/port-forward/proxy into pods, services and nodes are audited (narwhal#1147, D-AUDIT-STREAM).

Usage: check-audit-policy-streams.py [--mutation-verify]

kubectl streams over WebSocket, which the apiserver audits as verb `get`, so a policy that drops get/list/watch
before it matches the stream subresources records nothing. Takes the real policy from the heredoc of
02-init-cluster.sh and 02-join-control-plane.sh and evaluates it with the first-match semantics of the apiserver
(k8s.io/apiserver/pkg/audit/policy/checker.go: no matching rule = None). The evaluator covers only the rule keys
below; any other key fails, so it cannot silently diverge. Also: the two heredocs are identical and no other
tracked file holds an audit Policy.
"""
import copy
import re
import subprocess
import sys
from pathlib import Path

import yaml

INIT = "scripts/cluster/02-init-cluster.sh"
JOIN = "scripts/cluster/02-join-control-plane.sh"
REG = "scripts/test/regression-check-kakao.sh"
HEREDOC = r"cat <<'AUDEOF' \| sudo tee /etc/kubernetes/audit/audit-policy\.yaml >/dev/null\n(.*?)\nAUDEOF\n"
RULE_KEYS = {"level", "verbs", "resources", "nonResourceURLs"}

STREAMS = ["pods/exec", "pods/attach", "pods/portforward", "pods/proxy", "services/proxy", "nodes/proxy"]
# (resource[/subresource], verbs, expected level); API group "" unless written as group:resource.
CASES = (
    # get = WebSocket (and HTTP GET through a proxy), create = SPDY (POST).
    [(r, ["get", "create"], "Metadata") for r in STREAMS]
    + [(r, ["update", "patch", "delete"], "Metadata") for r in ("pods/proxy", "services/proxy", "nodes/proxy")]
    + [(r, ["get", "list", "watch"], "None") for r in ("pods", "services", "nodes", "events", "apps:deployments")]
    + [(r, ["get"], "None") for r in ("pods/log", "pods/status", "nodes/status")]
    + [(r, ["get", "list", "watch", "create"], "Metadata") for r in ("secrets", "configmaps", "serviceaccounts")]
    + [("rbac.authorization.k8s.io:clusterrolebindings", ["get", "create"], "Metadata")]
    + [("pods", ["create", "delete"], "Metadata")]
)
HEALTH_URLS = ["/healthz", "/healthz/etcd", "/livez", "/readyz", "/version", "/metrics", "/openapi/v2"]


def evaluate(rules: list, verb: str, resource: str = "", url: str = "") -> str:
    group, _, combined = resource.rpartition(":")
    base, _, sub = combined.partition("/")
    for rule in rules:
        if rule.get("verbs") and verb not in rule["verbs"]:
            continue
        if rule.get("resources"):
            if url or not any(
                gr.get("group", "") in (group, "*")
                and (not gr.get("resources") or any(
                    p in (combined, "*") or (sub and p == f"*/{sub}") or (p.endswith("/*") and p[:-2] == base)
                    for p in gr["resources"]))
                for gr in rule["resources"]):
                continue
        elif rule.get("nonResourceURLs"):
            if not url or not any(s == url or (s.endswith("*") and url.startswith(s.rstrip("*"))) for s in rule["nonResourceURLs"]):
                continue
        return rule["level"]
    return "None"


def check(t: dict) -> list[str]:
    errors: list[str] = []
    bodies = {}
    for label in (INIT, JOIN):
        found = re.findall(HEREDOC, t[label], flags=re.S)
        if len(found) != 1:
            errors.append(f"{label}: expected exactly one audit-policy heredoc, found {len(found)}")
            continue
        bodies[label] = found[0]
        policy = yaml.safe_load(found[0]) or {}
        rules = policy.get("rules") or []
        if set(policy) - {"apiVersion", "kind", "omitStages", "rules"}:
            errors.append(f"{label}: unsupported policy keys {sorted(policy)}")
        # A long-running stream emits ResponseStarted (at the upgrade) and ResponseComplete (at the end).
        if policy.get("omitStages") != ["RequestReceived"]:
            errors.append(f"{label}: omitStages must be exactly [RequestReceived], got {policy.get('omitStages')}")
        for rule in rules:
            extra = set(rule) - RULE_KEYS
            if extra or any(set(gr) - {"group", "resources"} for gr in rule.get("resources") or []):
                errors.append(f"{label}: rule uses keys this check does not evaluate: {rule}")
        for resource, verbs, want in CASES:
            for verb in verbs:
                got = evaluate(rules, verb, resource=resource)
                if got != want:
                    errors.append(f"{label}: {resource} {verb}: expected {want}, got {got}")
        for url in HEALTH_URLS:
            for verb in ("get", "post"):  # post: not covered by the read None rule
                got = evaluate(rules, verb, url=url)
                if got != "None":
                    errors.append(f"{label}: {url} {verb}: expected None, got {got}")
    if len(bodies) == 2 and bodies[INIT] != bodies[JOIN]:
        errors.append(f"{INIT} and {JOIN}: audit policies differ")
    if sorted(t["copies"].split()) != sorted([INIT, JOIN]):
        errors.append(f"unexpected copy of an audit Policy (keep it only in the two 02 scripts): {t['copies'].split()}")
    if "check R509 " not in t[REG] or "check-audit-policy-streams.py --mutation-verify" not in t[REG]:
        errors.append(f"{REG} must register R509 with check-audit-policy-streams.py --mutation-verify")
    return errors


def policy_copies(root: Path) -> str:
    """Tracked or new files holding an audit Policy document (YAML file or heredoc)."""
    out = subprocess.run(
        ["git", "-C", str(root), "grep", "--untracked", "-lE", r"apiVersion:.*audit\.k8s\.io/"],
        capture_output=True, text=True, check=False).stdout.split()
    return " ".join(p for p in out if re.search(r"^\s*kind:\s*Policy\s*$", (root / p).read_text(encoding="utf-8", errors="replace"), flags=re.M))


STREAM_LINE = '        resources: ["pods/exec", "pods/attach", "pods/portforward", "pods/proxy", "services/proxy", "nodes/proxy"]\n'
STREAM_RULE = '  - level: Metadata\n    resources:\n      - group: ""\n' + STREAM_LINE
READ_NONE = '  - level: None\n    verbs: ["get", "list", "watch"]\n'
# (name, files, old, new, expected error substring)
MUTATIONS: list[tuple[str, list[str], str, str, str]] = [
    ("stream rule removed", [INIT, JOIN], STREAM_RULE, "", "pods/exec get: expected Metadata, got None"),
    ("stream rule after the read None rule", [INIT, JOIN], STREAM_RULE, "", "pods/exec get: expected Metadata, got None"),
    ("exec dropped", [INIT, JOIN], '"pods/exec", ', "", "pods/exec get"),
    ("attach dropped", [INIT, JOIN], '"pods/attach", ', "", "pods/attach get"),
    ("portforward dropped", [INIT, JOIN], '"pods/portforward", ', "", "pods/portforward get"),
    ("pods/proxy dropped", [INIT, JOIN], '"pods/proxy", ', "", "pods/proxy get"),
    ("services/proxy dropped", [INIT, JOIN], '"services/proxy", ', "", "services/proxy get"),
    ("nodes/proxy dropped", [INIT, JOIN], ', "nodes/proxy"', "", "nodes/proxy get"),
    ("pods/log added", [INIT, JOIN], '"pods/exec", ', '"pods/exec", "pods/log", ', "pods/log get: expected None"),
    ("subresource wildcard", [INIT, JOIN], '"pods/exec", ', '"pods/*", ', "pods/log get: expected None"),
    ("stream rule limited to create", [INIT, JOIN], STREAM_RULE, STREAM_RULE + '    verbs: ["create"]\n', "pods/exec get"),
    ("stream rule at Request", [INIT, JOIN], STREAM_RULE, STREAM_RULE.replace("Metadata", "Request"), "expected Metadata, got Request"),
    ("ResponseStarted omitted", [INIT, JOIN], "omitStages: [RequestReceived]", "omitStages: [RequestReceived, ResponseStarted]", "omitStages"),
    ("unevaluated rule key", [INIT, JOIN], STREAM_RULE, STREAM_RULE + '    users: ["x"]\n', "does not evaluate"),
    ("secrets rule narrowed", [INIT, JOIN], '"secrets", ', "", "secrets get"),
    ("health URL dropped", [INIT, JOIN], '"/healthz*", ', "", "/healthz post"),
    ("read None rule removed", [INIT, JOIN], READ_NONE, "", "pods get: expected None"),
    ("join differs", [JOIN], '"/openapi*"]', '"/openapi*", "/x"]', "audit policies differ"),
    ("join keeps the old policy", [JOIN], STREAM_RULE, "", "scripts/cluster/02-join-control-plane.sh: pods/exec get"),
    ("third copy", ["copies"], INIT, INIT + " docs/common/x.md", "unexpected copy"),
    ("unregistered", [REG], "check R509 ", "check R9999 ", "must register R509"),
]


def main() -> int:
    root = Path(__file__).resolve().parents[3]
    texts = {p: (root / p).read_text(encoding="utf-8") for p in (INIT, JOIN, REG)}
    texts["copies"] = policy_copies(root)
    errors = check(texts)
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    if "--mutation-verify" in sys.argv:
        for name, keys, old, new, reason in MUTATIONS:
            mutated = copy.deepcopy(texts)
            for key in keys:
                if old not in mutated[key]:
                    print(f"FAIL: mutation target not found for {name}", file=sys.stderr)
                    return 1
                mutated[key] = mutated[key].replace(old, new, 1)
                if name == "stream rule after the read None rule":
                    mutated[key] = mutated[key].replace(READ_NONE, READ_NONE + STREAM_RULE, 1)
            errs = check(mutated)
            if not any(reason in e for e in errs):
                print(f"FAIL: mutation not rejected for its reason: {name}: {errs}", file=sys.stderr)
                return 1
        print(f"PASS: R509 stream and proxy requests are audited ({len(MUTATIONS)} mutations rejected)")
        return 0
    print("PASS: R509 stream and proxy requests are audited")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
