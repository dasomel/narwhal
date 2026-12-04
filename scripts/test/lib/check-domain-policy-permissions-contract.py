#!/usr/bin/env python3
"""Pin the Policy and Permissions domain contract schemas against their TS source (R454, #376).

Static checks, no cluster and no node:
  1. schemas/domain-policies-1.0.schema.json and schemas/domain-permissions-1.0.schema.json
     parse, $id and version are pinned, and the shared envelope definitions are equal.
  2. the golden examples (supported, partial, unavailable) validate against their schema and
     carry the capability state their name says.
  3. the schemas' required fields, properties, field types/nullability and enums equal the TS
     types in portal/src/lib/domain/{envelope,policy-read,permissions-read}.ts.
  --mutation-verify proves every case above is rejected for the right reason.

D-DOMAIN-CONTRACT-VALIDATOR: reuses the strict validator and the TS parsing helpers of R450
(check-domain-cluster-contract.py), so the keyword subset and messages stay identical to the
Vitest validator. Cost: R454 depends on R450's helper names. Escape hatch: copy them here.
"""

from __future__ import annotations

import argparse
import copy
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[3]
_spec = importlib.util.spec_from_file_location("r450", Path(__file__).with_name("check-domain-cluster-contract.py"))
r450 = importlib.util.module_from_spec(_spec)  # type: ignore[arg-type]
sys.modules["r450"] = r450
_spec.loader.exec_module(r450)  # type: ignore[union-attr]

DOMAINS = {
    "policies": {"item": "PolicyDomainObject", "ts": "policy"},
    "permissions": {"item": "PermissionDomainObject", "ts": "permission"},
}
KINDS = ("supported", "partial", "unavailable")
# D-EVIDENCE-OPTIONAL (#365): `evidence` is optional in policies-1.0 (additive within 1.0); the "legacy"
# golden is a supported response WITHOUT it and must keep validating. Cost: one more golden. Escape hatch: drop with 2.0.
EXTRA_EXAMPLES = (("policies", "legacy"),)
TS_PATHS = {
    "envelope": ROOT / "portal/src/lib/domain/envelope.ts",
    "cluster": ROOT / "portal/src/lib/domain/cluster.ts",
    "types": ROOT / "portal/src/types/cluster.ts",
    "event": ROOT / "portal/src/types/event-envelope.ts",
    "policy": ROOT / "portal/src/lib/domain/policy-read.ts",
    "policy-state": ROOT / "portal/src/lib/domain/policy.ts",
    "permission": ROOT / "portal/src/lib/domain/permissions-read.ts",
    "effective": ROOT / "portal/src/app/api/settings/effective-permissions/route.ts",
}
EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_VERSION = "1.0"
# D-DOMAIN-CONSTRAINTS: TS cannot express these, so they are a fixed table (schema, definition, field, keyword, value).
# Cost: a deliberate change needs a table edit. Escape hatch: derive them from a TS branded type.
EXPECTED_CONSTRAINTS = (
    ("policies", "DomainFreshness", "cacheAgeSeconds", "minimum", 0),
    ("policies", "PolicyDomainObject", "id", "minLength", 1),
    ("policies", "PolicyDomainObject", "name", "minLength", 1),
    ("policies", "PolicyDomainObject", "ruleCount", "minimum", 0),
    ("policies", "PolicyEvidenceDomain", "fail", "minimum", 0),
    ("policies", "PolicyViolationSample", "name", "minLength", 1),
    ("permissions", "DomainFreshness", "cacheAgeSeconds", "minimum", 0),
    ("permissions", "PermissionIdentity", "role", "minLength", 1),
    ("permissions", "PermissionNamespace", "name", "minLength", 1),
)
ENVELOPE_DEFS = ("DomainSourceKind", "DomainCapabilityStatus", "DomainFreshness", "DomainEnvelopeCapability")


def schema_id(name: str) -> str:
    return f"https://dasomel.github.io/narwhal/schemas/domain-{name}-1.0.schema.json"


def example_path(name: str, kind: str) -> Path:
    return ROOT / f"schemas/examples/domain-{name}-1.0.{kind}.response.json"


def schema_path(name: str) -> Path:
    return ROOT / f"schemas/domain-{name}-1.0.schema.json"


# ------------------------------------------------------------- TS parsing
def ts_inline_object(ts_type: str, label: str) -> r450.TsFields | str:
    """Parse `{ a: string; b: X | null }` or `Array<{ ... }>` into (required, optional, types)."""
    inner = re.fullmatch(r"(?:Array<)?\{(.*)\}>?", ts_type.strip())
    if not inner:
        return f"{label} is not an inline object type: {ts_type!r}"
    required: set[str] = set()
    optional: set[str] = set()
    types: dict[str, str] = {}
    for member in filter(None, (m.strip() for m in inner.group(1).split(";"))):
        parsed = re.fullmatch(r"(\w+)(\?)?\s*:\s*(.+)", member)
        if not parsed:
            return f"{label} member not parseable: {member!r}"
        (optional if parsed.group(2) else required).add(parsed.group(1))
        types[parsed.group(1)] = parsed.group(3).strip()
    return required, optional, types


def union_members(ts_type: str) -> set[str]:
    return set(re.findall(r"\"([^\"]+)\"", ts_type))


def ts_const_array(text: str, name: str, label: str) -> set[str] | str:
    match = re.search(r"export const " + re.escape(name) + r"\s*=\s*\[(.*?)\]\s*as const", text, re.S)
    if not match:
        return f"const array {name} not found in {label}"
    return set(re.findall(r"\"([^\"]+)\"", match.group(1)))


# ------------------------------------------------------------------ checks
def check_contract(schemas: dict[str, Any], examples: dict[tuple[str, str], Any], ts: dict[str, str]) -> list[str]:
    errors: list[str] = []
    cmp_object, cmp_enum = r450._cmp_object, r450._cmp_enum

    # 1. pinned identity, version and strictness, per schema
    ts_version = re.search(r"DOMAIN_ENVELOPE_SCHEMA_VERSION[^=]*=\s*\"([^\"]+)\"", ts["envelope"])
    if not ts_version or ts_version.group(1) != EXPECTED_VERSION:
        errors.append(f"TS DOMAIN_ENVELOPE_SCHEMA_VERSION is not {EXPECTED_VERSION}")
    for name in DOMAINS:
        schema = schemas[name]
        if schema.get("$schema") != EXPECTED_DRAFT:
            errors.append(f"{name} $schema is not {EXPECTED_DRAFT}")
        if schema.get("$id") != schema_id(name):
            errors.append(f"{name} $id is not pinned to {schema_id(name)}")
        if schema.get("properties", {}).get("schemaVersion", {}).get("const") != EXPECTED_VERSION:
            errors.append(f"{name} schemaVersion const is not pinned to {EXPECTED_VERSION}")
        # D-DOMAIN-SCHEMA-ENVELOPE-DUP: both copies equal each other and the TS envelope.
        for def_name in ENVELOPE_DEFS:
            if schema.get("$defs", {}).get(def_name) != schemas["policies"].get("$defs", {}).get(def_name):
                errors.append(f"{name} envelope definition {def_name} differs between the policies and permissions schemas")

    # 2. TS <-> schema
    envelope_ts = r450.ts_interface(ts["envelope"], "DomainEnvelope", "envelope.ts")
    for name, meta in DOMAINS.items():
        schema = schemas[name]
        defs = schema.get("$defs", {})
        cmp_object(errors, schema, f"{name} response", envelope_ts, defs=defs, item_refs={"items": meta["item"]})
        cmp_object(errors, defs.get("DomainFreshness", {}), f"{name} DomainFreshness", r450.ts_interface(ts["cluster"], "DomainFreshness", "cluster.ts"))
        cmp_object(errors, defs.get("DomainEnvelopeCapability", {}), f"{name} DomainEnvelopeCapability", r450.ts_interface(ts["envelope"], "DomainEnvelopeCapability", "envelope.ts"))
        cmp_enum(errors, defs.get("DomainSourceKind", {}).get("enum"), f"{name} source kind", r450.ts_union(ts["cluster"], "DomainSourceKind", "cluster.ts"))
        cmp_enum(errors, defs.get("DomainCapabilityStatus", {}).get("enum"), f"{name} capability status", r450.ts_union(ts["types"], "ClusterCapabilityStatus", "types/cluster.ts"))
        if not re.search(r"export type DomainCapabilityStatus\s*=\s*ClusterCapabilityStatus\b", ts["envelope"]):
            errors.append("TS DomainCapabilityStatus is no longer an alias of ClusterCapabilityStatus")
        items = schema.get("properties", {}).get("items", {})
        if items.get("items", {}).get("$ref") != f"#/$defs/{meta['item']}":
            errors.append(f"{name} items must reference {meta['item']}")

    pol = schemas["policies"]["$defs"]
    pol_obj = pol.get("PolicyDomainObject", {})
    pol_props = pol_obj.get("properties", {})
    pol_ts = r450.ts_interface(ts["policy"], "PolicyDomainObject", "policy-read.ts")
    cmp_object(errors, pol_obj, "PolicyDomainObject", pol_ts, defs=pol)
    cmp_object(errors, pol.get("EventResource", {}), "EventResource", r450.ts_interface(ts["event"], "EventResource", "event-envelope.ts"), frozenset({"cluster"}))
    if "cluster" not in pol.get("EventResource", {}).get("required", []):
        errors.append("EventResource must require cluster (D-DOMAIN-SCHEMA-RESOURCE-CLUSTER)")
    cmp_enum(errors, pol_props.get("enforcement", {}).get("enum"), "enforcement", r450.ts_union(ts["policy"], "PolicyEnforcement", "policy-read.ts"))
    cmp_enum(errors, pol_props.get("state", {}).get("enum"), "policy state", ts_const_array(ts["policy-state"], "POLICY_STATES", "policy.ts"))
    if not isinstance(pol_ts, str):
        cmp_enum(errors, pol_props.get("scope", {}).get("enum"), "policy scope", union_members(pol_ts[2].get("scope", "")))
    # #365 evidence: the nested definitions are pinned to their TS interfaces and the evidence status enum.
    pol_evidence = pol.get("PolicyEvidenceDomain", {})
    cmp_object(errors, pol_evidence, "PolicyEvidenceDomain", r450.ts_interface(ts["policy"], "PolicyEvidenceDomain", "policy-read.ts"), defs=pol, item_refs={"rules": "PolicyRuleEvidence", "sample": "PolicyViolationSample"})
    cmp_object(errors, pol.get("PolicyRuleEvidence", {}), "PolicyRuleEvidence", r450.ts_interface(ts["policy"], "PolicyRuleEvidence", "policy-read.ts"))
    cmp_object(errors, pol.get("PolicyViolationSample", {}), "PolicyViolationSample", r450.ts_interface(ts["policy"], "PolicyViolationSample", "policy-read.ts"))
    cmp_enum(errors, pol_evidence.get("properties", {}).get("status", {}).get("enum"), "policy evidence status", r450.ts_union(ts["policy"], "PolicyEvidenceStatus", "policy-read.ts"))
    if pol_props.get("evidence", {}).get("$ref") != "#/$defs/PolicyEvidenceDomain":
        errors.append("PolicyDomainObject.evidence must reference PolicyEvidenceDomain")

    perm = schemas["permissions"]["$defs"]
    perm_obj = perm.get("PermissionDomainObject", {})
    perm_props = perm_obj.get("properties", {})
    perm_ts = r450.ts_interface(ts["permission"], "PermissionDomainObject", "permissions-read.ts")
    cmp_object(errors, perm_obj, "PermissionDomainObject", perm_ts, defs=perm, item_refs={"namespaces": "PermissionNamespace"})
    if perm_props.get("id", {}).get("const") != "self":
        errors.append("PermissionDomainObject.id const must be 'self'")
    if not isinstance(perm_ts, str) and perm_ts[2].get("id") != "\"self\"":
        errors.append("TS PermissionDomainObject.id must stay the literal \"self\"")
    if not isinstance(perm_ts, str):
        cmp_object(errors, perm.get("PermissionIdentity", {}), "PermissionIdentity", ts_inline_object(perm_ts[2].get("identity", ""), "PermissionDomainObject.identity"))
        ns_ts = ts_inline_object(perm_ts[2].get("namespaces", ""), "PermissionDomainObject.namespaces")
        cmp_object(errors, perm.get("PermissionNamespace", {}), "PermissionNamespace", ns_ts)
        if not isinstance(ns_ts, str):
            cmp_enum(errors, perm.get("PermissionNamespace", {}).get("properties", {}).get("via", {}).get("enum"), "namespace via", union_members(ns_ts[2].get("via", "")))
    claim = re.search(r"groupClaimStatus:\s*((?:\"[^\"]+\"\s*\|?\s*)+)", ts["effective"])
    if not claim:
        errors.append("groupClaimStatus union not found in effective-permissions route.ts")
    else:
        cmp_enum(errors, perm_props.get("claimStatus", {}).get("enum"), "claimStatus", union_members(claim.group(1)))

    for name, def_name, field, keyword, value in EXPECTED_CONSTRAINTS:
        prop = schemas[name].get("$defs", {}).get(def_name, {}).get("properties", {}).get(field, {})
        if prop.get(keyword) != value:
            errors.append(f"{name} {def_name}.{field} must set {keyword} {value} (pinned constraint)")

    # 3. golden examples validate and carry the state their name says
    for (name, kind), example in sorted(examples.items()):
        for err in r450.validate_schema(schemas[name], schemas[name], example):
            errors.append(f"example {name}/{kind}: {err}")
        if not isinstance(example, dict):
            continue
        status = (example.get("capability") or {}).get("status")
        degraded, items = example.get("degraded"), example.get("items")
        want = {"supported": ("supported", False), "legacy": ("supported", False), "partial": ("partial", True), "unavailable": ("unavailable", True)}[kind]
        if status != want[0]:
            errors.append(f"example {name}/{kind} capability status is {status!r}, expected {want[0]!r}")
        if degraded is not want[1]:
            errors.append(f"example {name}/{kind} degraded must be {want[1]}")
        if kind == "unavailable" and items != []:
            errors.append(f"example {name}/{kind} must have no items")
        if kind != "unavailable" and not items:
            errors.append(f"example {name}/{kind} must have items")
    legacy = examples.get(("policies", "legacy"), {})
    if isinstance(legacy, dict) and any("evidence" in i for i in legacy.get("items", []) if isinstance(i, dict)):
        errors.append("example policies/legacy must carry no evidence (it pins evidence as optional)")
    if "evidence" in pol_obj.get("required", []):
        errors.append("PolicyDomainObject.evidence must stay optional in 1.0 (D-EVIDENCE-OPTIONAL)")
    policies_supported = examples.get(("policies", "supported"), {})
    scopes = {i.get("scope") for i in policies_supported.get("items", []) if isinstance(i, dict)} if isinstance(policies_supported, dict) else set()
    for needed in ("cluster", "namespace"):
        if needed not in scopes:
            errors.append(f"example policies/supported has no {needed}-scoped policy")
    return errors


# --------------------------------------------------------------- mutations
Mutation = tuple[dict[str, Any], dict[tuple[str, str], Any], dict[str, str], str]


def build_mutations(schemas: dict[str, Any], examples: dict[tuple[str, str], Any], ts: dict[str, str]) -> dict[str, Mutation]:
    out: dict[str, Mutation] = {}

    def ex(name: str, key: tuple[str, str], fn: Callable[[dict[str, Any]], None], expected: str) -> None:
        m = copy.deepcopy(examples)
        fn(m[key])
        out[name] = (schemas, m, ts, expected)

    def sc(name: str, which: str, fn: Callable[[dict[str, Any]], None], expected: str) -> None:
        m = copy.deepcopy(schemas)
        fn(m[which])
        out[name] = (m, examples, ts, expected)

    def tsm(name: str, key: str, old: str, new: str, expected: str) -> None:
        assert old in ts[key], f"mutation anchor missing for {name}"
        out[name] = (schemas, examples, {**ts, key: ts[key].replace(old, new, 1)}, expected)

    pol_s, perm_s = ("policies", "supported"), ("permissions", "supported")
    # instance rejections
    ex("policies mutated schemaVersion", pol_s, lambda m: m.update(schemaVersion="2.0"), "$.schemaVersion: expected const")
    ex("permissions mutated schemaVersion", perm_s, lambda m: m.update(schemaVersion="1.1"), "$.schemaVersion: expected const")
    ex("policies missing required freshness", pol_s, lambda m: m.pop("freshness"), "required property 'freshness' missing")
    ex("permissions missing required degraded", perm_s, lambda m: m.pop("degraded"), "required property 'degraded' missing")
    ex("policy item missing id", pol_s, lambda m: m["items"][0].pop("id"), "$.items[0]: required property 'id' missing")
    ex("permission item missing identity", perm_s, lambda m: m["items"][0].pop("identity"), "required property 'identity' missing")
    ex("policies unknown top-level field", pol_s, lambda m: m.update(clusters=[]), "additional property 'clusters' not allowed")
    ex("policy item leaks raw rules", pol_s, lambda m: m["items"][0].update(rules=[]), "additional property 'rules' not allowed")
    ex("permission item leaks configured", perm_s, lambda m: m["items"][0].update(configured={}), "additional property 'configured' not allowed")
    ex("policy enforcement wrong enum", pol_s, lambda m: m["items"][0].update(enforcement="Block"), "enforcement: value \"Block\" not in enum")
    ex("policy state wrong enum", pol_s, lambda m: m["items"][0].update(state="healthy"), "state: value \"healthy\" not in enum")
    ex("capability status wrong enum", pol_s, lambda m: m["capability"].update(status="enabled"), "capability.status: value \"enabled\" not in enum")
    ex("permission via wrong enum", perm_s, lambda m: m["items"][0]["namespaces"][0].update(via="regex"), "via: value \"regex\" not in enum")
    ex("permission claimStatus wrong enum", perm_s, lambda m: m["items"][0].update(claimStatus="bad"), "claimStatus: value \"bad\" not in enum")
    ex("permission id not self", perm_s, lambda m: m["items"][0].update(id="other"), "$.items[0].id: expected const")
    ex("policy ready wrong type", pol_s, lambda m: m["items"][0].update(ready="yes"), "ready: wrong type, expected boolean")
    ex("degraded wrong type", perm_s, lambda m: m.update(degraded="false"), "degraded: wrong type, expected boolean")
    ex("policy namespace wrong type", pol_s, lambda m: m["items"][1].update(namespace=1), "namespace: wrong type, expected string|null")
    ex("policy resource without cluster", pol_s, lambda m: m["items"][0].update(resource={}), "resource: required property 'cluster' missing")
    ex("malformed generatedAt", pol_s, lambda m: m.update(generatedAt="yesterday"), "generatedAt: not a date-time")
    ex("partial example claims supported", ("policies", "partial"), lambda m: m["capability"].update(status="supported"), "example policies/partial capability status")
    ex("partial example not degraded", ("permissions", "partial"), lambda m: m.update(degraded=False), "example permissions/partial degraded must be True")
    ex("unavailable example has items", ("policies", "unavailable"), lambda m: m.update(items=[copy.deepcopy(examples[pol_s]["items"][0])]), "example policies/unavailable must have no items")
    ex("unavailable example claims partial", ("permissions", "unavailable"), lambda m: m["capability"].update(status="partial"), "example permissions/unavailable capability status")
    ex("supported example degraded", pol_s, lambda m: m.update(degraded=True), "example policies/supported degraded must be False")
    ex("supported policies loses cluster scope", pol_s, lambda m: m.update(items=m["items"][1:]), "example policies/supported has no cluster-scoped policy")

    # schema drift against a fixed TS source
    sc("policies $id changed", "policies", lambda m: m.update({"$id": "https://example.invalid/p.json"}), "policies $id is not pinned")
    sc("permissions $id changed", "permissions", lambda m: m.update({"$id": "https://example.invalid/q.json"}), "permissions $id is not pinned")
    sc("permissions schemaVersion const bumped", "permissions", lambda m: m["properties"]["schemaVersion"].update(const="1.1"), "permissions schemaVersion const is not pinned")
    sc("policies schema drops required degraded", "policies", lambda m: m["required"].remove("degraded"), "policies response required fields differ from TS")
    sc("permissions schema adds required owner", "permissions", lambda m: m["required"].append("owner"), "permissions response required fields differ from TS")
    sc("policies root opened to extra fields", "policies", lambda m: m.pop("additionalProperties"), "policies response must set additionalProperties false")
    sc("policy schema drops required severity", "policies", lambda m: m["$defs"]["PolicyDomainObject"]["required"].remove("severity"), "PolicyDomainObject required fields differ from TS")
    sc("policy schema makes title non-nullable", "policies", lambda m: m["$defs"]["PolicyDomainObject"]["properties"]["title"].update(type="string"), "PolicyDomainObject.title type differs from TS")
    sc("policy enforcement loses Mixed", "policies", lambda m: m["$defs"]["PolicyDomainObject"]["properties"]["enforcement"]["enum"].remove("Mixed"), "enforcement enum differs from TS")
    sc("policy state loses drifted", "policies", lambda m: m["$defs"]["PolicyDomainObject"]["properties"]["state"]["enum"].remove("drifted"), "policy state enum differs from TS")
    sc("policy evidence made required again", "policies", lambda m: m["$defs"]["PolicyDomainObject"]["required"].append("evidence"), "PolicyDomainObject.evidence must stay optional")
    ex("legacy example gains evidence", ("policies", "legacy"), lambda m: m["items"][0].update(evidence=copy.deepcopy(examples[pol_s]["items"][0]["evidence"])), "example policies/legacy must carry no evidence")
    tsm("TS evidence required again", "policy", "  evidence?: PolicyEvidenceDomain", "  evidence: PolicyEvidenceDomain", "PolicyDomainObject required fields differ from TS")
    sc("policy evidence drops required status", "policies", lambda m: m["$defs"]["PolicyEvidenceDomain"]["required"].remove("status"), "PolicyEvidenceDomain required fields differ from TS")
    sc("policy evidence counts non-nullable", "policies", lambda m: m["$defs"]["PolicyEvidenceDomain"]["properties"]["fail"].update(type="integer"), "PolicyEvidenceDomain.fail type differs from TS")
    sc("policy evidence status loses not-installed", "policies", lambda m: m["$defs"]["PolicyEvidenceDomain"]["properties"]["status"]["enum"].remove("not-installed"), "policy evidence status enum differs from TS")
    sc("policy evidence sample items wrong def", "policies", lambda m: m["$defs"]["PolicyEvidenceDomain"]["properties"]["sample"]["items"].update({"$ref": "#/$defs/PolicyRuleEvidence"}), "PolicyEvidenceDomain.sample items must reference PolicyViolationSample")
    sc("policy sample gains message", "policies", lambda m: m["$defs"]["PolicyViolationSample"]["properties"].update(message={"type": "string"}), "PolicyViolationSample properties differ from TS")
    sc("policy evidence ref dropped", "policies", lambda m: m["$defs"]["PolicyDomainObject"]["properties"]["evidence"].update({"$ref": "#/$defs/EventResource"}), "PolicyDomainObject.evidence must reference PolicyEvidenceDomain")
    sc("policy scope gains global", "policies", lambda m: m["$defs"]["PolicyDomainObject"]["properties"]["scope"]["enum"].append("global"), "policy scope enum differs from TS")
    sc("policy resource stops requiring cluster", "policies", lambda m: m["$defs"]["EventResource"]["required"].remove("cluster"), "EventResource must require cluster")
    sc("policies items reference wrong def", "policies", lambda m: m["properties"]["items"]["items"].update({"$ref": "#/$defs/EventResource"}), "policies items must reference PolicyDomainObject")
    sc("permission schema adds property", "permissions", lambda m: m["$defs"]["PermissionDomainObject"]["properties"].update(claims={"type": "object"}), "PermissionDomainObject properties differ from TS")
    sc("permission id const changed", "permissions", lambda m: m["$defs"]["PermissionDomainObject"]["properties"]["id"].update(const="me"), "PermissionDomainObject.id const must be 'self'")
    sc("permission claimStatus loses no_groups", "permissions", lambda m: m["$defs"]["PermissionDomainObject"]["properties"]["claimStatus"]["enum"].remove("no_groups"), "claimStatus enum differs from TS")
    sc("permission via loses all", "permissions", lambda m: m["$defs"]["PermissionNamespace"]["properties"]["via"]["enum"].remove("all"), "namespace via enum differs from TS")
    sc("permission identity drops email", "permissions", lambda m: m["$defs"]["PermissionIdentity"]["required"].remove("email"), "PermissionIdentity required fields differ from TS")
    sc("permission owner non-nullable", "permissions", lambda m: m["$defs"]["PermissionNamespace"]["properties"]["owner"].update(type="string"), "PermissionNamespace.owner type differs from TS")
    sc("envelope capability enum drift", "permissions", lambda m: m["$defs"]["DomainCapabilityStatus"]["enum"].remove("partial"), "capability status enum differs from TS")
    sc("envelope copies diverge", "permissions", lambda m: m["$defs"]["DomainFreshness"]["properties"]["cacheAgeSeconds"].update(minimum=1), "envelope definition DomainFreshness differs between")

    sc("permissions namespaces items emptied", "permissions", lambda m: m["$defs"]["PermissionDomainObject"]["properties"]["namespaces"].update(items={}), "PermissionDomainObject.namespaces items must reference PermissionNamespace")
    sc("permissions namespaces items wrong definition", "permissions", lambda m: m["$defs"]["PermissionDomainObject"]["properties"]["namespaces"]["items"].update({"$ref": "#/$defs/PermissionIdentity"}), "PermissionDomainObject.namespaces items must reference PermissionNamespace")
    sc("permissions mappedTeams items emptied", "permissions", lambda m: m["$defs"]["PermissionDomainObject"]["properties"]["mappedTeams"].update(items={}), "PermissionDomainObject.mappedTeams items type differs from TS")
    sc("permissions mappedTeams items retyped", "permissions", lambda m: m["$defs"]["PermissionDomainObject"]["properties"]["mappedTeams"]["items"].update(type="number"), "PermissionDomainObject.mappedTeams items type differs from TS")
    sc("policies items emptied", "policies", lambda m: m["properties"]["items"].update(items={}), "policies response.items items must reference PolicyDomainObject")
    for c_name, c_def, c_field, c_kw, c_val in EXPECTED_CONSTRAINTS:
        sc(f"{c_name} {c_def}.{c_field} drops {c_kw}", c_name, lambda m, d=c_def, f=c_field, k=c_kw: m["$defs"][d]["properties"][f].pop(k), f"{c_name} {c_def}.{c_field} must set {c_kw} {c_val}")
    sc("permissions role minLength loosened", "permissions", lambda m: m["$defs"]["PermissionIdentity"]["properties"]["role"].update(minLength=0), "permissions PermissionIdentity.role must set minLength 1")

    # TS drift against fixed schemas
    tsm("TS envelope adds required field", "envelope", "  items: T[]\n}", "  items: T[]\n  total: number\n}", "response required fields differ from TS")
    tsm("TS envelope degraded retyped", "envelope", "  degraded: boolean", "  degraded: string", "response.degraded type differs from TS")
    tsm("TS capability detail required", "envelope", "  detail?: string", "  detail: string", "DomainEnvelopeCapability required fields differ from TS")
    tsm("TS envelope version bumped", "envelope", "DOMAIN_ENVELOPE_SCHEMA_VERSION: DomainEnvelopeSchemaVersion = \"1.0\"", "DOMAIN_ENVELOPE_SCHEMA_VERSION: DomainEnvelopeSchemaVersion = \"1.1\"", "TS DOMAIN_ENVELOPE_SCHEMA_VERSION is not 1.0")
    tsm("TS capability status alias dropped", "envelope", "DomainCapabilityStatus = ClusterCapabilityStatus", "DomainCapabilityStatus = \"ok\"", "TS DomainCapabilityStatus is no longer an alias")
    tsm("TS policy adds required field", "policy", "  resource: EventResource\n}", "  resource: EventResource\n  owner: string\n}", "PolicyDomainObject required fields differ from TS")
    tsm("TS evidence adds required field", "policy", "  exceptionsEnforcementVerified?: boolean\n}", "  exceptionsEnforcementVerified?: boolean\n  owner: string\n}", "PolicyEvidenceDomain required fields differ from TS")
    tsm("TS enforcement-verified made required", "policy", "  exceptionsEnforcementVerified?: boolean", "  exceptionsEnforcementVerified: boolean", "PolicyEvidenceDomain required fields differ from TS")
    tsm("TS evidence status adds value", "policy", "\"not-installed\" | \"unavailable\"", "\"not-installed\" | \"stale\" | \"unavailable\"", "policy evidence status enum differs from TS")
    tsm("TS evidence unsafe-count type changed", "policy", "  exceptionsUnsafe: number | null", "  exceptionsUnsafe: string", "PolicyEvidenceDomain.exceptionsUnsafe type differs from TS")
    tsm("TS evidence count non-nullable", "policy", "  fail: number | null", "  fail: number", "PolicyEvidenceDomain.fail type differs from TS")
    tsm("TS policy ruleCount retyped", "policy", "  ruleCount: number", "  ruleCount: string", "PolicyDomainObject.ruleCount type differs from TS")
    tsm("TS policy severity non-nullable", "policy", "  severity: string | null", "  severity: string", "PolicyDomainObject.severity type differs from TS")
    tsm("TS policy enforcement adds value", "policy", "| \"Disabled\" | \"unknown\"", "| \"Disabled\" | \"Paused\" | \"unknown\"", "enforcement enum differs from TS")
    tsm("TS policy scope adds value", "policy", "scope: \"cluster\" | \"namespace\"", "scope: \"cluster\" | \"namespace\" | \"global\"", "policy scope enum differs from TS")
    tsm("TS policy states add value", "policy-state", "  \"unknown\",\n] as const", "  \"unknown\",\n  \"stale\",\n] as const", "policy state enum differs from TS")
    tsm("TS policy interface renamed", "policy", "export interface PolicyDomainObject", "export interface PolicyDomainThing", "interface PolicyDomainObject not found in policy-read.ts")
    tsm("TS permission adds field", "permission", "  argocdProjects: string[]\n}", "  argocdProjects: string[]\n  groups: string[]\n}", "PermissionDomainObject required fields differ from TS")
    tsm("TS permission id widened", "permission", "  id: \"self\"", "  id: string", "TS PermissionDomainObject.id must stay")
    tsm("TS permission identity email non-nullable", "permission", "email: string | null; role", "email: string; role", "PermissionIdentity.email type differs from TS")
    tsm("TS permission via adds value", "permission", "via: \"label\" | \"pattern\" | \"all\"", "via: \"label\" | \"pattern\" | \"all\" | \"regex\"", "namespace via enum differs from TS")
    tsm("TS claim status adds value", "effective", "\"ok\" | \"unknown_groups\" | \"no_groups\"", "\"ok\" | \"unknown_groups\" | \"no_groups\" | \"stale\"", "claimStatus enum differs from TS")
    tsm("TS permission owner non-nullable", "permission", "owner: string | null }>", "owner: string }>", "PermissionNamespace.owner type differs from TS")
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description="Pin the Policy and Permissions domain contract schemas (R454).")
    parser.add_argument("--mutation-verify", action="store_true", help="Run negative mutation checks in memory.")
    args = parser.parse_args()

    try:
        schemas = {n: json.loads(schema_path(n).read_text(encoding="utf-8")) for n in DOMAINS}
        examples = {(n, k): json.loads(example_path(n, k).read_text(encoding="utf-8")) for n in DOMAINS for k in KINDS}
        examples.update({(n, k): json.loads(example_path(n, k).read_text(encoding="utf-8")) for n, k in EXTRA_EXAMPLES})
        ts = {key: path.read_text(encoding="utf-8") for key, path in TS_PATHS.items()}
    except (OSError, json.JSONDecodeError) as exc:
        print(f"FAIL: could not load contract inputs: {exc}")
        return 1

    errors = check_contract(schemas, examples, ts)
    if errors:
        for err in errors:
            print(f"FAIL: {err}")
        return 1

    if args.mutation_verify:
        mutations = build_mutations(schemas, examples, ts)
        for name, (m_schemas, m_examples, m_ts, expected) in mutations.items():
            if not any(expected in err for err in check_contract(m_schemas, m_examples, m_ts)):
                print(f"FAIL: mutation did not produce expected error {expected!r}: {name}")
                return 1
        print(f"PASS: domain-policies/permissions-1.0 contracts pinned to TS ({len(examples)} golden examples); {len(mutations)} mutations rejected")
    else:
        print(f"PASS: domain-policies/permissions-1.0 contracts pinned to TS ({len(examples)} golden examples)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
