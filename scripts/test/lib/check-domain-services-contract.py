#!/usr/bin/env python3
"""Pin the Service domain contract schema against its TS source (R455, #376).

Static checks, no cluster and no node:
  1. schemas/domain-services-1.0.schema.json parses, $id and version are pinned.
  2. the golden examples (supported, partial, unavailable) validate against the schema and
     carry the capability state their name says; the partial one covers a cluster-scoped
     (namespace null) service.
  3. the schema's required fields, properties, field types/nullability, $ref targets, array
     element refs and enums equal the TS types in portal/src/lib/domain/{envelope,service}.ts,
     and a fixed constraint table (minLength/minimum/format) is pinned exactly: a missing or an
     extra constraint keyword on any property fails.
  --mutation-verify proves every case above is rejected for the right reason.

D-SERVICES-CONTRACT-HELPERS: the strict validator and the TS parsing helpers come from R450
(check-domain-cluster-contract.py), but the object/array comparison (_cmp_array_items,
Array<> support, nullable inline objects) is copied here instead of edited into R450, because
the policy/permissions schema change (R454) edits those R450 functions and a second edit would
conflict on merge. Cost: two near-identical comparison helpers. Escape hatch: the copy must stay
until R450's _cmp_object supports nullable inline objects (the lastDeploy branch below); #925's
_cmp_object has none, so deleting the copy once #925 merges would silently drop the lastDeploy
comparison. Only then call r450._cmp_object with item_refs.
D-SERVICES-NULLABLE-OBJECT: `lastDeploy: ServiceLastDeploy | null` is declared inline as
type [object, null] (the validator subset has no anyOf); this check compares that inline
object to the TS interface ServiceLastDeploy.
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

KINDS = ("supported", "partial", "unavailable")
TS_PATHS = {
    "envelope": ROOT / "portal/src/lib/domain/envelope.ts",
    "cluster": ROOT / "portal/src/lib/domain/cluster.ts",
    "types": ROOT / "portal/src/types/cluster.ts",
    "event": ROOT / "portal/src/types/event-envelope.ts",
    "service": ROOT / "portal/src/lib/domain/service.ts",
}
SCHEMA_PATH = ROOT / "schemas/domain-services-1.0.schema.json"
EXPECTED_ID = "https://dasomel.github.io/narwhal/schemas/domain-services-1.0.schema.json"
EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_VERSION = "1.0"
# D-DOMAIN-CONSTRAINTS: TS cannot express these, so they are a fixed table (definition, field, keyword, value);
# "$root" is the response object itself. The table is exact: any constraint keyword (CONSTRAINT_KEYWORDS) on any
# property that is not listed fails. Cost: a deliberate change needs a table edit. Escape hatch: derive them from a TS branded type.
CONSTRAINT_KEYWORDS = frozenset({
    "minLength", "maxLength", "pattern", "format", "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum",
    "multipleOf", "minItems", "maxItems", "uniqueItems", "minProperties", "maxProperties",
})
EXPECTED_CONSTRAINTS = (
    ("$root", "generatedAt", "format", "date-time"),
    ("$root", "correlationId", "minLength", 1),
    ("DomainFreshness", "asOf", "format", "date-time"),
    ("DomainFreshness", "cacheAgeSeconds", "minimum", 0),
    ("ServiceDomainObject", "id", "minLength", 1),
    ("ServiceDomainObject", "name", "minLength", 1),
    ("ServiceDeepLink", "tool", "minLength", 1),
    ("ServiceDeepLink", "label", "minLength", 1),
    ("ServiceDeepLink", "url", "minLength", 1),
    ("EventResource", "cluster", "minLength", 1),
)


def example_path(kind: str) -> Path:
    return ROOT / f"schemas/examples/domain-services-1.0.{kind}.response.json"


# ------------------------------------------------------------- comparison
def _cmp_array_items(errors: list[str], items: Any, label: str, field: str, ts_type: str, defs: dict[str, Any], item_refs: dict[str, str]) -> None:
    """`items` must be the primitive type or a $ref to the definition of the TS element type (item_refs[field] overrides)."""
    elem = (ts_type[:-2] if ts_type.endswith("[]") else ts_type[len("Array<"):-1]).strip()
    prims = r450.ts_primitive_set(elem)
    if prims is not None:
        got = r450.schema_primitive_set(items) if isinstance(items, dict) else None
        if got != prims:
            errors.append(f"{label} items type differs from TS: schema={sorted(got or [])} ts={sorted(prims)}")
        return
    expected = item_refs.get(field) or (elem if re.fullmatch(r"[A-Z]\w*", elem) else None)
    if expected is None:
        errors.append(f"{label} items element type {elem!r} needs an item_refs entry")
    elif not isinstance(items, dict) or items.get("$ref") != f"#/$defs/{expected}":
        errors.append(f"{label} items must reference {expected}, got {json.dumps(items)}")
    elif expected not in defs:
        errors.append(f"{label} items reference {expected} is not defined in $defs")


def _cmp_object(
    errors: list[str],
    schema_def: dict[str, Any],
    label: str,
    ts: r450.TsFields | str,
    defs: dict[str, Any],
    ts_sources: dict[str, str],
    extra_required: frozenset[str] = frozenset(),
    item_refs: dict[str, str] | None = None,
) -> None:
    if isinstance(ts, str):
        errors.append(ts)
        return
    ts_required, ts_optional, ts_types = ts
    schema_required = set(schema_def.get("required", [])) - extra_required
    schema_props = set(schema_def.get("properties", {}))
    if schema_required != ts_required:
        errors.append(
            f"{label} required fields differ from TS: schema-only={sorted(schema_required - ts_required)} "
            f"ts-only={sorted(ts_required - schema_required)}"
        )
    if schema_props != ts_required | ts_optional:
        errors.append(
            f"{label} properties differ from TS: schema-only={sorted(schema_props - ts_required - ts_optional)} "
            f"ts-only={sorted((ts_required | ts_optional) - schema_props)}"
        )
    if schema_def.get("additionalProperties") is not False:
        errors.append(f"{label} must set additionalProperties false (D-DOMAIN-SCHEMA-STRICT)")
    for field, ts_type in sorted(ts_types.items()):
        prop = schema_def.get("properties", {}).get(field)
        if prop is None:
            continue
        ts_prims = r450.ts_primitive_set(ts_type)
        nullable_obj = re.fullmatch(r"([A-Z]\w*)\s*\|\s*null", ts_type)
        if ts_prims is not None:
            schema_prims = r450.schema_primitive_set(prop)
            if schema_prims != ts_prims:
                errors.append(f"{label}.{field} type differs from TS: schema={sorted(schema_prims or [])} ts={sorted(ts_prims)}")
        elif ts_type.endswith("[]") or ts_type.startswith("Array<"):
            if prop.get("type") != "array":
                errors.append(f"{label}.{field} type differs from TS: TS is an array, schema is not")
            else:
                _cmp_array_items(errors, prop.get("items"), f"{label}.{field}", field, ts_type, defs, item_refs or {})
        elif nullable_obj and not ({"$ref", "const", "enum"} & set(prop)):
            # D-SERVICES-NULLABLE-OBJECT: inline object that may also be null.
            if set(prop.get("type", [])) != {"object", "null"} or not isinstance(prop.get("type"), list):
                errors.append(f"{label}.{field} type differs from TS: schema={prop.get('type')!r} ts={ts_type!r} (needs [object, null])")
            _cmp_object(errors, prop, f"{label}.{field}", r450.ts_interface(ts_sources["service"], nullable_obj.group(1), "service.ts"), defs, ts_sources)
        elif not ({"$ref", "const", "enum"} & set(prop)):
            errors.append(f"{label}.{field} type differs from TS: TS is {ts_type!r}, schema declares no $ref/const/enum")
        elif "$ref" in prop:
            expected = ts_type if re.fullmatch(r"[A-Z]\w*", ts_type) else None
            if expected is None or prop["$ref"] != f"#/$defs/{expected}":
                errors.append(f"{label}.{field} must reference {expected or ts_type} (TS type), got {prop['$ref']!r}")
            elif expected not in defs:
                errors.append(f"{label}.{field} reference {expected} is not defined in $defs")


# ------------------------------------------------------------------ checks
def check_contract(schema: dict[str, Any], examples: dict[str, Any], ts: dict[str, str]) -> list[str]:
    errors: list[str] = []
    defs = schema.get("$defs", {})

    # 1. pinned identity, version and strictness
    ts_version = re.search(r"DOMAIN_ENVELOPE_SCHEMA_VERSION[^=]*=\s*\"([^\"]+)\"", ts["envelope"])
    if not ts_version or ts_version.group(1) != EXPECTED_VERSION:
        errors.append(f"TS DOMAIN_ENVELOPE_SCHEMA_VERSION is not {EXPECTED_VERSION}")
    if schema.get("$schema") != EXPECTED_DRAFT:
        errors.append(f"$schema is not {EXPECTED_DRAFT}")
    if schema.get("$id") != EXPECTED_ID:
        errors.append(f"$id is not pinned to {EXPECTED_ID}")
    if schema.get("properties", {}).get("schemaVersion", {}).get("const") != EXPECTED_VERSION:
        errors.append(f"schemaVersion const is not pinned to {EXPECTED_VERSION}")

    # 2. TS <-> schema
    cmp = lambda d, label, ts_fields, **kw: _cmp_object(errors, d, label, ts_fields, defs, ts, **kw)  # noqa: E731
    cmp(schema, "services response", r450.ts_interface(ts["envelope"], "DomainEnvelope", "envelope.ts"), item_refs={"items": "ServiceDomainObject"})
    cmp(defs.get("DomainFreshness", {}), "DomainFreshness", r450.ts_interface(ts["cluster"], "DomainFreshness", "cluster.ts"))
    cmp(defs.get("DomainEnvelopeCapability", {}), "DomainEnvelopeCapability", r450.ts_interface(ts["envelope"], "DomainEnvelopeCapability", "envelope.ts"))
    r450._cmp_enum(errors, defs.get("DomainSourceKind", {}).get("enum"), "source kind", r450.ts_union(ts["cluster"], "DomainSourceKind", "cluster.ts"))
    r450._cmp_enum(errors, defs.get("DomainCapabilityStatus", {}).get("enum"), "capability status", r450.ts_union(ts["types"], "ClusterCapabilityStatus", "types/cluster.ts"))
    if not re.search(r"export type DomainCapabilityStatus\s*=\s*ClusterCapabilityStatus\b", ts["envelope"]):
        errors.append("TS DomainCapabilityStatus is no longer an alias of ClusterCapabilityStatus")
    if schema.get("properties", {}).get("items", {}).get("items", {}).get("$ref") != "#/$defs/ServiceDomainObject":
        errors.append("services items must reference ServiceDomainObject")

    svc_def = defs.get("ServiceDomainObject", {})
    svc_props = svc_def.get("properties", {})
    cmp(svc_def, "ServiceDomainObject", r450.ts_interface(ts["service"], "ServiceDomainObject", "service.ts"))
    cmp(defs.get("ServiceDeepLink", {}), "ServiceDeepLink", r450.ts_interface(ts["service"], "ServiceDeepLink", "service.ts"))
    # EventResource.cluster is optional in TS but required here (D-DOMAIN-SCHEMA-RESOURCE-CLUSTER).
    cmp(defs.get("EventResource", {}), "EventResource", r450.ts_interface(ts["event"], "EventResource", "event-envelope.ts"), extra_required=frozenset({"cluster"}))
    if "cluster" not in defs.get("EventResource", {}).get("required", []):
        errors.append("EventResource must require cluster (D-DOMAIN-SCHEMA-RESOURCE-CLUSTER)")
    r450._cmp_enum(errors, svc_props.get("sync", {}).get("enum"), "sync", r450.ts_union(ts["service"], "ServiceSyncStatus", "service.ts"))
    r450._cmp_enum(errors, svc_props.get("health", {}).get("enum"), "health", r450.ts_union(ts["service"], "ServiceHealthStatus", "service.ts"))

    for def_name, field, keyword, value in EXPECTED_CONSTRAINTS:
        owner = schema if def_name == "$root" else defs.get(def_name, {})
        if owner.get("properties", {}).get(field, {}).get(keyword) != value:
            errors.append(f"{def_name}.{field} must set {keyword} {value} (pinned constraint)")
    expected_kw = {(d, f, k) for d, f, k, _ in EXPECTED_CONSTRAINTS}
    owners = [("$root", schema)] + sorted(defs.items())
    for def_name, owner in owners:
        for field, p in sorted(owner.get("properties", {}).items()):
            nested = [(f"{field}.{f}", np) for f, np in sorted(p.get("properties", {}).items())] if isinstance(p, dict) else []
            for fname, fp in [(field, p)] + nested:
                for kw in sorted(CONSTRAINT_KEYWORDS & set(fp)) if isinstance(fp, dict) else []:
                    if (def_name, fname, kw) not in expected_kw:
                        errors.append(f"{def_name}.{fname} has unpinned constraint {kw} {fp[kw]!r} (add it to EXPECTED_CONSTRAINTS)")

    # 3. golden examples validate and carry the state their name says
    for kind, example in sorted(examples.items()):
        try:
            for err in r450.validate_schema(schema, schema, example):
                errors.append(f"example {kind}: {err}")
        except ValueError as exc:  # unresolvable $ref or unsupported keyword: the schema itself is broken
            errors.append(f"example {kind}: schema cannot validate: {exc}")
        if not isinstance(example, dict):
            continue
        status = (example.get("capability") or {}).get("status")
        degraded, items = example.get("degraded"), example.get("items")
        want = {"supported": ("supported", False), "partial": ("partial", True), "unavailable": ("unavailable", True)}[kind]
        if status != want[0]:
            errors.append(f"example {kind} capability status is {status!r}, expected {want[0]!r}")
        if degraded is not want[1]:
            errors.append(f"example {kind} degraded must be {want[1]}")
        if kind == "unavailable" and items != []:
            errors.append(f"example {kind} must have no items")
        if kind != "unavailable" and not items:
            errors.append(f"example {kind} must have items")
    partial_items = examples.get("partial", {}).get("items", []) if isinstance(examples.get("partial"), dict) else []
    if not any(isinstance(i, dict) and i.get("namespace") is None for i in partial_items):
        errors.append("example partial has no cluster-scoped (namespace null) service")
    if not any(isinstance(i, dict) and i.get("lastDeploy") is None for i in partial_items):
        errors.append("example partial has no service with a null lastDeploy")
    return errors


# --------------------------------------------------------------- mutations
Mutation = tuple[dict[str, Any], dict[str, Any], dict[str, str], str]


def build_mutations(schema: dict[str, Any], examples: dict[str, Any], ts: dict[str, str]) -> dict[str, Mutation]:
    out: dict[str, Mutation] = {}

    def ex(name: str, kind: str, fn: Callable[[dict[str, Any]], None], expected: str) -> None:
        m = copy.deepcopy(examples)
        fn(m[kind])
        out[name] = (schema, m, ts, expected)

    def sc(name: str, fn: Callable[[dict[str, Any]], None], expected: str) -> None:
        m = copy.deepcopy(schema)
        fn(m)
        out[name] = (m, examples, ts, expected)

    def tsm(name: str, key: str, old: str, new: str, expected: str) -> None:
        assert old in ts[key], f"mutation anchor missing for {name}"
        out[name] = (schema, examples, {**ts, key: ts[key].replace(old, new, 1)}, expected)

    obj = lambda m: m["$defs"]["ServiceDomainObject"]  # noqa: E731
    prop = lambda m, f: m["$defs"]["ServiceDomainObject"]["properties"][f]  # noqa: E731

    # instance rejections
    ex("mutated schemaVersion", "supported", lambda m: m.update(schemaVersion="2.0"), "$.schemaVersion: expected const")
    ex("missing required freshness", "supported", lambda m: m.pop("freshness"), "required property 'freshness' missing")
    ex("missing required degraded", "supported", lambda m: m.pop("degraded"), "required property 'degraded' missing")
    ex("item missing id", "supported", lambda m: m["items"][0].pop("id"), "$.items[0]: required property 'id' missing")
    ex("item missing lastDeploy", "supported", lambda m: m["items"][0].pop("lastDeploy"), "required property 'lastDeploy' missing")
    ex("lastDeploy missing revision", "supported", lambda m: m["items"][0]["lastDeploy"].pop("revision"), "lastDeploy: required property 'revision' missing")
    ex("link missing url", "supported", lambda m: m["items"][0]["links"][0].pop("url"), "links[0]: required property 'url' missing")
    ex("unknown top-level field", "supported", lambda m: m.update(clusters=[]), "additional property 'clusters' not allowed")
    ex("unknown capability field", "supported", lambda m: m["capability"].update(reason="x"), "$.capability: additional property 'reason' not allowed")
    ex("item leaks repoURL", "supported", lambda m: m["items"][0].update(repoURL="https://x.invalid"), "additional property 'repoURL' not allowed")
    ex("lastDeploy unknown field", "supported", lambda m: m["items"][0]["lastDeploy"].update(message="x"), "lastDeploy: additional property 'message' not allowed")
    ex("link unknown field", "supported", lambda m: m["items"][0]["links"][0].update(icon="x"), "links[0]: additional property 'icon' not allowed")
    ex("resource unknown field", "supported", lambda m: m["items"][0]["resource"].update(uid="x"), "resource: additional property 'uid' not allowed")
    ex("sync wrong enum", "supported", lambda m: m["items"][0].update(sync="Syncing"), "sync: value \"Syncing\" not in enum")
    ex("health wrong enum", "supported", lambda m: m["items"][0].update(health="Unhealthy"), "health: value \"Unhealthy\" not in enum")
    ex("capability status wrong enum", "supported", lambda m: m["capability"].update(status="enabled"), "capability.status: value \"enabled\" not in enum")
    ex("freshness source wrong enum", "supported", lambda m: m["freshness"].update(source="disk"), "freshness.source: value \"disk\" not in enum")
    ex("degraded wrong type", "supported", lambda m: m.update(degraded="false"), "degraded: wrong type, expected boolean")
    ex("items wrong type", "supported", lambda m: m.update(items={}), "$.items: wrong type, expected array")
    ex("namespace wrong type", "supported", lambda m: m["items"][0].update(namespace=1), "namespace: wrong type, expected string|null")
    ex("team wrong type", "supported", lambda m: m["items"][0].update(team=1), "team: wrong type, expected string|null")
    ex("lastDeploy wrong type", "supported", lambda m: m["items"][0].update(lastDeploy="yesterday"), "lastDeploy: wrong type, expected object|null")
    ex("lastDeploy revision wrong type", "supported", lambda m: m["items"][0]["lastDeploy"].update(revision=7), "revision: wrong type, expected string|null")
    ex("links wrong type", "supported", lambda m: m["items"][0].update(links={}), "links: wrong type, expected array")
    ex("empty item id", "supported", lambda m: m["items"][0].update(id=""), "items[0].id: shorter than minLength")
    ex("resource without cluster", "supported", lambda m: m["items"][0].update(resource={}), "resource: required property 'cluster' missing")
    ex("malformed generatedAt", "supported", lambda m: m.update(generatedAt="yesterday"), "generatedAt: not a date-time")
    ex("negative cacheAgeSeconds", "supported", lambda m: m["freshness"].update(cacheAgeSeconds=-1), "cacheAgeSeconds: below minimum")
    ex("partial example claims supported", "partial", lambda m: m["capability"].update(status="supported"), "example partial capability status")
    ex("partial example not degraded", "partial", lambda m: m.update(degraded=False), "example partial degraded must be True")
    ex("partial example loses cluster-scoped service", "partial", lambda m: m["items"][1].update(namespace="team-a"), "example partial has no cluster-scoped")
    ex("partial example loses null lastDeploy", "partial", lambda m: m["items"][1].update(lastDeploy={"revision": None, "deployedAt": None}), "example partial has no service with a null lastDeploy")
    ex("partial example has no items", "partial", lambda m: m.update(items=[]), "example partial must have items")
    ex("unavailable example has items", "unavailable", lambda m: m.update(items=[copy.deepcopy(examples["supported"]["items"][0])]), "example unavailable must have no items")
    ex("unavailable example claims partial", "unavailable", lambda m: m["capability"].update(status="partial"), "example unavailable capability status")
    ex("supported example degraded", "supported", lambda m: m.update(degraded=True), "example supported degraded must be False")

    # schema drift against a fixed TS source
    sc("$id changed", lambda m: m.update({"$id": "https://example.invalid/s.json"}), "$id is not pinned")
    sc("$schema changed", lambda m: m.update({"$schema": "http://json-schema.org/draft-07/schema#"}), "$schema is not")
    sc("schemaVersion const bumped", lambda m: m["properties"]["schemaVersion"].update(const="1.1"), "schemaVersion const is not pinned")
    sc("schema drops required degraded", lambda m: m["required"].remove("degraded"), "services response required fields differ from TS")
    sc("schema adds required owner", lambda m: m["required"].append("owner"), "services response required fields differ from TS")
    sc("root opened to extra fields", lambda m: m.pop("additionalProperties"), "services response must set additionalProperties false")
    sc("items emptied", lambda m: m["properties"]["items"].update(items={}), "services items must reference ServiceDomainObject")
    sc("items reference wrong def", lambda m: m["properties"]["items"]["items"].update({"$ref": "#/$defs/EventResource"}), "services response.items items must reference ServiceDomainObject")
    sc("service drops required health", lambda m: obj(m)["required"].remove("health"), "ServiceDomainObject required fields differ from TS")
    sc("service adds property", lambda m: obj(m)["properties"].update(repoURL={"type": "string"}), "ServiceDomainObject properties differ from TS")
    sc("service opened to extra fields", lambda m: obj(m).pop("additionalProperties"), "ServiceDomainObject must set additionalProperties false")
    sc("namespace non-nullable", lambda m: prop(m, "namespace").update(type="string"), "ServiceDomainObject.namespace type differs from TS")
    sc("team non-nullable", lambda m: prop(m, "team").update(type="string"), "ServiceDomainObject.team type differs from TS")
    sc("sync loses Unknown", lambda m: prop(m, "sync")["enum"].remove("Unknown"), "sync enum differs from TS")
    sc("health gains Unhealthy", lambda m: prop(m, "health")["enum"].append("Unhealthy"), "health enum differs from TS")
    sc("lastDeploy non-nullable", lambda m: prop(m, "lastDeploy").update(type="object"), "ServiceDomainObject.lastDeploy type differs from TS")
    sc("lastDeploy drops required deployedAt", lambda m: prop(m, "lastDeploy")["required"].remove("deployedAt"), "ServiceDomainObject.lastDeploy required fields differ from TS")
    sc("lastDeploy opened", lambda m: prop(m, "lastDeploy").pop("additionalProperties"), "ServiceDomainObject.lastDeploy must set additionalProperties false")
    sc("lastDeploy revision non-nullable", lambda m: prop(m, "lastDeploy")["properties"]["revision"].update(type="string"), "ServiceDomainObject.lastDeploy.revision type differs from TS")
    sc("links not an array", lambda m: prop(m, "links").update(type="object"), "ServiceDomainObject.links type differs from TS")
    sc("links items emptied", lambda m: prop(m, "links").update(items={}), "ServiceDomainObject.links items must reference ServiceDeepLink")
    sc("links items wrong definition", lambda m: prop(m, "links")["items"].update({"$ref": "#/$defs/EventResource"}), "ServiceDomainObject.links items must reference ServiceDeepLink")
    sc("links items definition removed", lambda m: m["$defs"].pop("ServiceDeepLink"), "ServiceDomainObject.links items reference ServiceDeepLink is not defined")
    sc("link drops required label", lambda m: m["$defs"]["ServiceDeepLink"]["required"].remove("label"), "ServiceDeepLink required fields differ from TS")
    sc("link opened", lambda m: m["$defs"]["ServiceDeepLink"].pop("additionalProperties"), "ServiceDeepLink must set additionalProperties false")
    sc("resource stops requiring cluster", lambda m: m["$defs"]["EventResource"]["required"].remove("cluster"), "EventResource must require cluster")
    sc("capability enum drift", lambda m: m["$defs"]["DomainCapabilityStatus"]["enum"].remove("partial"), "capability status enum differs from TS")
    sc("source enum drift", lambda m: m["$defs"]["DomainSourceKind"]["enum"].append("disk"), "source kind enum differs from TS")
    sc("freshness cacheAgeSeconds non-nullable", lambda m: m["$defs"]["DomainFreshness"]["properties"]["cacheAgeSeconds"].update(type="integer"), "DomainFreshness.cacheAgeSeconds type differs from TS")
    for c_def, c_field, c_kw, c_val in EXPECTED_CONSTRAINTS:
        sc(f"{c_def}.{c_field} drops {c_kw}", lambda m, d=c_def, f=c_field, k=c_kw: (m if d == "$root" else m["$defs"][d])["properties"][f].pop(k), f"{c_def}.{c_field} must set {c_kw} {c_val}")
    sc("service name gains pattern", lambda m: prop(m, "name").update(pattern="^[a-z]+$"), "ServiceDomainObject.name has unpinned constraint pattern")
    sc("service team gains minLength", lambda m: prop(m, "team").update(minLength=1), "ServiceDomainObject.team has unpinned constraint minLength")
    sc("link url gains format", lambda m: m["$defs"]["ServiceDeepLink"]["properties"]["url"].update(format="uri"), "ServiceDeepLink.url has unpinned constraint format")
    sc("lastDeploy revision gains minLength", lambda m: prop(m, "lastDeploy")["properties"]["revision"].update(minLength=1), "ServiceDomainObject.lastDeploy.revision has unpinned constraint minLength")
    sc("root degraded gains format", lambda m: m["properties"]["degraded"].update(format="x"), "$root.degraded has unpinned constraint format")
    sc("freshness source ref retargeted", lambda m: m["$defs"]["DomainFreshness"]["properties"]["source"].update({"$ref": "#/$defs/DomainCapabilityStatus"}), "DomainFreshness.source must reference DomainSourceKind")
    sc("resource ref retargeted", lambda m: prop(m, "resource").update({"$ref": "#/$defs/ServiceDeepLink"}), "ServiceDomainObject.resource must reference EventResource")
    sc("freshness ref retargeted", lambda m: m["properties"]["freshness"].update({"$ref": "#/$defs/DomainEnvelopeCapability"}), "services response.freshness must reference DomainFreshness")
    sc("capability ref to undefined def", lambda m: m["$defs"].pop("DomainEnvelopeCapability"), "services response.capability reference DomainEnvelopeCapability is not defined")
    sc("id minLength loosened", lambda m: prop(m, "id").update(minLength=0), "ServiceDomainObject.id must set minLength 1")

    # TS drift against a fixed schema
    tsm("TS envelope adds required field", "envelope", "  items: T[]\n}", "  items: T[]\n  total: number\n}", "services response required fields differ from TS")
    tsm("TS envelope degraded retyped", "envelope", "  degraded: boolean", "  degraded: string", "services response.degraded type differs from TS")
    tsm("TS capability detail required", "envelope", "  detail?: string", "  detail: string", "DomainEnvelopeCapability required fields differ from TS")
    tsm("TS envelope version bumped", "envelope", "DOMAIN_ENVELOPE_SCHEMA_VERSION: DomainEnvelopeSchemaVersion = \"1.0\"", "DOMAIN_ENVELOPE_SCHEMA_VERSION: DomainEnvelopeSchemaVersion = \"1.1\"", "TS DOMAIN_ENVELOPE_SCHEMA_VERSION is not 1.0")
    tsm("TS capability status alias dropped", "envelope", "DomainCapabilityStatus = ClusterCapabilityStatus", "DomainCapabilityStatus = \"ok\"", "TS DomainCapabilityStatus is no longer an alias")
    tsm("TS service adds required field", "service", "  resource: EventResource\n}", "  resource: EventResource\n  owner: string\n}", "ServiceDomainObject required fields differ from TS")
    tsm("TS service namespace non-nullable", "service", "  namespace: string | null", "  namespace: string", "ServiceDomainObject.namespace type differs from TS")
    tsm("TS service team non-nullable", "service", "  team: string | null", "  team: string", "ServiceDomainObject.team type differs from TS")
    tsm("TS service lastDeploy non-nullable", "service", "  lastDeploy: ServiceLastDeploy | null", "  lastDeploy: ServiceLastDeploy", "ServiceDomainObject.lastDeploy type differs from TS")
    tsm("TS service links retyped", "service", "  links: ServiceDeepLink[]", "  links: string[]", "ServiceDomainObject.links items type differs from TS")
    tsm("TS service links element renamed", "service", "  links: ServiceDeepLink[]", "  links: ServiceLink[]", "ServiceDomainObject.links items must reference ServiceLink")
    tsm("TS sync adds value", "service", "\"Synced\" | \"OutOfSync\" | \"Unknown\"", "\"Synced\" | \"OutOfSync\" | \"Syncing\" | \"Unknown\"", "sync enum differs from TS")
    tsm("TS health adds value", "service", "| \"Missing\" | \"Unknown\"", "| \"Missing\" | \"Lost\" | \"Unknown\"", "health enum differs from TS")
    tsm("TS lastDeploy adds field", "service", "  deployedAt: string | null\n}", "  deployedAt: string | null\n  by: string\n}", "ServiceDomainObject.lastDeploy required fields differ from TS")
    tsm("TS lastDeploy revision non-nullable", "service", "  revision: string | null", "  revision: string", "ServiceDomainObject.lastDeploy.revision type differs from TS")
    tsm("TS link adds optional field", "service", "  url: string\n}", "  url: string\n  icon?: string\n}", "ServiceDeepLink properties differ from TS")
    tsm("TS service interface renamed", "service", "export interface ServiceDomainObject", "export interface ServiceDomainThing", "interface ServiceDomainObject not found in service.ts")
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description="Pin the Service domain contract schema (R455).")
    parser.add_argument("--mutation-verify", action="store_true", help="Run negative mutation checks in memory.")
    args = parser.parse_args()

    try:
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        examples = {k: json.loads(example_path(k).read_text(encoding="utf-8")) for k in KINDS}
        ts = {key: path.read_text(encoding="utf-8") for key, path in TS_PATHS.items()}
    except (OSError, json.JSONDecodeError) as exc:
        print(f"FAIL: could not load contract inputs: {exc}")
        return 1

    errors = check_contract(schema, examples, ts)
    if errors:
        for err in errors:
            print(f"FAIL: {err}")
        return 1

    if args.mutation_verify:
        mutations = build_mutations(schema, examples, ts)
        for name, (m_schema, m_examples, m_ts, expected) in mutations.items():
            if not any(expected in err for err in check_contract(m_schema, m_examples, m_ts)):
                print(f"FAIL: mutation did not produce expected error {expected!r}: {name}")
                return 1
        print(f"PASS: domain-services-1.0 contract pinned to TS ({len(examples)} golden examples); {len(mutations)} mutations rejected")
    else:
        print(f"PASS: domain-services-1.0 contract pinned to TS ({len(examples)} golden examples)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
