#!/usr/bin/env python3
"""Pin the Cluster/Fleet domain contract schema against its TS source (R450, #376-S3).

Static checks, no cluster and no node:
  1. schemas/domain-cluster-1.0.schema.json parses, $id and version are pinned.
  2. the golden example response validates against the schema and covers the
     healthy/degraded/offline and all four capability states.
  3. the schema's required fields, properties and enums equal the TS types
     (parsed with simple regexes) that portal/src/lib/domain/cluster.ts and
     /api/domain/clusters actually use.
  --mutation-verify proves every case above is rejected for the right reason.

D-DOMAIN-CONTRACT-VALIDATOR: jsonschema is not guaranteed on CI runners, so this
embeds a minimal STRICT validator for the keyword subset the schema uses (same
subset and messages as the Vitest validator in cluster.test.ts). It raises on any
keyword it does not implement. Cost: two small validators to keep in step.
Escape hatch: swap in `jsonschema` once it is a pinned CI dependency.
"""

from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
import re
import sys
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[3]
SCHEMA_PATH = ROOT / "schemas/domain-cluster-1.0.schema.json"
EXAMPLE_PATH = ROOT / "schemas/examples/domain-cluster-1.0.response.json"
TS_PATHS = {
    "cluster": ROOT / "portal/src/lib/domain/cluster.ts",
    "types": ROOT / "portal/src/types/cluster.ts",
    "route": ROOT / "portal/src/app/api/domain/clusters/route.ts",
    "event": ROOT / "portal/src/types/event-envelope.ts",
}

EXPECTED_ID = "https://dasomel.github.io/narwhal/schemas/domain-cluster-1.0.schema.json"
EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_VERSION = "1.0"

ANNOTATION_KEYWORDS = {"$schema", "$id", "title", "description", "$defs"}
VALIDATION_KEYWORDS = {
    "$ref", "const", "enum", "type", "required", "properties", "additionalProperties",
    "items", "pattern", "minLength", "minimum", "format",
}
DATE_TIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$")


# ---------------------------------------------------------------- validator
def _matches_type(value: Any, name: str) -> bool:
    if name == "null":
        return value is None
    if name == "array":
        return isinstance(value, list)
    if name == "object":
        return isinstance(value, dict)
    if name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if name == "string":
        return isinstance(value, str)
    if name == "boolean":
        return isinstance(value, bool)
    raise ValueError(f"unsupported type keyword value: {name}")


def _resolve_ref(root: dict[str, Any], ref: str) -> dict[str, Any]:
    match = re.fullmatch(r"#/\$defs/([A-Za-z0-9]+)", ref)
    target = root.get("$defs", {}).get(match.group(1)) if match else None
    if target is None:
        raise ValueError(f"unresolvable $ref: {ref}")
    return target


def validate_schema(root: dict[str, Any], schema: dict[str, Any], value: Any, path: str = "$") -> list[str]:
    for key in schema:
        if key not in ANNOTATION_KEYWORDS and key not in VALIDATION_KEYWORDS:
            raise ValueError(f"unsupported schema keyword: {key}")
    if "$ref" in schema:
        return validate_schema(root, _resolve_ref(root, schema["$ref"]), value, path)

    errors: list[str] = []
    if "const" in schema and value != schema["const"]:
        errors.append(f"{path}: expected const {json.dumps(schema['const'])}")
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: value {json.dumps(value)} not in enum")
    if "type" in schema:
        types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_matches_type(value, t) for t in types):
            return errors + [f"{path}: wrong type, expected {'|'.join(types)}"]
    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            errors.append(f"{path}: shorter than minLength")
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errors.append(f"{path}: does not match pattern")
        if schema.get("format") == "date-time":
            if not DATE_TIME_RE.match(value):
                errors.append(f"{path}: not a date-time")
        elif "format" in schema:
            raise ValueError(f"unsupported format: {schema['format']}")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path}: below minimum")
    if isinstance(value, list) and "items" in schema:
        for i, item in enumerate(value):
            errors.extend(validate_schema(root, schema["items"], item, f"{path}[{i}]"))
    if isinstance(value, dict):
        props = schema.get("properties", {})
        for req in schema.get("required", []):
            if req not in value:
                errors.append(f"{path}: required property '{req}' missing")
        for key, item in value.items():
            if key in props:
                errors.extend(validate_schema(root, props[key], item, f"{path}.{key}"))
            elif schema.get("additionalProperties") is False:
                errors.append(f"{path}: additional property '{key}' not allowed")
    return errors


# ------------------------------------------------------------- TS parsing
TsFields = tuple[set[str], set[str], dict[str, str]]
PRIMITIVES = {"string", "number", "boolean", "null"}
CAPABILITIES_TS_TYPE = "Record<keyof ClusterCapabilityProfile, ClusterCapabilityState>"


def ts_interface(text: str, name: str, label: str) -> TsFields | str:
    """Return (required, optional, {field: type text}), or an error string."""
    match = re.search(r"export interface " + re.escape(name) + r"\b[^{]*\{(.*?)\n\}", text, re.S)
    if not match:
        return f"interface {name} not found in {label}"
    required: set[str] = set()
    optional: set[str] = set()
    types: dict[str, str] = {}
    for field in re.finditer(r"^  (?:(\w+)|\"([^\"]+)\"|'([^']+)')(\?)?\s*:\s*([^\n]*)", match.group(1), re.M):
        key = field.group(1) or field.group(2) or field.group(3)
        (optional if field.group(4) else required).add(key)
        types[key] = re.sub(r"\s*(//.*|/\*.*?\*/)\s*$", "", field.group(5)).strip()
    return required, optional, types


def ts_primitive_set(ts_type: str) -> set[str] | None:
    """The primitive members of a `string | null` style union, or None when any member is not primitive."""
    parts = {part.strip() for part in ts_type.split("|")}
    return parts if parts <= PRIMITIVES else None


def schema_primitive_set(prop: dict[str, Any]) -> set[str] | None:
    declared = prop.get("type")
    if declared is None:
        return None
    types = declared if isinstance(declared, list) else [declared]
    return {"number" if t == "integer" else t for t in types}


def ts_union(text: str, name: str, label: str) -> set[str] | str:
    match = re.search(r"export type " + re.escape(name) + r"\s*=\s*((?:\"[^\"]+\"\s*\|?\s*)+)", text)
    if not match:
        return f"type {name} not found in {label}"
    return set(re.findall(r"\"([^\"]+)\"", match.group(1)))


# ------------------------------------------------------------------ checks
def _cmp_array_items(
    errors: list[str],
    items: Any,
    label: str,
    field: str,
    ts_type: str,
    defs: dict[str, Any] | None,
    item_refs: dict[str, str],
) -> None:
    """D-ARRAY-ITEMS-REF: `items` must be the primitive type or a $ref to the definition of the TS element type.

    The expected definition name is the TS element type name, or item_refs[field] when the element is an
    inline object or a generic parameter. Cost: an inline `items` object is rejected even if it matches.
    Escape hatch: pass item_refs, or extend this to compare an inline object like _cmp_object.
    """
    elem = ts_type[:-2] if ts_type.endswith("[]") else ts_type[len("Array<"):-1]
    elem = elem.strip()
    prims = ts_primitive_set(elem)
    if prims is not None:
        got = schema_primitive_set(items) if isinstance(items, dict) else None
        if got != prims:
            errors.append(f"{label} items type differs from TS: schema={sorted(got or [])} ts={sorted(prims)}")
        return
    expected = item_refs.get(field) or (elem if re.fullmatch(r"[A-Z]\w*", elem) else None)
    if expected is None:
        errors.append(f"{label} items element type {elem!r} needs an item_refs entry")
        return
    if not isinstance(items, dict) or items.get("$ref") != f"#/$defs/{expected}":
        errors.append(f"{label} items must reference {expected}, got {json.dumps(items)}")
    elif defs is not None and expected not in defs:
        errors.append(f"{label} items reference {expected} is not defined in $defs")


def _cmp_object(
    errors: list[str],
    schema_def: dict[str, Any],
    label: str,
    ts: TsFields | str,
    extra_required: frozenset[str] = frozenset(),
    defs: dict[str, Any] | None = None,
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
    # field types and nullability (the primitive cases: string, number, boolean, `| null`)
    for field, ts_type in sorted(ts_types.items()):
        prop = schema_def.get("properties", {}).get(field)
        if prop is None:
            continue
        ts_prims = ts_primitive_set(ts_type)
        if ts_prims is not None:
            schema_prims = schema_primitive_set(prop)
            if schema_prims != ts_prims:
                errors.append(
                    f"{label}.{field} type differs from TS: schema={sorted(schema_prims or [])} ts={sorted(ts_prims)}"
                )
        elif ts_type.endswith("[]") or ts_type.startswith("Array<"):
            if prop.get("type") != "array":
                errors.append(f"{label}.{field} type differs from TS: TS is an array, schema is not")
            else:
                _cmp_array_items(errors, prop.get("items"), f"{label}.{field}", field, ts_type, defs, item_refs or {})
        elif not ({"$ref", "const", "enum"} & set(prop)):
            errors.append(f"{label}.{field} type differs from TS: TS is {ts_type!r}, schema declares no $ref/const/enum")


def _cmp_enum(errors: list[str], schema_enum: Any, label: str, ts: set[str] | str) -> None:
    if isinstance(ts, str):
        errors.append(ts)
    elif set(schema_enum or []) != ts:
        errors.append(f"{label} enum differs from TS: schema={sorted(schema_enum or [])} ts={sorted(ts)}")


def check_contract(schema: dict[str, Any], example: dict[str, Any], ts: dict[str, str]) -> list[str]:
    errors: list[str] = []
    defs = schema.get("$defs", {})
    root_props = schema.get("properties", {})
    cluster_def = defs.get("ClusterDomainObject", {})
    cluster_props = cluster_def.get("properties", {})

    # 1. pinned identity and version
    if schema.get("$schema") != EXPECTED_DRAFT:
        errors.append(f"$schema is not {EXPECTED_DRAFT}")
    if schema.get("$id") != EXPECTED_ID:
        errors.append(f"$id is not pinned to {EXPECTED_ID}")
    ts_version = re.search(r"CLUSTER_DOMAIN_SCHEMA_VERSION[^=]*=\s*\"([^\"]+)\"", ts["cluster"])
    if not ts_version or ts_version.group(1) != EXPECTED_VERSION:
        errors.append(f"TS CLUSTER_DOMAIN_SCHEMA_VERSION is not {EXPECTED_VERSION}")
    for where, prop in (("root", root_props.get("schemaVersion", {})), ("ClusterDomainObject", cluster_props.get("schemaVersion", {}))):
        if prop.get("const") != EXPECTED_VERSION:
            errors.append(f"{where} schemaVersion const is not pinned to {EXPECTED_VERSION}")

    # 2. TS <-> schema
    _cmp_object(errors, schema, "root response", ts_interface(ts["route"], "ClusterDomainListResponse", "route.ts"), defs=defs)
    _cmp_object(errors, cluster_def, "ClusterDomainObject", ts_interface(ts["cluster"], "ClusterDomainObject", "cluster.ts"))
    _cmp_object(errors, defs.get("DomainFreshness", {}), "DomainFreshness", ts_interface(ts["cluster"], "DomainFreshness", "cluster.ts"))
    _cmp_object(errors, defs.get("ClusterCapabilityState", {}), "ClusterCapabilityState", ts_interface(ts["cluster"], "ClusterCapabilityState", "cluster.ts"))
    # EventResource.cluster is optional in TS but required here by D-DOMAIN-SCHEMA-RESOURCE-CLUSTER.
    _cmp_object(errors, defs.get("EventResource", {}), "EventResource", ts_interface(ts["event"], "EventResource", "event-envelope.ts"), frozenset({"cluster"}))
    if "cluster" not in defs.get("EventResource", {}).get("required", []):
        errors.append("EventResource must require cluster (D-DOMAIN-SCHEMA-RESOURCE-CLUSTER)")

    cluster_ts = ts_interface(ts["cluster"], "ClusterDomainObject", "cluster.ts")
    if not isinstance(cluster_ts, str) and cluster_ts[2].get("capabilities") != CAPABILITIES_TS_TYPE:
        errors.append(f"ClusterDomainObject.capabilities must stay {CAPABILITIES_TS_TYPE} (closed ClusterCapabilities schema)")

    profile = ts_interface(ts["types"], "ClusterCapabilityProfile", "types/cluster.ts")
    if isinstance(profile, str):
        errors.append(profile)
    else:
        caps_def = defs.get("ClusterCapabilities", {})
        _cmp_object(errors, caps_def, "ClusterCapabilities", profile)

    _cmp_enum(errors, cluster_props.get("environment", {}).get("enum"), "environment", ts_union(ts["types"], "ClusterEnvironment", "types/cluster.ts"))
    _cmp_enum(errors, cluster_props.get("provider", {}).get("enum"), "provider", ts_union(ts["types"], "ClusterProvider", "types/cluster.ts"))
    _cmp_enum(errors, cluster_props.get("health", {}).get("enum"), "health", ts_union(ts["types"], "ClusterHealthStatus", "types/cluster.ts"))
    _cmp_enum(errors, defs.get("ClusterCapabilityStatus", {}).get("enum"), "capability status", ts_union(ts["types"], "ClusterCapabilityStatus", "types/cluster.ts"))
    _cmp_enum(errors, defs.get("DomainSourceKind", {}).get("enum"), "source kind", ts_union(ts["cluster"], "DomainSourceKind", "cluster.ts"))

    id_re = re.search(r"CLUSTER_ID_RE\s*=\s*/(.+)/\s*$", ts["types"], re.M)
    if not id_re:
        errors.append("CLUSTER_ID_RE not found in types/cluster.ts")
    elif cluster_props.get("id", {}).get("pattern") != id_re.group(1):
        errors.append("id pattern differs from TS CLUSTER_ID_RE")

    # 3. the golden example validates and stays representative
    for err in validate_schema(schema, schema, example):
        errors.append(f"example: {err}")
    clusters = example.get("clusters", []) if isinstance(example.get("clusters"), list) else []
    healths = {c.get("health") for c in clusters if isinstance(c, dict)}
    for needed in ("healthy", "degraded", "offline"):
        if needed not in healths:
            errors.append(f"example has no {needed} cluster")
    statuses = {
        cap.get("status")
        for c in clusters if isinstance(c, dict)
        for cap in (c.get("capabilities") or {}).values() if isinstance(cap, dict)
    }
    for needed in ("supported", "partial", "unavailable", "not-applicable"):
        if needed not in statuses:
            errors.append(f"example has no {needed} capability")
    return errors


# --------------------------------------------------------------- mutations
Mutation = tuple[dict[str, Any], dict[str, Any], dict[str, str], str]


def build_mutations(schema: dict[str, Any], example: dict[str, Any], ts: dict[str, str]) -> dict[str, Mutation]:
    out: dict[str, Mutation] = {}

    def ex(name: str, fn: Callable[[dict[str, Any]], None], expected: str) -> None:
        m = copy.deepcopy(example)
        fn(m)
        out[name] = (schema, m, ts, expected)

    def sc(name: str, fn: Callable[[dict[str, Any]], None], expected: str) -> None:
        m = copy.deepcopy(schema)
        fn(m)
        out[name] = (m, example, ts, expected)

    def tsm(name: str, key: str, old: str, new: str, expected: str) -> None:
        assert old in ts[key], f"mutation anchor missing for {name}"
        out[name] = (schema, example, {**ts, key: ts[key].replace(old, new, 1)}, expected)

    # instance rejections (requirement: schemaVersion, required, unknown field, enum, ...)
    ex("mutated top-level schemaVersion", lambda m: m.update(schemaVersion="2.0"), "$.schemaVersion: expected const")
    ex("mutated cluster schemaVersion", lambda m: m["clusters"][0].update(schemaVersion="1.1"), "$.clusters[0].schemaVersion: expected const")
    ex("missing required health", lambda m: m["clusters"][0].pop("health"), "$.clusters[0]: required property 'health' missing")
    ex("missing required freshness", lambda m: m["clusters"][1].pop("freshness"), "$.clusters[1]: required property 'freshness' missing")
    ex("missing required capability", lambda m: m["clusters"][0]["capabilities"].pop("logs"), "required property 'logs' missing")
    ex("extra top-level field", lambda m: m.update(degraded=True), "additional property 'degraded' not allowed")
    ex("extra cluster field", lambda m: m["clusters"][0].update(metadata={}), "additional property 'metadata' not allowed")
    ex("wrong health enum", lambda m: m["clusters"][0].update(health="ok"), "$.clusters[0].health: value \"ok\" not in enum")
    ex("wrong capability status enum", lambda m: m["clusters"][0]["capabilities"]["argocd"].update(status="enabled"), "status: value \"enabled\" not in enum")
    ex("wrong freshness source enum", lambda m: m["clusters"][0]["freshness"].update(source="disk"), "freshness.source: value \"disk\" not in enum")
    ex("malformed asOf", lambda m: m["clusters"][0]["freshness"].update(asOf="yesterday"), "asOf: not a date-time")
    ex("negative cacheAgeSeconds", lambda m: m["clusters"][0]["freshness"].update(cacheAgeSeconds=-1), "cacheAgeSeconds: below minimum")
    ex("bad cluster id", lambda m: m["clusters"][0].update(id="Bad:Id"), "id: does not match pattern")
    ex("resource without cluster", lambda m: m["clusters"][0].update(resource={}), "resource: required property 'cluster' missing")
    ex("example loses degraded coverage", lambda m: m["clusters"].pop(2), "example has no degraded cluster")

    # schema drift against a fixed TS source
    sc("schema $id changed", lambda m: m.update({"$id": "https://example.invalid/domain-cluster-1.0.schema.json"}), "$id is not pinned")
    sc("root schemaVersion const bumped", lambda m: m["properties"]["schemaVersion"].update(const="1.1"), "root schemaVersion const is not pinned")
    sc("schema drops required freshness", lambda m: m["$defs"]["ClusterDomainObject"]["required"].remove("freshness"), "ClusterDomainObject required fields differ from TS")
    sc("schema adds required owner", lambda m: m["$defs"]["ClusterDomainObject"]["required"].append("owner"), "ClusterDomainObject required fields differ from TS")
    sc("schema health enum loses offline", lambda m: m["$defs"]["ClusterDomainObject"]["properties"]["health"]["enum"].remove("offline"), "health enum differs from TS")
    sc("root schema opened to extra fields", lambda m: m.pop("additionalProperties"), "root response must set additionalProperties false")
    sc("schema id pattern loosened", lambda m: m["$defs"]["ClusterDomainObject"]["properties"]["id"].update(pattern="^.+$"), "id pattern differs from TS CLUSTER_ID_RE")

    sc("schema clusters items emptied", lambda m: m["properties"]["clusters"].update(items={}), "root response.clusters items must reference ClusterDomainObject")
    sc("schema clusters items wrong definition", lambda m: m["properties"]["clusters"]["items"].update({"$ref": "#/$defs/EventResource"}), "root response.clusters items must reference ClusterDomainObject")

    sc("schema resource stops requiring cluster", lambda m: m["$defs"]["EventResource"]["required"].remove("cluster"), "EventResource must require cluster")

    # TS drift against a fixed schema
    tsm("TS adds required field", "cluster", "  freshness: DomainFreshness\n}", "  freshness: DomainFreshness\n  owner: string\n}", "ClusterDomainObject required fields differ from TS")
    tsm("TS makes detail required", "cluster", "  detail?: string", "  detail: string", "ClusterCapabilityState required fields differ from TS")
    tsm("TS makes region non-nullable", "cluster", "  region: string | null", "  region: string", "ClusterDomainObject.region type differs from TS")
    tsm("TS retypes name as number", "cluster", "  name: string\n  environment", "  name: number\n  environment", "ClusterDomainObject.name type differs from TS")
    tsm("TS retypes cacheAgeSeconds as string", "cluster", "  cacheAgeSeconds: number | null", "  cacheAgeSeconds: string | null", "DomainFreshness.cacheAgeSeconds type differs from TS")
    tsm("TS quoted key is still compared", "cluster", "  freshness: DomainFreshness\n}", "  freshness: DomainFreshness\n  \"owner\": string\n}", "ClusterDomainObject required fields differ from TS")
    tsm("TS widens capabilities record", "cluster", "Record<keyof ClusterCapabilityProfile, ClusterCapabilityState>", "Record<string, ClusterCapabilityState>", "ClusterDomainObject.capabilities must stay")
    tsm("TS adds environment", "types", "\"sandbox\"\n", "\"sandbox\" | \"lab\"\n", "environment enum differs from TS")
    tsm("TS renames interface", "cluster", "export interface ClusterDomainObject", "export interface ClusterDomainThing", "interface ClusterDomainObject not found in cluster.ts")
    tsm("TS bumps schema version", "cluster", "CLUSTER_DOMAIN_SCHEMA_VERSION: ClusterDomainSchemaVersion = \"1.0\"", "CLUSTER_DOMAIN_SCHEMA_VERSION: ClusterDomainSchemaVersion = \"1.1\"", "TS CLUSTER_DOMAIN_SCHEMA_VERSION is not 1.0")
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description="Pin the Cluster/Fleet domain contract schema (R450).")
    parser.add_argument("--mutation-verify", action="store_true", help="Run negative mutation checks in memory.")
    args = parser.parse_args()

    try:
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        example = json.loads(EXAMPLE_PATH.read_text(encoding="utf-8"))
        ts = {key: path.read_text(encoding="utf-8") for key, path in TS_PATHS.items()}
    except (OSError, json.JSONDecodeError) as exc:
        print(f"FAIL: could not load contract inputs: {exc}")
        return 1

    errors = check_contract(schema, example, ts)
    if errors:
        for err in errors:
            print(f"FAIL: {err}")
        return 1

    if args.mutation_verify:
        mutations = build_mutations(schema, example, ts)
        for name, (m_schema, m_example, m_ts, expected) in mutations.items():
            if not any(expected in err for err in check_contract(m_schema, m_example, m_ts)):
                print(f"FAIL: mutation did not produce expected error {expected!r}: {name}")
                return 1
        print(f"PASS: domain-cluster-1.0 contract pinned to TS ({len(example['clusters'])} example clusters); {len(mutations)} mutations rejected")
    else:
        print(f"PASS: domain-cluster-1.0 contract pinned to TS ({len(example['clusters'])} example clusters)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
