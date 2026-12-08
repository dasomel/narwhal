"""Offline JSON Schema subset validator, stdlib only (narwhal#953, D25).

Covers exactly the keywords the repo schemas use (license-policy, sbom-evidence, upgrade-bundle,
sbom-correlation). `format` supports only `date-time` (strict RFC 3339, offset required); any other
format value raises SchemaError instead of being treated as an annotation. A schema keyword
this module does not implement raises SchemaError instead of being skipped, so extending a schema
without extending the validator fails closed rather than silently weakening the gate.
"""
from __future__ import annotations

import datetime
import re
from typing import Any

ANNOTATIONS = frozenset({"$schema", "$id", "title", "description"})
KEYWORDS = ANNOTATIONS | {
    "type", "required", "properties", "additionalProperties", "enum", "const", "items",
    "minItems", "minLength", "minimum", "pattern", "format",
}
FORMATS = frozenset({"date-time"})
_DATE_TIME = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:[Zz]|[+-](\d{2}):(\d{2}))\Z", re.ASCII
)
TYPES = frozenset({"object", "array", "string", "integer", "number", "boolean", "null"})


class SchemaError(ValueError):
    """The schema itself uses a keyword or shape this validator does not implement."""


def check_schema(schema: Any, path: str = "#") -> None:
    if not isinstance(schema, dict):
        raise SchemaError(f"{path}: schema must be an object")
    for key, value in schema.items():
        if key not in KEYWORDS:
            raise SchemaError(f"{path}: unsupported schema keyword {key!r}")
        if key == "type":
            names = value if isinstance(value, list) else [value]
            if not names or any(n not in TYPES for n in names):
                raise SchemaError(f"{path}.type: unsupported type {value!r}")
        elif key == "required":
            if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                raise SchemaError(f"{path}.required must be a list of strings")
        elif key == "properties":
            if not isinstance(value, dict):
                raise SchemaError(f"{path}.properties must be an object")
            for name, sub in value.items():
                check_schema(sub, f"{path}.properties.{name}")
        elif key == "additionalProperties":
            if not isinstance(value, bool):
                check_schema(value, f"{path}.additionalProperties")
        elif key == "items":
            check_schema(value, f"{path}.items")
        elif key == "enum":
            if not isinstance(value, list) or not value:
                raise SchemaError(f"{path}.enum must be a non-empty list")
        elif key in ("minItems", "minLength"):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise SchemaError(f"{path}.{key} must be a non-negative integer")
        elif key == "minimum":
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise SchemaError(f"{path}.minimum must be a number")
        elif key == "format":
            if not isinstance(value, str) or value not in FORMATS:
                raise SchemaError(f"{path}.format: unsupported format {value!r}")
        elif key == "pattern":
            if not isinstance(value, str):
                raise SchemaError(f"{path}.pattern must be a string")
            try:
                re.compile(value)
            except re.error as exc:
                raise SchemaError(f"{path}.pattern is not a valid regex: {exc}") from exc


def _is_type(value: Any, name: str) -> bool:
    if name == "object":
        return isinstance(value, dict)
    if name == "array":
        return isinstance(value, list)
    if name == "string":
        return isinstance(value, str)
    if name == "boolean":
        return isinstance(value, bool)
    if name == "null":
        return value is None
    if name == "integer":
        # D25 fail-closed: 2020-12 would accept 1.0 as an integer; this validator deliberately rejects it.
        return isinstance(value, int) and not isinstance(value, bool)
    return isinstance(value, (int, float)) and not isinstance(value, bool)  # number


def _is_date_time(value: str) -> bool:
    m = _DATE_TIME.match(value)
    if not m:
        return False
    year, month, day, hour, minute, second = (int(g) for g in m.groups()[:6])
    off_h, off_m = (int(g) if g is not None else 0 for g in m.groups()[6:])
    try:
        datetime.date(year, month, day)
    except ValueError:
        return False
    return hour <= 23 and minute <= 59 and second <= 60 and off_h <= 23 and off_m <= 59


def _walk(value: Any, schema: dict[str, Any], path: str, errors: list[str]) -> None:
    if "type" in schema:
        names = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_is_type(value, n) for n in names):
            errors.append(f"{path}: expected type {'/'.join(names)}, got {type(value).__name__}")
            return
    if "const" in schema and (value != schema["const"] or isinstance(value, bool) != isinstance(schema["const"], bool)):
        errors.append(f"{path}: must equal {schema['const']!r}, got {value!r}")
    if "enum" in schema and not any(value == e and isinstance(value, bool) == isinstance(e, bool) for e in schema["enum"]):
        errors.append(f"{path}: {value!r} is not one of {schema['enum']!r}")
    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            errors.append(f"{path}: shorter than minLength {schema['minLength']}")
        if "format" in schema and not _is_date_time(value):
            errors.append(f"{path}: {value!r} is not a valid {schema['format']}")
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errors.append(f"{path}: {value!r} does not match pattern {schema['pattern']!r}")
    if _is_type(value, "number") and "minimum" in schema and value < schema["minimum"]:
        errors.append(f"{path}: {value!r} is below minimum {schema['minimum']}")
    if isinstance(value, list):
        if "minItems" in schema and len(value) < schema["minItems"]:
            errors.append(f"{path}: fewer than minItems {schema['minItems']}")
        if "items" in schema:
            for idx, item in enumerate(value):
                _walk(item, schema["items"], f"{path}[{idx}]", errors)
    if isinstance(value, dict):
        for req in schema.get("required", []):
            if req not in value:
                errors.append(f"{path}: missing required property {req!r}")
        props = schema.get("properties", {})
        for name, sub in props.items():
            if name in value:
                _walk(value[name], sub, f"{path}.{name}", errors)
        extra = schema.get("additionalProperties", True)
        for name in value:
            if name in props:
                continue
            if extra is False:
                errors.append(f"{path}: unexpected property {name!r}")
            elif isinstance(extra, dict):
                _walk(value[name], extra, f"{path}.{name}", errors)


def validate(instance: Any, schema: dict[str, Any]) -> list[str]:
    """Schema violations of `instance`; raises SchemaError when the schema is outside the subset."""
    check_schema(schema)
    errors: list[str] = []
    _walk(instance, schema, "$", errors)
    return errors
