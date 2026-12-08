"""narwhal#953 (D25): the stdlib schema validator behind the license-policy and SBOM-evidence gates."""
import copy
import json
import pathlib
import unittest
from importlib.machinery import SourceFileLoader

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
LIB = REPO_ROOT / "scripts" / "airgap" / "lib"
mini = SourceFileLoader("mini_jsonschema", str(LIB / "mini_jsonschema.py")).load_module()
SCHEMAS = REPO_ROOT / "schemas"


class MiniJsonSchemaTests(unittest.TestCase):
    def test_repo_schemas_only_use_supported_keywords(self):
        for name in ("license-policy-1.0.schema.json", "sbom-evidence-1.0.schema.json",
                     "upgrade-bundle-1.0.schema.json", "sbom-correlation-1.0.schema.json"):
            with self.subTest(schema=name):
                mini.check_schema(json.loads((SCHEMAS / name).read_text(encoding="utf-8")))

    def test_unsupported_keyword_fails_closed_instead_of_being_ignored(self):
        for kw in ({"format": "email"}, {"oneOf": []}, {"maxLength": 3}, {"patternProperties": {}}):
            with self.subTest(keyword=kw):
                with self.assertRaises(mini.SchemaError):
                    mini.validate("x", {"type": "string", **kw})
        with self.assertRaises(mini.SchemaError):  # nested too
            mini.validate({"a": 1}, {"type": "object", "properties": {"a": {"type": "integer", "multipleOf": 2}}})

    def test_non_string_format_value_is_a_schema_error(self):
        for fmt in (["date-time"], {"a": 1}):
            with self.subTest(fmt=fmt):
                with self.assertRaises(mini.SchemaError):
                    mini.validate("x", {"type": "string", "format": fmt})

    def test_date_time_format_is_strict_rfc3339(self):
        schema = {"type": "string", "format": "date-time"}
        for ok in ("2026-12-08T01:02:03Z", "2026-12-08T01:02:03.5+09:00", "2026-12-08t01:02:03z", "2024-02-29T23:59:60Z"):
            with self.subTest(ok=ok):
                self.assertEqual(mini.validate(ok, schema), [])
        for bad in ("2026-12-08", "2026-12-08T01:02:03", "2026-13-08T01:02:03Z", "2026-02-30T01:02:03Z",
                    "2026-12-08T24:00:00Z", "2026-12-08 01:02:03Z", "2026-12-08T01:02:03+25:00", "x\n",
                    "2026-12-08T01:02:03Z\n"):
            with self.subTest(bad=bad):
                self.assertEqual(len(mini.validate(bad, schema)), 1)

    def test_keywords(self):
        schema = {
            "type": "object", "required": ["n"], "additionalProperties": False,
            "properties": {
                "n": {"type": "integer", "minimum": 1},
                "s": {"type": "string", "minLength": 2, "pattern": "^a"},
                "e": {"enum": ["x", "y"]},
                "c": {"const": "1.0"},
                "l": {"type": "array", "minItems": 1, "items": {"type": "string"}},
                "u": {"type": ["string", "null"]},
            },
        }
        self.assertEqual(mini.validate({"n": 1, "s": "ab", "e": "x", "c": "1.0", "l": ["q"], "u": None}, schema), [])
        for bad in ({}, {"n": 0}, {"n": True}, {"n": 1.5}, {"n": 1, "s": "a"}, {"n": 1, "s": "ba"}, {"n": 1, "e": "z"},
                    {"n": 1, "c": "2"}, {"n": 1, "l": []}, {"n": 1, "l": [1]}, {"n": 1, "u": 3}, {"n": 1, "extra": 1}, []):
            with self.subTest(doc=bad):
                self.assertTrue(mini.validate(bad, schema), bad)

    def test_canonical_documents_conform_and_mutations_are_rejected(self):
        policy = json.loads((REPO_ROOT / "configs" / "license-policy.json").read_text(encoding="utf-8"))
        schema = json.loads((SCHEMAS / "license-policy-1.0.schema.json").read_text(encoding="utf-8"))
        self.assertEqual(mini.validate(policy, schema), [])
        bad = copy.deepcopy(policy)
        bad["review_exceptions"].append({"kind": "bogus", "artifact": "a", "license": "MIT", "reason": "r",
                                         "reviewer": "t", "status": "approved"})
        self.assertTrue(any("kind" in e for e in mini.validate(bad, schema)))


if __name__ == "__main__":
    unittest.main()
