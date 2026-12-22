"""safeclick_sdk.schema: every schema error and every value error."""

import unittest

from safeclick_sdk.schema import MAX_DEPTH, MAX_NODES, SchemaError, validate_schema, validate_value

GOOD = {
    "type": "object",
    "required": ["status", "records"],
    "properties": {
        "status": {"type": "string", "enum": ["ok", "empty"], "maxLength": 10},
        "records": {"type": "array", "maxItems": 3, "items": {"type": "string", "maxLength": 5}},
        "ttl": {"type": "integer", "minimum": 0, "maximum": 86400},
        "score": {"type": "number", "minimum": 0, "maximum": 1},
        "signed": {"type": "boolean"},
        "note": {"type": "null"},
        "nested": {"type": "object", "properties": {"a": {"type": "string"}}},
    },
}


class SchemaValidationTests(unittest.TestCase):
    def test_good_schema(self):
        validate_schema(GOOD)

    def test_every_schema_error_has_a_path(self):
        def deep(levels):
            node = {"type": "string"}
            for _ in range(levels):
                node = {"type": "object", "properties": {"x": node}}
            return node

        cases = {
            "root not object": ({"type": "string"}, "result_schema"),
            "root not dict": ([], "result_schema"),
            "unknown type": ({"type": "object", "properties": {"a": {"type": "date"}}}, "result_schema.properties.a.type"),
            "missing type": ({"type": "object", "properties": {"a": {}}}, "result_schema.properties.a.type"),
            "node not dict": ({"type": "object", "properties": {"a": "string"}}, "result_schema.properties.a"),
            "unsupported keyword": ({"type": "object", "properties": {"a": {"type": "string", "pattern": "x"}}}, "result_schema.properties.a"),
            "properties type": ({"type": "object", "properties": []}, "result_schema.properties"),
            "property name": ({"type": "object", "properties": {"": {"type": "null"}}}, "result_schema.properties"),
            "required unknown": ({"type": "object", "properties": {}, "required": ["a"]}, "result_schema.required"),
            "required duplicate": ({"type": "object", "properties": {"a": {"type": "null"}}, "required": ["a", "a"]}, "result_schema.required"),
            "additionalProperties": ({"type": "object", "additionalProperties": True}, "result_schema.additionalProperties"),
            "array no items": ({"type": "object", "properties": {"a": {"type": "array"}}}, "result_schema.properties.a.items"),
            "maxItems": ({"type": "object", "properties": {"a": {"type": "array", "items": {"type": "null"}, "maxItems": 501}}}, "result_schema.properties.a.maxItems"),
            "maxLength": ({"type": "object", "properties": {"a": {"type": "string", "maxLength": -1}}}, "result_schema.properties.a.maxLength"),
            "enum empty": ({"type": "object", "properties": {"a": {"type": "string", "enum": []}}}, "result_schema.properties.a.enum"),
            "enum duplicate": ({"type": "object", "properties": {"a": {"type": "string", "enum": ["x", "x"]}}}, "result_schema.properties.a.enum"),
            "enum too long": ({"type": "object", "properties": {"a": {"type": "string", "maxLength": 1, "enum": ["xy"]}}}, "result_schema.properties.a.enum"),
            "minimum type": ({"type": "object", "properties": {"a": {"type": "integer", "minimum": 1.5}}}, "result_schema.properties.a.minimum"),
            "maximum nan": ({"type": "object", "properties": {"a": {"type": "number", "maximum": float("nan")}}}, "result_schema.properties.a.maximum"),
            "min above max": ({"type": "object", "properties": {"a": {"type": "integer", "minimum": 5, "maximum": 1}}}, "result_schema.properties.a"),
            "too deep": (deep(MAX_DEPTH), None),
            "too many nodes": ({"type": "object", "properties": {f"p{i}": {"type": "null"} for i in range(MAX_NODES)}}, None),
        }
        for name, (schema, path) in cases.items():
            with self.subTest(case=name):
                with self.assertRaises(SchemaError) as caught:
                    validate_schema(schema)
                if path is not None:
                    self.assertEqual(caught.exception.path, path)


class ValueValidationTests(unittest.TestCase):
    def test_valid_value(self):
        self.assertEqual(validate_value(GOOD, {"status": "ok", "records": ["a"], "ttl": 5, "score": 0.5, "signed": True, "note": None, "nested": {"a": "x"}}), [])

    def test_every_value_error(self):
        cases = {
            "not object": ([], "result: expected an object"),
            "missing required": ({"records": []}, "result.status: required"),
            "unexpected key": ({"status": "ok", "records": [], "extra": 1}, "result: unexpected key 'extra'"),
            "not array": ({"status": "ok", "records": "a"}, "result.records: expected an array"),
            "too many items": ({"status": "ok", "records": ["a"] * 4}, "result.records: more than 3 items"),
            "item type": ({"status": "ok", "records": [1]}, "result.records[0]: expected a string"),
            "string too long": ({"status": "ok", "records": ["abcdef"]}, "result.records[0]: longer than 5 characters"),
            "enum": ({"status": "bad", "records": []}, "result.status: not one of the allowed values"),
            "integer type": ({"status": "ok", "records": [], "ttl": 1.0}, "result.ttl: expected an integer"),
            "integer bool": ({"status": "ok", "records": [], "ttl": True}, "result.ttl: expected an integer"),
            "below minimum": ({"status": "ok", "records": [], "ttl": -1}, "result.ttl: below 0"),
            "above maximum": ({"status": "ok", "records": [], "ttl": 86401}, "result.ttl: above 86400"),
            "number type": ({"status": "ok", "records": [], "score": "1"}, "result.score: expected a finite number"),
            "number inf": ({"status": "ok", "records": [], "score": float("inf")}, "result.score: expected a finite number"),
            "boolean": ({"status": "ok", "records": [], "signed": 1}, "result.signed: expected true or false"),
            "null": ({"status": "ok", "records": [], "note": 0}, "result.note: expected null"),
            "string type": ({"status": 1, "records": []}, "result.status: expected a string"),
        }
        for name, (value, error) in cases.items():
            with self.subTest(case=name):
                self.assertIn(error, validate_value(GOOD, value))

    def test_default_caps_apply(self):
        schema = {"type": "object", "properties": {"s": {"type": "string"}, "a": {"type": "array", "items": {"type": "null"}}}}
        validate_schema(schema)
        self.assertEqual(validate_value(schema, {"s": "x" * 256}), ["result.s: longer than 255 characters"])
        self.assertEqual(validate_value(schema, {"a": [None] * 101}), ["result.a: more than 100 items"])
