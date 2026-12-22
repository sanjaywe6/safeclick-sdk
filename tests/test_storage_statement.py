"""safeclick_sdk.storage (records, queries, change detection), safeclick_sdk.statement and ExtensionEntry."""

import unittest

from safeclick_sdk.entry import ExtensionEntry
from safeclick_sdk.statement import AddonCheck, AddonPart, StatementAddon, addon_text, compose
from safeclick_sdk.storage import (
    Change, Record, RecordSet, StorageError, StorageKind, StoredRecord, changes, diff, payload_size, record_problems,
)

SCHEMA = {
    "type": "object",
    "required": ["mx"],
    "properties": {"mx": {"type": "array", "maxItems": 10, "items": {"type": "string", "maxLength": 253}}, "note": {"type": "string"}},
}


def stored(kind="mail", asset="a1", at="2026-12-01T00:00:00Z", version=1, **payload):
    return StoredRecord(kind=kind, version=version, asset_id=asset, observed_at=at, payload=payload or {"mx": []})


class StorageKindTests(unittest.TestCase):
    def test_valid_and_invalid_declarations(self):
        StorageKind("mail_setup", 1, SCHEMA)
        for kwargs in ({"kind": "Mail"}, {"kind": "m"}, {"version": 0}, {"version": True}, {"version": 1001},
                       {"max_bytes": 0}, {"max_bytes": 65537}, {"schema": {"type": "string"}},
                       {"schema": {"type": "object", "properties": {"x": {"type": "any"}}}}):
            args = {"kind": "mail_setup", "version": 1, "schema": SCHEMA, **kwargs}
            with self.subTest(kwargs=kwargs), self.assertRaises(StorageError):
                StorageKind(**args)

    def test_record_problems(self):
        kind = StorageKind("mail_setup", 1, SCHEMA, max_bytes=60)
        self.assertEqual(record_problems(kind, {"mx": ["a.example.com"]}), [])
        self.assertTrue(record_problems(kind, {}))  # mx required
        self.assertTrue(record_problems(kind, {"mx": ["a"], "extra": 1}))  # unknown key
        self.assertTrue(record_problems(kind, {"mx": ["x" * 80]}))  # over max_bytes
        self.assertTrue(record_problems(kind, {"mx": [float("nan")]}))
        self.assertEqual(payload_size({"b": 1, "a": "é"}), len('{"a":"é","b":1}'.encode()))

    def test_payloads_are_plain_printable_ascii_json(self):
        schema = {"type": "object", "properties": {"name": {"type": "string", "maxLength": 4096}, "n": {"type": "integer"},
                                                   "names": {"type": "array", "items": {"type": "string"}}}}
        kind = StorageKind("anything", 1, schema, max_bytes=65536)
        self.assertEqual(record_problems(kind, {"name": "xn--bcher-kva.example", "n": 2**53, "names": ["a b ~"]}), [])
        refused = {
            "non-ASCII text": {"name": "bücher.example"},
            "control character": {"name": "a\u0000b"},
            "line break": {"name": "a\nb"},
            "non-ASCII text in a list": {"names": ["ok", "é"]},
            "too long text": {"name": "x" * 2049},
            "integer beyond 2**53": {"n": -(2**53) - 1},
        }
        for label, payload in refused.items():
            with self.subTest(label):
                problems = record_problems(kind, payload)
                self.assertEqual(len(problems), 1, label)
                self.assertIn("payload", problems[0])
        from safeclick_sdk.storage import _plain_problem

        self.assertIn("keys", _plain_problem({"é": 1}, "payload", 0))
        self.assertIn("nested", _plain_problem([[[[[[[[[["x"]]]]]]]]]], "payload", 0))
        self.assertIn("JSON values", _plain_problem({"a": object()}, "payload", 0))

class RecordTests(unittest.TestCase):
    def test_record_is_frozen_and_validated(self):
        record = Record("mail_setup", {"mx": ["a"]})
        with self.assertRaises(TypeError):
            record.payload["mx"] = []
        for bad in (("Mail", {}), ("mail", []), ("", {})):
            with self.subTest(bad=bad), self.assertRaises(StorageError):
                Record(*bad)

    def test_stored_record_times_and_freezing(self):
        record = stored(mx=["a"], note="n")
        self.assertEqual(record.last_observed_at, record.observed_at)
        with self.assertRaises(TypeError):
            record.payload["note"] = "x"
        self.assertIsInstance(record.payload["mx"], tuple)
        with self.assertRaises(StorageError):
            stored(at="2026-12-01")


class RecordSetTests(unittest.TestCase):
    def setUp(self):
        self.records = RecordSet([
            stored(at="2026-12-01T00:00:00Z", mx=["a"]),
            stored(at="2026-12-03T00:00:00Z", mx=["b"]),
            stored(asset="a2", at="2026-12-02T00:00:00Z", mx=["c"]),
            stored(kind="cert", at="2026-12-04T00:00:00Z", mx=["d"]),
        ])

    def test_query_by_kind_asset_and_time(self):
        self.assertEqual([r.payload["mx"][0] for r in self.records.query("mail")], ["b", "c", "a"])  # newest first
        self.assertEqual([r.payload["mx"][0] for r in self.records.query("mail", asset_id="a1")], ["b", "a"])
        self.assertEqual(
            [r.payload["mx"][0] for r in self.records.query(since="2026-12-02T00:00:00Z", until="2026-12-04T00:00:00Z")], ["b", "c"]
        )
        self.assertEqual(len(self.records.query(limit=2)), 2)
        self.assertEqual(self.records.latest("mail", "a1").payload["mx"], ("b",))
        self.assertIsNone(self.records.latest("mail", "nope"))
        self.assertEqual(self.records.kinds(), ["cert", "mail"])
        self.assertEqual(len(self.records), 4)

    def test_bad_queries(self):
        for kwargs in ({"since": "2026-12-01"}, {"until": 5}, {"limit": -1}, {"limit": True}):
            with self.subTest(kwargs=kwargs), self.assertRaises(StorageError):
                self.records.query(**kwargs)
        with self.assertRaises(StorageError):
            RecordSet([{"kind": "mail"}])


class ChangeDetectionTests(unittest.TestCase):
    def test_diff(self):
        self.assertEqual(diff({"a": 1}, {"a": 1}), [])
        self.assertEqual(
            diff({"a": 1, "b": [1, 2], "c": {"d": "x"}}, {"a": 2, "b": [1], "c": {"d": "x", "e": True}}),
            [Change("a", "changed", 1, 2), Change("b[1]", "removed", before=2), Change("c.e", "added", after=True)],
        )
        self.assertEqual(diff(None, {"x": 1}), [Change("x", "added", after=1)])
        self.assertEqual(diff(1, True), [Change("$", "changed", 1, True)])  # type matters
        self.assertEqual(len(diff({}, {str(i): i for i in range(500)}, max_changes=10)), 10)

    def test_changes_compares_each_record_with_the_one_before(self):
        result = changes([
            stored(at="2026-12-03T00:00:00Z", mx=["a", "b"]),
            stored(at="2026-12-01T00:00:00Z", mx=["a"]),
            stored(asset="a2", at="2026-12-02T00:00:00Z", mx=["z"]),
            stored(at="2026-12-04T00:00:00Z", version=2, mx=["q"]),
        ])
        self.assertEqual([r.observed_at[:10] for r, _ in result], ["2026-12-01", "2026-12-02", "2026-12-03", "2026-12-04"])
        self.assertEqual(result[0][1], [Change("mx", "added", after=["a"])])
        self.assertEqual(result[1][1], [Change("mx", "added", after=["z"])])  # another asset: its own first record
        self.assertEqual(result[2][1], [Change("mx[1]", "added", after="b")])
        self.assertEqual(result[3][1], [Change("mx", "added", after=["q"])])  # a new version starts afresh


class StatementTests(unittest.TestCase):
    def part(self, ext="b_ext", version="2026-12-22a"):
        addon = StatementAddon(version, "Reads public mail records.", (AddonCheck("MAIL_SETUP", "DNS_QUERY"),))
        return AddonPart(ext, "Mail checks", addon)

    def test_compose_is_ordered_versioned_and_hashed(self):
        a = compose("2026-12-20a", "Base.", [self.part("b_ext"), self.part("a_ext", "2026-12-21b")])
        b = compose("2026-12-20a", "Base.", [self.part("a_ext", "2026-12-21b"), self.part("b_ext")])
        self.assertEqual(a, b)
        self.assertEqual(a.version, "2026-12-20a+a_ext@2026-12-21b+b_ext@2026-12-22a")
        self.assertEqual(a.addon_versions, {"a_ext": "2026-12-21b", "b_ext": "2026-12-22a"})
        self.assertTrue(a.text.startswith("Base.\n\nMail checks (a_ext), add-on 2026-12-21b:"))
        self.assertIn("- MAIL_SETUP: operation DNS_QUERY, target the confirmed website address only", a.text)
        self.assertEqual(len(a.sha256), 64)
        changed = compose("2026-12-20a", "Base.", [self.part("b_ext", "2026-12-23a"), self.part("a_ext", "2026-12-21b")])
        self.assertNotEqual(changed.sha256, a.sha256)
        self.assertEqual(compose("2026-12-20a", "Base.", []).version, "2026-12-20a")
        with self.assertRaises(ValueError):
            compose("2026-12-20a", "Base.", [self.part(), self.part()])
        self.assertIn("Checks:", addon_text(self.part()))


class EntryTests(unittest.TestCase):
    def test_app_config_is_optional(self):
        self.assertIsNone(ExtensionEntry("/x/my_ext/safeclick.json").app_config)
        self.assertEqual(ExtensionEntry("/x/safeclick.json", "a.apps.Config").app_config, "a.apps.Config")
        for args in (("",), ("/x", ""), (None,)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                ExtensionEntry(*args)


if __name__ == "__main__":
    unittest.main()
