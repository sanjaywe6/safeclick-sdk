"""safeclick_sdk.manifest: a valid manifest, and the exact path of every validation error."""

import copy
import json
import tempfile
import unittest
from pathlib import Path

from safeclick_sdk.manifest import MAX_MANIFEST_BYTES, CoreVocabulary, ManifestError, load_manifest

VOCABULARY = CoreVocabulary(
    asset_types=frozenset({"DOMAIN", "SUBDOMAIN", "URL"}),
    core_check_types=frozenset({"DNS_RECORDS", "TLS_CERTIFICATE"}),
    finding_categories=frozenset({"DNS", "CONFIGURATION"}),
    severities=frozenset({"HIGH", "MEDIUM", "LOW"}),
    categories=frozenset({"DOMAIN_SECURITY"}),
    icons=frozenset({"shield", "globe"}),
)


def valid() -> dict:
    return {
        "id": "example_ext",
        "name": "Example extension",
        "version": "1.2.3",
        "sdk": ">=1.0.0,<2.0.0",
        "summary": "Short summary.",
        "description": "What it does.",
        "publisher": "SafeClick",
        "category": "DOMAIN_SECURITY",
        "icon": "shield",
        "asset_types": ["DOMAIN", "SUBDOMAIN"],
        "tier": "free",
        "verification": "NONE",
        "authorisation": ["TESTING_AUTHORISATION", "PUBLIC_AUDIT"],
        "check_types": [
            {
                "key": "MX_SNAPSHOT",
                "name": "Mail exchangers",
                "assessment_class": "PUBLIC_PASSIVE",
                "operations": ["DNS_QUERY"],
                "adapter": "example_ext.adapters.mx",
                "check": "example_ext.checks:MxSnapshot",
                "result_schema": {"type": "object", "properties": {"exchanges": {"type": "array", "items": {"type": "string"}}}},
            }
        ],
        "uses_core_checks": ["DNS_RECORDS"],
        "run_order": ["DNS_RECORDS", "MX_SNAPSHOT"],
        "finding_rules": [
            {"key": "NO_MX", "check_type": "MX_SNAPSHOT", "category": "DNS", "default_severity": "LOW", "rule": "example_ext.rules:NoMx"}
        ],
        "scheduled_jobs": [{"command": "example_ext_refresh", "interval_minutes": 60}],
        "ui": {"nav": {"path": "/dashboard/ext/example_ext", "icon": "globe"}, "slots": ["asset.detail.panel"]},
        "signature": {"key_id": "safeclick-2027", "value": "base64=="},
    }


def change(path, value=..., delete=False):
    """A manifest with one change at `path` (a list of keys/indexes); `delete` removes it."""
    data = valid()
    node = data
    for part in path[:-1]:
        node = node[part]
    if delete:
        del node[path[-1]]
    else:
        node[path[-1]] = value
    return data


class ValidManifestTests(unittest.TestCase):
    def test_valid_manifest_loads_frozen_and_namespaces_keys(self):
        manifest = load_manifest(valid(), VOCABULARY)
        self.assertEqual(manifest.id, "example_ext")
        self.assertEqual(manifest.check_type_keys, ("example_ext.MX_SNAPSHOT",))
        self.assertEqual(manifest.rule_keys, ("example_ext.NO_MX",))
        self.assertEqual(manifest.namespaced("X"), "example_ext.X")
        self.assertEqual(manifest.check_types[0].operations, ("DNS_QUERY",))
        self.assertEqual(manifest.ui.nav.path, "/dashboard/ext/example_ext")
        with self.assertRaises(AttributeError):
            manifest.id = "other"  # frozen

    def test_minimal_manifest(self):
        data = {k: v for k, v in valid().items() if k in {"id", "name", "version", "sdk", "description", "publisher", "category", "icon", "asset_types", "tier", "verification", "authorisation"}}
        manifest = load_manifest(data, VOCABULARY)
        self.assertEqual((manifest.check_types, manifest.run_order, manifest.ui.nav, manifest.signature), ((), (), None, None))

    def test_loads_from_a_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "safeclick.json"
            path.write_text(json.dumps(valid()), encoding="utf-8")
            self.assertEqual(load_manifest(path, VOCABULARY).id, "example_ext")
            self.assertEqual(load_manifest(str(path), VOCABULARY).version, "1.2.3")

    def test_nav_path_below_the_extension_root(self):
        load_manifest(change(["ui", "nav", "path"], "/dashboard/ext/example_ext/reports/latest"), VOCABULARY)


class ManifestErrorTests(unittest.TestCase):
    def assertPath(self, data, path):
        with self.assertRaises(ManifestError) as caught:
            load_manifest(data, VOCABULARY)
        self.assertEqual(caught.exception.path, path, str(caught.exception))

    def test_a_dependency_on_another_extension_is_refused(self):
        for key in ("depends_on", "dependencies", "requires", "extensions", "peer_dependencies"):
            for value in (["other_ext"], {"other_ext": ">=1.0"}, [], None):
                with self.subTest(key=key, value=value), self.assertRaises(ManifestError) as caught:
                    load_manifest(change([key], value), VOCABULARY)
                self.assertEqual(caught.exception.path, f"$.{key}")
                self.assertIn("can't depend on other extensions", str(caught.exception))

    def test_tier_is_required_and_free_or_premium(self):
        # Tier rule (owner, 2026-12-19): a manifest without a tier fails validation.
        self.assertPath(change(["tier"], delete=True), "$.tier")
        for wrong in ("gold", "Free", "", None, 1, ["free"]):
            self.assertPath(change(["tier"], wrong), "tier")
        for tier in ("free", "premium"):
            self.assertEqual(load_manifest(change(["tier"], tier), VOCABULARY).tier, tier)

    def test_document_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cases = {
                "missing file": root / "nope.json",
                "too large": root / "big.json",
                "not json": root / "bad.json",
                "duplicate key": root / "dup.json",
                "not an object": root / "list.json",
                "not utf-8": root / "latin.json",
            }
            (root / "big.json").write_text(" " * (MAX_MANIFEST_BYTES + 1), encoding="utf-8")
            (root / "bad.json").write_text("{", encoding="utf-8")
            (root / "dup.json").write_text('{"id": "a", "id": "b"}', encoding="utf-8")
            (root / "list.json").write_text("[]", encoding="utf-8")
            (root / "latin.json").write_bytes(b'{"name": "\xe9"}')
            for name, path in cases.items():
                with self.subTest(case=name):
                    self.assertPath(path, "$")
        self.assertPath(42, "$")
        self.assertPath({**valid(), "extra": 1}, "$.extra")
        self.assertPath(change(["publisher"], delete=True), "$.publisher")

    def test_top_level_field_errors(self):
        cases = [
            (["id"], "Bad-Id", "id"), (["id"], "ab", "id"), (["id"], "x" * 42, "id"),
            (["name"], "", "name"), (["name"], " padded", "name"), (["name"], "x" * 81, "name"), (["name"], 5, "name"),
            (["version"], "1.0", "version"), (["sdk"], ">=1.0.0", "sdk"), (["sdk"], ">=2.0.0,<1.0.0", "sdk"),
            (["summary"], "x" * 201, "summary"), (["description"], "", "description"),
            (["category"], "NOPE", "category"), (["icon"], "rocket", "icon"),
            (["asset_types"], [], "asset_types"), (["asset_types"], "DOMAIN", "asset_types"),
            (["asset_types"], ["DOMAIN", "IP_ADDRESS"], "asset_types[1]"), (["asset_types"], ["DOMAIN", "DOMAIN"], "asset_types[1]"),
            (["verification"], "MAYBE", "verification"),
            (["authorisation"], [], "authorisation"), (["authorisation"], ["ANYONE"], "authorisation[0]"),
            (["authorisation"], ["PUBLIC_AUDIT", "PUBLIC_AUDIT"], "authorisation[1]"),
        ]
        for path, value, expected in cases:
            with self.subTest(path=path, value=value):
                self.assertPath(change(path, value), expected)

    def test_check_type_errors(self):
        c = ["check_types", 0]
        cases = [
            (c, "x", "check_types[0]"),
            (c + ["key"], "mx", "check_types[0].key"), (c + ["key"], "X", "check_types[0].key"),
            (c + ["name"], "", "check_types[0].name"),
            (c + ["assessment_class"], "AUTHORISED_ACTIVE", "check_types[0].assessment_class"),
            (c + ["operations"], [], "check_types[0].operations"),
            (c + ["operations"], ["OPEN_SOCKET"], "check_types[0].operations[0]"),
            (c + ["operations"], ["DNS_QUERY", "DNS_QUERY"], "check_types[0].operations[1]"),
            (c + ["adapter"], "adapters", "check_types[0].adapter"), (c + ["adapter"], "Example.Adapters", "check_types[0].adapter"),
            (c + ["check"], "example_ext.checks.MxSnapshot", "check_types[0].check"),
            (c + ["result_schema"], {"type": "string"}, "check_types[0].result_schema"),
            (c + ["result_schema"], {"type": "object", "properties": {"a": {"type": "string", "format": "x"}}}, "check_types[0].result_schema.properties.a"),
            (["check_types"], {"key": "X"}, "check_types"),
        ]
        for path, value, expected in cases:
            with self.subTest(path=path, value=value):
                self.assertPath(change(path, value), expected)
        self.assertPath(change(c + ["adapter"], delete=True), "check_types[0].adapter")
        data = valid()
        data["check_types"][0]["unexpected"] = 1
        self.assertPath(data, "check_types[0].unexpected")
        data = valid()
        data["check_types"].append(copy.deepcopy(data["check_types"][0]))
        self.assertPath(data, "check_types[1].key")

    def test_run_order_and_core_check_errors(self):
        self.assertPath(change(["uses_core_checks"], ["WHOIS"]), "uses_core_checks[0]")
        self.assertPath(change(["run_order"], ["MX_SNAPSHOT"]), "run_order")
        self.assertPath(change(["run_order"], ["DNS_RECORDS", "MX_SNAPSHOT", "TLS_CERTIFICATE"]), "run_order[2]")
        self.assertPath(change(["run_order"], ["DNS_RECORDS", "MX_SNAPSHOT", "MX_SNAPSHOT"]), "run_order[2]")
        self.assertPath(change(["run_order"], [1]), "run_order[0]")
        data = change(["check_types"], [])
        data.pop("finding_rules")
        data["uses_core_checks"] = []
        self.assertPath(data, "run_order[0]")  # nothing to order, but an order was given

    def test_finding_rule_errors(self):
        r = ["finding_rules", 0]
        cases = [
            (r + ["key"], "no_mx", "finding_rules[0].key"),
            (r + ["check_type"], "DNS_RECORDS", "finding_rules[0].check_type"),
            (r + ["category"], "MALWARE", "finding_rules[0].category"),
            (r + ["default_severity"], "CRITICAL", "finding_rules[0].default_severity"),
            (r + ["rule"], "example_ext.rules", "finding_rules[0].rule"),
        ]
        for path, value, expected in cases:
            with self.subTest(path=path, value=value):
                self.assertPath(change(path, value), expected)
        self.assertPath(change(r + ["rule"], delete=True), "finding_rules[0].rule")
        data = valid()
        data["finding_rules"].append(copy.deepcopy(data["finding_rules"][0]))
        self.assertPath(data, "finding_rules[1].key")

    def test_scheduled_job_errors(self):
        j = ["scheduled_jobs", 0]
        self.assertPath(change(j + ["command"], "Refresh!"), "scheduled_jobs[0].command")
        self.assertPath(change(j + ["interval_minutes"], 1), "scheduled_jobs[0].interval_minutes")
        self.assertPath(change(j + ["interval_minutes"], 20000), "scheduled_jobs[0].interval_minutes")
        self.assertPath(change(j + ["interval_minutes"], "60"), "scheduled_jobs[0].interval_minutes")
        self.assertPath(change(["scheduled_jobs"], [{"command": "abc"}]), "scheduled_jobs[0].interval_minutes")

    def test_ui_errors(self):
        self.assertPath(change(["ui"], []), "ui")
        self.assertPath(change(["ui", "theme"], "dark"), "ui.theme")
        self.assertPath(change(["ui", "nav", "path"], "/dashboard/intelligence"), "ui.nav.path")
        self.assertPath(change(["ui", "nav", "path"], "/dashboard/ext/other_ext"), "ui.nav.path")
        self.assertPath(change(["ui", "nav", "path"], "/dashboard/ext/example_extra"), "ui.nav.path")
        self.assertPath(change(["ui", "nav", "path"], "/dashboard/ext/example_ext/../x"), "ui.nav.path")
        self.assertPath(change(["ui", "nav", "path"], "/dashboard/ext/example_ext/"), "ui.nav.path")
        self.assertPath(change(["ui", "nav", "icon"], "rocket"), "ui.nav.icon")
        self.assertPath(change(["ui", "nav", "icon"], delete=True), "ui.nav.icon")
        self.assertPath(change(["ui", "slots"], ["sidebar.footer"]), "ui.slots[0]")
        self.assertPath(change(["ui", "slots"], ["overview.card", "overview.card"]), "ui.slots[1]")

    def test_signature_errors(self):
        self.assertPath(change(["signature"], "abc"), "signature")
        self.assertPath(change(["signature", "value"], ""), "signature.value")
        self.assertPath(change(["signature", "key_id"], delete=True), "signature.key_id")
        self.assertPath(change(["signature", "algorithm"], "x"), "signature.algorithm")
