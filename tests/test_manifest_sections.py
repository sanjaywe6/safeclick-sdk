"""SDK 1.2.0 manifest sections: views, storage, modules and the statement add-on (each rule and its refusal)."""

import copy
import unittest

from safeclick_sdk import ManifestError, load_manifest

from .test_manifest import valid as base_manifest

KIND = {"kind": "mail_setup", "version": 1, "schema": {"type": "object", "properties": {"mx": {"type": "array", "items": {"type": "string"}}}}}
VIEW = {"key": "MAIL", "title": "Mail", "placement": "asset_tab", "provider": "example_ext.views:Mail", "reads": ["mail_setup"]}
MODULE = {"key": "MAIL_MODULE", "name": "Mail", "description": "Mail checks and screens.", "default": True,
          "checks": ["MX_SNAPSHOT"], "views": ["MAIL"]}
ADDON = {"version": "2026-12-22a", "text": "Reads the domain's public mail exchangers.",
         "checks": [{"check": "MX_SNAPSHOT", "operation": "DNS_QUERY", "target_scope": "attested_host"}]}


def manifest(**sections):
    data = base_manifest()
    data.pop("uses_core_checks")
    data["run_order"] = ["MX_SNAPSHOT"]
    data.update(copy.deepcopy({"storage": [KIND], "views": [VIEW], "modules": [MODULE], "statement_addon": ADDON}))
    for key, value in sections.items():
        if value is None:
            data.pop(key, None)
        else:
            data[key] = value
    return data


def refused(test, data, path):
    with test.assertRaises(ManifestError) as caught:
        load_manifest(data)
    test.assertTrue(caught.exception.path.startswith(path), f"{caught.exception.path} vs {path}: {caught.exception}")


class ValidSectionsTests(unittest.TestCase):
    def test_all_sections_load(self):
        m = load_manifest(manifest())
        self.assertEqual(m.storage[0].kind, "mail_setup")
        self.assertEqual(m.views[0].reads, ("mail_setup",))
        self.assertEqual(m.module_of_check("MX_SNAPSHOT").key, "MAIL_MODULE")
        self.assertEqual(m.module_of_view("MAIL").key, "MAIL_MODULE")
        self.assertIsNone(m.module_of_check("OTHER"))
        self.assertEqual(m.statement_addon.checks[0].operation, "DNS_QUERY")
        self.assertEqual(m.view("MAIL").placement, "asset_tab")
        self.assertIsNotNone(m.storage_kind("mail_setup"))

    def test_sections_are_optional(self):
        m = load_manifest(manifest(storage=None, views=None, modules=None, statement_addon=None))
        self.assertEqual((m.storage, m.views, m.modules, m.statement_addon), ((), (), (), None))


class StorageSectionTests(unittest.TestCase):
    def test_refusals(self):
        refused(self, manifest(storage=[dict(KIND, kind="Mail")], views=None, modules=None), "storage[0].kind")
        refused(self, manifest(storage=[KIND, KIND], views=None, modules=None), "storage[1].kind")
        refused(self, manifest(storage=[dict(KIND, version=0)], views=None, modules=None), "storage[0].version")
        refused(self, manifest(storage=[dict(KIND, max_bytes=70000)], views=None, modules=None), "storage[0].max_bytes")
        refused(self, manifest(storage=[dict(KIND, schema={"type": "object", "x": 1})], views=None, modules=None), "storage[0].schema")
        refused(self, manifest(storage=[dict(KIND, extra=1)], views=None, modules=None), "storage[0].extra")
        refused(self, manifest(storage=[KIND] * 21, views=None, modules=None), "storage")


class ViewSectionTests(unittest.TestCase):
    def test_refusals(self):
        cases = [
            (dict(VIEW, key="mail"), "views[0].key"),
            (dict(VIEW, placement="sidebar"), "views[0].placement"),
            (dict(VIEW, provider="views.Mail"), "views[0].provider"),
            (dict(VIEW, reads=["undeclared"]), "views[0].reads[0]"),
            (dict(VIEW, title=""), "views[0].title"),
            (dict(VIEW, asset_types=["IP_ADDRESS"]), "views[0].asset_types[0]"),
            (dict(VIEW, placement="dashboard_card", asset_types=["DOMAIN"]), "views[0].asset_types"),
            (dict(VIEW, html="<b>"), "views[0].html"),
        ]
        for view, path in cases:
            with self.subTest(path=path):
                refused(self, manifest(views=[view], modules=None), path)
        refused(self, manifest(views=[VIEW, VIEW], modules=None), "views[1].key")

    def test_asset_types_subset(self):
        m = load_manifest(manifest(views=[dict(VIEW, asset_types=["DOMAIN"])], modules=None))
        self.assertEqual(m.views[0].asset_types, ("DOMAIN",))


class ModuleSectionTests(unittest.TestCase):
    def test_refusals(self):
        cases = [
            (dict(MODULE, key="mail"), "modules[0].key"),
            (dict(MODULE, default="yes"), "modules[0].default"),
            (dict(MODULE, checks=["NOPE"]), "modules[0].checks[0]"),
            (dict(MODULE, views=["NOPE"]), "modules[0].views[0]"),
            (dict(MODULE, checks=[], views=[]), "modules[0]"),
            (dict(MODULE, description="x" * 301), "modules[0].description"),
        ]
        for module, path in cases:
            with self.subTest(path=path):
                refused(self, manifest(modules=[module]), path)

    def test_a_check_or_view_belongs_to_one_module_at_most(self):
        second = dict(MODULE, key="OTHER", checks=["MX_SNAPSHOT"], views=[])
        refused(self, manifest(modules=[MODULE, second]), "modules[1].checks[0]")
        second = dict(MODULE, key="OTHER", checks=[], views=["MAIL"])
        refused(self, manifest(modules=[MODULE, second]), "modules[1].views[0]")
        refused(self, manifest(modules=[MODULE, MODULE]), "modules[1].key")


class AddonSectionTests(unittest.TestCase):
    def test_refusals(self):
        check = ADDON["checks"][0]
        cases = [
            (dict(ADDON, version="2026-12-22"), "statement_addon.version"),
            (dict(ADDON, version="v1"), "statement_addon.version"),
            (dict(ADDON, text=""), "statement_addon.text"),
            (dict(ADDON, text="x" * 2001), "statement_addon.text"),
            (dict(ADDON, text="<b>reads</b>"), "statement_addon.text"),
            (dict(ADDON, text="bell\x07"), "statement_addon.text"),
            (dict(ADDON, checks=[]), "statement_addon.checks"),
            (dict(ADDON, checks=[dict(check, check="NOPE")]), "statement_addon.checks[0].check"),
            (dict(ADDON, checks=[dict(check, operation="TLS_HANDSHAKE")]), "statement_addon.checks[0].operation"),
            (dict(ADDON, checks=[dict(check, target_scope="any_host")]), "statement_addon.checks[0].target_scope"),
            (dict(ADDON, checks=[check, check]), "statement_addon.checks[1]"),
            (dict(ADDON, extra=1), "statement_addon.extra"),
        ]
        for addon, path in cases:
            with self.subTest(path=path):
                refused(self, manifest(statement_addon=addon), path)

    def test_needs_public_audit_and_a_public_passive_check(self):
        data = manifest()
        data["authorisation"] = ["TESTING_AUTHORISATION"]
        refused(self, data, "statement_addon")
        data = manifest()
        data["check_types"][0]["assessment_class"] = "VERIFIED_NON_INTRUSIVE"
        refused(self, data, "statement_addon.checks[0].check")

    def test_multiline_text_is_allowed(self):
        m = load_manifest(manifest(statement_addon=dict(ADDON, text="Line one.\nLine two.")))
        self.assertIn("\n", m.statement_addon.text)


if __name__ == "__main__":
    unittest.main()
