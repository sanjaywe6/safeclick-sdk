"""safeclick_sdk.vocabulary: the public values, and load_manifest using them by default."""

import unittest

import safeclick_sdk
from safeclick_sdk import CORE_VOCABULARY, ManifestError, load_manifest
from safeclick_sdk.manifest import CoreVocabulary

from .test_manifest import valid


class VocabularyTests(unittest.TestCase):
    def test_the_public_values(self):
        # Part of the public contract: a change here is a new SDK version and a CHANGELOG entry.
        self.assertEqual(safeclick_sdk.ASSET_TYPES, {
            "DOMAIN", "SUBDOMAIN", "IP_ADDRESS", "URL", "WEB_APPLICATION", "CLOUD_RESOURCE", "NETWORK_DEVICE",
            "ENDPOINT", "SERVER", "OTHER",
        })
        self.assertEqual(safeclick_sdk.FINDING_CATEGORIES, {
            "TLS_CERTIFICATE", "DNS", "CONFIGURATION", "EXPOSURE", "AUTHENTICATION", "ACCESS_CONTROL", "INJECTION",
            "CRYPTOGRAPHY", "SOFTWARE_VULNERABILITY", "OTHER",
        })
        self.assertEqual(safeclick_sdk.CATEGORIES,
                         {"DOMAIN_SECURITY", "WEBSITE_SECURITY", "EMAIL_SECURITY", "THREAT_INTELLIGENCE"})
        self.assertEqual(safeclick_sdk.SEVERITIES, {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"})
        self.assertEqual(safeclick_sdk.ICONS, {"activity", "globe", "mail", "radar", "shield"})
        self.assertEqual(safeclick_sdk.CORE_CHECK_TYPES, frozenset())
        for values in (safeclick_sdk.ASSET_TYPES, safeclick_sdk.FINDING_CATEGORIES, safeclick_sdk.SEVERITIES,
                       safeclick_sdk.CATEGORIES, safeclick_sdk.ICONS):
            self.assertIsInstance(values, frozenset)
            self.assertTrue(all(isinstance(v, str) and v for v in values))

    def test_core_vocabulary_is_made_of_the_constants(self):
        self.assertEqual(CORE_VOCABULARY, CoreVocabulary(
            asset_types=safeclick_sdk.ASSET_TYPES, core_check_types=safeclick_sdk.CORE_CHECK_TYPES,
            finding_categories=safeclick_sdk.FINDING_CATEGORIES, severities=safeclick_sdk.SEVERITIES,
            categories=safeclick_sdk.CATEGORIES, icons=safeclick_sdk.ICONS,
        ))

    def manifest(self):
        data = valid()
        data.pop("uses_core_checks", None)
        data["run_order"] = [c["key"] for c in data.get("check_types", [])]
        return data

    def test_load_manifest_uses_the_public_vocabulary_by_default(self):
        self.assertEqual(load_manifest(self.manifest()).id, "example_ext")

    def test_values_outside_the_vocabulary_are_refused_by_default(self):
        for field, value in (("category", "GAMES"), ("icon", "rocket"), ("asset_types", ["PRINTER"])):
            data = self.manifest()
            data[field] = value
            with self.subTest(field=field), self.assertRaises(ManifestError):
                load_manifest(data)
        data = self.manifest()
        data["uses_core_checks"] = ["DNS_RECORDS"]  # SafeClick has no built-in checks
        with self.assertRaises(ManifestError):
            load_manifest(data)
