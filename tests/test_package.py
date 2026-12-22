"""Package metadata: one version everywhere, typed, no runtime dependencies."""

import tomllib
import unittest
from pathlib import Path

import safeclick_sdk
from safeclick_sdk import SDK_VERSION

ROOT = Path(__file__).resolve().parent.parent


class PackageTests(unittest.TestCase):
    def setUp(self):
        self.project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]

    def test_one_version_everywhere(self):
        self.assertEqual(self.project["version"], SDK_VERSION)
        self.assertEqual(safeclick_sdk.__version__, SDK_VERSION)
        self.assertIn(f"## {SDK_VERSION}", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))

    def test_no_runtime_dependencies(self):
        self.assertEqual(self.project["dependencies"], [])
        # One extra, for the dev kit's signing tools only; SafeClick installs the SDK without it.
        self.assertEqual(self.project["optional-dependencies"], {"dev": ["cryptography>=42"]})
        self.assertEqual(self.project["scripts"], {"safeclick-ext": "safeclick_sdk.devkit.cli:main"})

    def test_typed_and_importable_as_safeclick_sdk(self):
        self.assertTrue((ROOT / "src" / "safeclick_sdk" / "py.typed").is_file())
        self.assertEqual(self.project["name"], "safeclick-sdk")

    def test_everything_exported_exists(self):
        for name in safeclick_sdk.__all__:
            with self.subTest(name=name):
                self.assertTrue(hasattr(safeclick_sdk, name))

    def test_licensed_under_the_full_apache_2_0_text(self):
        self.assertEqual(self.project["license"], "Apache-2.0")
        self.assertEqual(self.project["license-files"], ["LICENSE"])
        text = (ROOT / "LICENSE").read_text(encoding="utf-8")
        self.assertEqual(text.split()[:4], ["Apache", "License", "Version", "2.0,"])
        for clause in ("1. Definitions.", "2. Grant of Copyright License.", "3. Grant of Patent License.",
                       "9. Accepting Warranty or Additional Liability.", "END OF TERMS AND CONDITIONS"):
            self.assertIn(clause, text)
