"""An extension built for SDK 1.3.0 behaves exactly as it did under 1.3.0 (tests/compat_130, frozen).

The runs are compared for equality. Only the parsed manifest may gain fields (a later SDK adds attributes with
defaults), and the values 1.3.0 gave must stay."""

import ast
import hashlib
import json
import unittest

from safeclick_sdk.version import is_compatible, parse_version

from .compat_130_record import EXPECTED, PROJECT, results

# The frozen project's sources (SHA-256 with LF line endings): changing one to make a test pass is a broken promise.
FROZEN = "49b7d9bfa30fee0fd3e128ee07d43319d23fffb3b080cc1387d873d204a63a7f"


def frozen_digest() -> str:
    digest = hashlib.sha256()
    for path in sorted([*PROJECT.glob("src/compat_130/*.*"), *PROJECT.glob("fixtures/*.json"), *PROJECT.glob("expected/*.json")]):
        digest.update(path.relative_to(PROJECT).as_posix().encode() + b"\0" + path.read_bytes().replace(b"\r\n", b"\n") + b"\0")
    return digest.hexdigest()


class Compat130Tests(unittest.TestCase):
    maxDiff = 4000

    @classmethod
    def setUpClass(cls):
        cls.results = results()

    def expected(self, name):
        return json.loads((EXPECTED / f"{name}.json").read_text(encoding="utf-8"))

    def assert_kept(self, expected, found, path="manifest"):
        if isinstance(expected, dict):
            self.assertIsInstance(found, dict, path)
            for key, value in expected.items():
                self.assertIn(key, found, path)
                self.assert_kept(value, found[key], f"{path}.{key}")
        elif isinstance(expected, list):
            self.assertEqual(len(expected), len(found), path)
            for index, (left, right) in enumerate(zip(expected, found)):
                self.assert_kept(left, right, f"{path}[{index}]")
        else:
            self.assertEqual(expected, found, path)

    def test_the_project_and_its_expected_output_are_frozen(self):
        self.assertEqual(frozen_digest(), FROZEN)

    def test_the_manifest_loads_with_every_1_3_0_value(self):
        self.assert_kept(self.expected("manifest"), self.results["manifest"])

    def test_check_passes_with_the_same_report(self):
        self.assertEqual(self.results["check"], self.expected("check"))

    def test_running_the_fixtures_gives_the_same_records_findings_and_views(self):
        self.assertEqual(self.results["run_fixtures"], self.expected("run_fixtures"))

    def test_running_the_adapter_gives_the_same_records_findings_and_views(self):
        self.assertEqual(self.results["run_adapter"], self.expected("run_adapter"))

    def test_the_1_3_0_range_is_accepted(self):
        from safeclick_sdk import SDK_VERSION

        self.assertTrue(is_compatible(">=1.3.0,<2.0.0"))
        self.assertGreaterEqual(parse_version(SDK_VERSION), (1, 3, 0))
        self.assertTrue(is_compatible(">=1.3.0,<2.0.0", "1.9.0"))

    def test_the_adapter_ignores_net(self):
        tree = ast.parse((PROJECT / "src" / "compat_130" / "adapter.py").read_text(encoding="utf-8"))
        self.assertFalse([n for n in ast.walk(tree) if isinstance(n, ast.Name) and n.id == "net"])


if __name__ == "__main__":
    unittest.main()
