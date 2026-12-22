"""safeclick_sdk checks, rules, adapters: contract validation, and the SDK's independence from Django and Core."""

import subprocess
import sys
import unittest
from pathlib import Path

from safeclick_sdk.adapters import AdapterOutputError, validate_adapter_output
from safeclick_sdk.checks import AssetSnapshot, Check, CheckContext, Observation
from safeclick_sdk.rules import FindingRule, ProposedFinding

ASSET = AssetSnapshot(id="a1", asset_type="DOMAIN", identifier="example.com", verified=False)


class CheckContractTests(unittest.TestCase):
    def test_context_mode(self):
        CheckContext("org", ASSET, "simulated")
        with self.assertRaises(ValueError):
            CheckContext("org", ASSET, "turbo")

    def test_observation_errors(self):
        self.assertEqual(Observation("record:mx", {"n": 1}).data["n"], 1)
        for kwargs in ({"key": "Bad"}, {"key": ""}, {"key": "k", "data": []}, {"key": "k", "confidence": "certain"}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                Observation(**kwargs)
        with self.assertRaises(TypeError):
            Observation("k", {"a": 1}).data["a"] = 2  # read-only

    def test_abstract_contracts_need_their_methods(self):
        with self.assertRaises(TypeError):
            Check()  # type: ignore[abstract]
        with self.assertRaises(TypeError):
            FindingRule()  # type: ignore[abstract]


class ProposedFindingTests(unittest.TestCase):
    def test_errors(self):
        base = dict(title="No MX", description="The domain has no mail exchanger.", severity="LOW", category="DNS", dedupe_key="no-mx")
        ProposedFinding(**base)
        cases = {
            "title empty": dict(title=" "), "title long": dict(title="x" * 201), "description long": dict(description="x" * 2001),
            "severity": dict(severity=""), "category": dict(category=None), "dedupe chars": dict(dedupe_key="a b"),
            "dedupe long": dict(dedupe_key="x" * 65), "evidence long": dict(evidence_reference="x" * 65),
        }
        for name, change in cases.items():
            with self.subTest(case=name), self.assertRaises(ValueError):
                ProposedFinding(**{**base, **change})


class AdapterOutputTests(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(validate_adapter_output({"result_code": "ok", "data": {"a": [1]}}), ("ok", {"a": [1]}))

    def test_errors(self):
        cases = {
            "not dict": ["ok", {}],
            "extra key": {"result_code": "ok", "data": {}, "x": 1},
            "missing data": {"result_code": "ok"},
            "code type": {"result_code": 1, "data": {}},
            "code format": {"result_code": "OK!", "data": {}},
            "data type": {"result_code": "ok", "data": []},
            "nan": {"result_code": "ok", "data": {"x": float("nan")}},
            "not json": {"result_code": "ok", "data": {"x": object()}},
            "too large": {"result_code": "ok", "data": {"x": "y" * 70000}},
        }
        for name, output in cases.items():
            with self.subTest(case=name), self.assertRaises(AdapterOutputError):
                validate_adapter_output(output)


class IndependenceTests(unittest.TestCase):
    def test_sdk_imports_without_django_cryptography_or_network_modules(self):
        """Every runtime module (the whole package except the dev kit, which SafeClick never imports) loads with the
        standard library only: no Django, no cryptography, nothing that opens connections. SafeClick imports these
        modules in its own processes."""
        src = Path(__file__).resolve().parents[1] / "src"
        probe = (
            "import sys, importlib, pkgutil; sys.path.insert(0, sys.argv[1]); import safeclick_sdk; "
            "names = []\n"
            "def walk(path, prefix):\n"
            "    for m in pkgutil.iter_modules(path, prefix):\n"
            "        if m.name == 'safeclick_sdk.devkit': continue\n"
            "        names.append(m.name); module = importlib.import_module(m.name)\n"
            "        if m.ispkg: walk(module.__path__, m.name + '.')\n"
            "walk(safeclick_sdk.__path__, 'safeclick_sdk.')\n"
            "assert 'safeclick_sdk.helpers.web' in names, names; "
            "bad = sorted(m for m in sys.modules if m.split('.')[0] in "
            "{'django','rest_framework','cryptography','socket','ssl','http','subprocess','asyncio','requests'} "
            "or m == 'urllib.request'); "  # urllib.parse is pure parsing (pathlib imports it)
            "assert not any(m.startswith('safeclick_sdk.devkit') for m in sys.modules); print(bad)"
        )
        completed = subprocess.run([sys.executable, "-I", "-c", probe, str(src)], capture_output=True, text=True, timeout=60)
        self.assertEqual((completed.returncode, completed.stdout.strip()), (0, "[]"), completed.stderr[-500:])
