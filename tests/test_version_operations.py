"""safeclick_sdk.version and safeclick_sdk.operations: every validator error."""

import unittest

from safeclick_sdk.operations import MAX_PARAMS, OPERATION_KINDS, OperationError, OperationRequest
from safeclick_sdk.version import SDK_VERSION, is_compatible, parse_range, parse_version


class VersionTests(unittest.TestCase):
    def test_parse_version(self):
        self.assertEqual(parse_version("1.2.3"), (1, 2, 3))
        for bad in ("1.2", "1.2.3.999", "01.2.3", "1.2.3-rc1", "v1.2.3", "", None, 1):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                parse_version(bad)

    def test_parse_range(self):
        self.assertEqual(parse_range(">=1.0.0,<2.0.0"), ((1, 0, 0), (2, 0, 0)))
        self.assertEqual(parse_range(">= 1.0.0 , < 1.5.0"), ((1, 0, 0), (1, 5, 0)))
        for bad in (">=1.0.0", "<2.0.0,>=1.0.0", ">1.0.0,<2.0.0", ">=1.0.0,<=2.0.0", ">=2.0.0,<1.0.0", ">=1.0.0,<1.0.0",
                    ">=1.0,<2.0.0", ">=1.0.0,<2.0.0,<3.0.0", None, "x" * 41):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                parse_range(bad)

    def test_is_compatible(self):
        self.assertEqual(SDK_VERSION, "1.4.0")
        self.assertTrue(is_compatible(">=1.0.0,<2.0.0"))
        self.assertTrue(is_compatible(">=1.3.0,<2.0.0"))
        self.assertTrue(is_compatible(">=1.3.0,<2.0.0"))
        self.assertFalse(is_compatible(">=1.5.0,<2.0.0"))
        self.assertFalse(is_compatible(">=0.1.0,<1.0.0"))
        self.assertFalse(is_compatible("garbage"))
        self.assertTrue(is_compatible(">=1.0.0,<2.0.0", "1.9.9"))


class OperationRequestTests(unittest.TestCase):
    def test_kinds_are_the_core_primitives(self):
        self.assertEqual(
            OPERATION_KINDS,
            {"DNS_QUERY", "TLS_HANDSHAKE", "TLS_CERTIFICATE_FETCH", "WEB_PAGE_REQUEST", "DNS_DISCOVERY_QUERY",
             "RDAP_QUERY", "WHOIS_QUERY", "IP_RDAP_QUERY", "WEB_PAGE_FACTS", "WEB_EXPOSURE_CHECK"},
        )

    def test_valid_request_round_trips_and_is_immutable(self):
        request = OperationRequest("DNS_QUERY", "example.com", None, None, {"record_type": "MX", "n": 1, "flag": True, "none": None})
        self.assertEqual(OperationRequest.from_dict(request.to_dict()), request)
        with self.assertRaises(TypeError):
            request.params["x"] = 1  # read-only mapping
        OperationRequest("WEB_PAGE_REQUEST", "www.example.com", 443, "/")

    def test_every_field_error(self):
        cases = {
            "kind": dict(kind="SOCKET_OPEN"),
            "target_host": dict(target_host="Example.com"),
            "target_host ip": dict(target_host="-bad-.example"),
            "target_host empty": dict(target_host=""),
            "port zero": dict(port=0),
            "port high": dict(port=70000),
            "port bool": dict(port=True),
            "path relative": dict(path="index.html"),
            "path space": dict(path="/a b"),
            "params type": dict(params=[1]),
            "params too many": dict(params={f"k{i}": i for i in range(MAX_PARAMS + 1)}),
            "params key": dict(params={"Bad": 1}),
            "params value": dict(params={"k": [1]}),
            "params float": dict(params={"k": 1.5}),
            "params long text": dict(params={"k": "x" * 256}),
            "params big int": dict(params={"k": 2**40}),
        }
        base = dict(kind="DNS_QUERY", target_host="example.com", port=None, path=None, params={})
        for name, change in cases.items():
            with self.subTest(case=name), self.assertRaises(OperationError):
                OperationRequest(**{**base, **change})

    def test_from_dict_needs_exact_keys(self):
        for bad in ({"kind": "DNS_QUERY", "target_host": "example.com"}, "x", {**OperationRequest("DNS_QUERY", "a.example").to_dict(), "extra": 1}):
            with self.subTest(bad=bad), self.assertRaises(OperationError):
                OperationRequest.from_dict(bad)
