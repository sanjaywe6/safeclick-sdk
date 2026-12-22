"""safeclick_sdk.helpers (dns, mail, certificates, web) and safeclick_sdk.findings."""

import unittest

from safeclick_sdk.findings import FindingBuildError, dedupe_key, finding, severity_for_days
from safeclick_sdk.helpers import certificates as cert
from safeclick_sdk.helpers import dns, mail, web


class DnsTests(unittest.TestCase):
    def test_names(self):
        self.assertEqual(dns.normalise_name("WWW.Example.COM."), "www.example.com")
        self.assertEqual(dns.normalise_name("bücher.example"), "xn--bcher-kva.example")
        self.assertEqual(dns.normalise_name("_dmarc.example.com"), "_dmarc.example.com")
        self.assertEqual(dns.normalise_name("."), ".")
        for bad in ("", "-a.example", "a..b", "x" * 64 + ".com", None, "a b.com"):
            with self.subTest(name=bad), self.assertRaises(dns.DnsValueError):
                dns.normalise_name(bad)
        self.assertTrue(dns.is_subdomain("a.b.example.com", "example.com"))
        self.assertTrue(dns.is_subdomain("Example.com.", "example.com"))
        self.assertFalse(dns.is_subdomain("badexample.com", "example.com"))

    def test_record_values(self):
        self.assertEqual(dns.parse_address("2001:0db8::0001", "AAAA"), "2001:db8::1")
        with self.assertRaises(dns.DnsValueError):
            dns.parse_address("192.0.2.1", "AAAA")
        self.assertEqual(dns.parse_mx("10 Mail.Example.com."), dns.MxRecord(10, "mail.example.com"))
        self.assertTrue(dns.parse_mx("0 .").is_null)
        for bad in ("mail.example.com", "70000 a.example", "x a.example"):
            with self.subTest(mx=bad), self.assertRaises(dns.DnsValueError):
                dns.parse_mx(bad)
        self.assertEqual(dns.join_txt('"v=spf1 " "include:_spf.example.com ~all"'), "v=spf1 include:_spf.example.com ~all")
        self.assertEqual(dns.join_txt(['"a\\"b"']), 'a"b')
        self.assertEqual(dns.join_txt(["plain text"]), "plain text")
        caa = dns.parse_caa('128 ISSUE "letsencrypt.org"')
        self.assertEqual((caa.flags, caa.tag, caa.value, caa.critical), (128, "issue", "letsencrypt.org", True))
        soa = dns.parse_soa("ns1.example.com. hostmaster.example.com. 2026122201 7200 3600 1209600 300")
        self.assertEqual((soa.primary, soa.serial, soa.minimum), ("ns1.example.com", 2026122201, 300))

    def test_normalise_records_compares_equal_answers(self):
        self.assertEqual(
            dns.normalise_records("MX", ["20 B.example.com.", "10 a.example.com", "10 a.example.com."]),
            ["10 a.example.com", "20 b.example.com"],
        )
        self.assertEqual(dns.normalise_records("A", ["192.0.2.2", "192.0.2.1", "192.0.2.2"]), ["192.0.2.1", "192.0.2.2"])
        with self.assertRaises(dns.DnsValueError):
            dns.normalise_records("PTR", ["x"])


class SpfTests(unittest.TestCase):
    def test_parse(self):
        record = mail.parse_spf("v=spf1 ip4:192.0.2.0/24 include:_spf.example.com mx -all")
        self.assertEqual(record.all_qualifier, "-")
        self.assertEqual(record.includes, ("_spf.example.com",))
        self.assertEqual(record.lookup_count, 2)
        self.assertEqual(record.problems, ())
        self.assertEqual(mail.parse_spf("v=spf1 a/24 ~all").mechanisms[0].value, "/24")

    def test_problems(self):
        cases = {
            "v=spf1 +all": "spf_all_permissive",
            "v=spf1 ?all": "spf_all_neutral",
            "v=spf1 mx": "spf_no_all",
            "v=spf1 ptr -all": "spf_ptr_used",
            "v=spf1 bogus -all": "spf_syntax_error",
            "v=spf1 " + " ".join(f"include:i{n}.example.com" for n in range(11)) + " -all": "spf_too_many_lookups",
            "v=spf1 redirect=a.example redirect=b.example": "spf_syntax_error",
        }
        for text, problem in cases.items():
            with self.subTest(text=text[:40]):
                self.assertIn(problem, mail.parse_spf(text).problems)
        self.assertNotIn("spf_no_all", mail.parse_spf("v=spf1 redirect=_spf.example.com").problems)
        self.assertEqual(mail.parse_spf("v=spf10 -all").problems, ("spf_not_spf",))

    def test_find(self):
        self.assertEqual(mail.find_spf(["google-site-verification=x"]).problems, ("spf_missing",))
        self.assertEqual(mail.find_spf(["v=spf1 -all", "v=spf1 mx -all"]).problems, ("spf_multiple_records",))
        self.assertEqual(mail.find_spf(["x", "v=spf1 -all"]).record.all_qualifier, "-")


class DmarcTests(unittest.TestCase):
    def test_parse(self):
        record = mail.parse_dmarc("v=DMARC1; p=Reject; sp=quarantine; pct=100; rua=mailto:a@example.com,mailto:b@example.com")
        self.assertEqual((record.policy, record.subdomain_policy, record.percent), ("reject", "quarantine", 100))
        self.assertEqual(record.aggregate_reports, ("mailto:a@example.com", "mailto:b@example.com"))
        self.assertEqual(record.problems, ())
        self.assertEqual(mail.parse_dmarc("v=DMARC1; p=none; rua=mailto:r@example.com").subdomain_policy, "none")

    def test_problems(self):
        cases = {
            "v=DMARC1; rua=mailto:r@example.com": "dmarc_policy_missing",
            "v=DMARC1; p=allow": "dmarc_policy_invalid",
            "v=DMARC1; p=none": "dmarc_policy_none",
            "v=DMARC1; p=reject; pct=50; rua=mailto:r@example.com": "dmarc_pct_partial",
            "v=DMARC1; p=reject; pct=150": "dmarc_pct_invalid",
            "v=DMARC1; p=reject": "dmarc_no_aggregate_reports",
            "v=DMARC1; p=reject; p=none": "dmarc_syntax_error",
            "v=DMARC1; p=reject; adkim=x": "dmarc_alignment_invalid",
            "v=DMARC1; p=reject; sp=maybe": "dmarc_subdomain_policy_invalid",
        }
        for text, problem in cases.items():
            with self.subTest(text=text):
                self.assertIn(problem, mail.parse_dmarc(text).problems)
        self.assertEqual(mail.find_dmarc([]).problems, ("dmarc_missing",))
        self.assertEqual(mail.find_dmarc(["v=DMARC1; p=none", "v=DMARC1; p=reject"]).problems, ("dmarc_multiple_records",))
        self.assertEqual(mail.parse_dmarc("v=spf1").problems, ("dmarc_not_dmarc",))


FIELDS = {
    "subject": "CN=www.example.com", "subject_cn": "www.example.com", "issuer": "CN=Example CA,O=Example",
    "issuer_cn": "Example CA", "issuer_o": "Example", "not_before": "2026-10-01T00:00:00Z",
    "not_after": "2027-01-01T00:00:00Z", "signature_algorithm": "rsa-sha256", "key_type": "rsa", "key_bits": 2048,
    "key_curve": None, "san": [{"type": "dns", "value": "www.example.com"}, {"type": "dns", "value": "*.shop.example.com"},
                               {"type": "ip", "value": "192.0.2.1"}],
}
NOW = "2026-12-22T00:00:00Z"


class CertificateTests(unittest.TestCase):
    def test_expiry(self):
        self.assertEqual(cert.days_until_expiry(FIELDS, NOW), 10)
        self.assertFalse(cert.is_expired(FIELDS, NOW))
        self.assertTrue(cert.is_expired(FIELDS, "2027-01-01T00:00:00Z"))
        self.assertTrue(cert.expires_within(FIELDS, 14, NOW))
        self.assertFalse(cert.expires_within(FIELDS, 7, NOW))
        self.assertTrue(cert.is_not_yet_valid(FIELDS, "2026-09-30T23:59:59Z"))
        self.assertIsNone(cert.days_until_expiry({"not_after": "soon"}, NOW))
        with self.assertRaises(ValueError):
            cert.days_until_expiry(FIELDS, "today")

    def test_names(self):
        self.assertEqual(cert.dns_names(FIELDS), ["www.example.com", "*.shop.example.com"])
        self.assertTrue(cert.covers_host(FIELDS, "WWW.example.com"))
        self.assertTrue(cert.covers_host(FIELDS, "a.shop.example.com"))
        self.assertFalse(cert.covers_host(FIELDS, "shop.example.com"))
        self.assertFalse(cert.covers_host(FIELDS, "a.b.shop.example.com"))
        self.assertFalse(cert.name_matches("*.com", "example.com"))
        self.assertFalse(cert.name_matches("w*.example.com", "www.example.com"))
        self.assertTrue(cert.covers_host({"subject_cn": "legacy.example.com"}, "legacy.example.com"))

    def test_weaknesses_and_summary(self):
        self.assertFalse(cert.weak_signature(FIELDS))
        self.assertTrue(cert.weak_signature(dict(FIELDS, signature_algorithm="rsa-sha1")))
        self.assertFalse(cert.weak_key(FIELDS))
        self.assertTrue(cert.weak_key(dict(FIELDS, key_bits=1024)))
        self.assertTrue(cert.weak_key(dict(FIELDS, key_type="ec", key_curve="secp192r1")))
        self.assertFalse(cert.weak_key(dict(FIELDS, key_type="ec", key_curve="secp256r1")))
        self.assertFalse(cert.weak_key(dict(FIELDS, key_type="ed25519")))
        self.assertTrue(cert.weak_key(dict(FIELDS, key_type="unsupported")))
        self.assertTrue(cert.is_self_issued(dict(FIELDS, issuer="CN=www.example.com")))
        summary = cert.summary(FIELDS, "www.example.com", NOW)
        self.assertEqual((summary["days_left"], summary["issuer"], summary["covers_host"]), (10, "Example", True))


class WebTests(unittest.TestCase):
    def test_headers(self):
        headers = web.Headers([("Set-Cookie", "a=1"), ("set-cookie", "b=2"), ("Bad Header", "x"), ("X-A", "1")])
        self.assertEqual(headers.get("SET-COOKIE"), "a=1, b=2")
        self.assertEqual(headers.get_all("set-cookie"), ["a=1", "b=2"])
        self.assertNotIn("bad header", headers)
        self.assertEqual(headers.names(), ["set-cookie", "x-a"])
        self.assertEqual(web.Headers({"A": "1"}).get("a"), "1")

    def test_hsts_and_csp(self):
        self.assertEqual(web.parse_hsts("max-age=31536000; includeSubDomains; preload"), web.Hsts(31536000, True, True))
        self.assertIsNone(web.parse_hsts(None))
        self.assertFalse(web.parse_hsts("includeSubDomains").valid)
        self.assertFalse(web.parse_hsts("max-age=1; max-age=2").valid)
        self.assertEqual(web.csp_directives("default-src 'self'; script-src 'self' cdn.example.com"),
                         {"default-src": ["'self'"], "script-src": ["'self'", "cdn.example.com"]})

    def test_security_headers(self):
        good = web.Headers({
            "Strict-Transport-Security": "max-age=31536000", "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'", "Referrer-Policy": "no-referrer",
        })
        self.assertEqual(set(web.security_headers(good).values()), {"good"})
        weak = web.Headers({"Strict-Transport-Security": "max-age=60", "Content-Security-Policy": "script-src 'unsafe-inline'",
                            "X-Frame-Options": "ALLOWALL", "Referrer-Policy": "unsafe-url", "X-Content-Type-Options": "sniff"})
        self.assertEqual(set(web.security_headers(weak).values()), {"weak"})
        self.assertEqual(set(web.security_headers(web.Headers()).values()), {"missing"})

    def test_redirects(self):
        self.assertEqual(web.resolve_redirect("https://example.com/a/b", "../c"), "https://example.com/c")
        self.assertEqual(web.resolve_redirect("https://example.com/", "//cdn.example.com/x"), "https://cdn.example.com/x")
        for bad in ("javascript:alert(1)", "ftp://example.com/", "https://user:pw@example.com/", "", "/a b"):
            with self.subTest(location=bad):
                self.assertIsNone(web.resolve_redirect("https://example.com/", bad))
        upgrade = web.analyse_redirects([(301, "http://example.com/"), (200, "https://example.com/")])
        self.assertEqual((upgrade.https_upgrade, upgrade.hops, upgrade.problems, upgrade.final_url),
                         (True, 1, (), "https://example.com/"))
        down = web.analyse_redirects([(302, "https://example.com/"), (200, "http://example.com/")])
        self.assertIn("redirect_downgrade", down.problems)
        loop = web.analyse_redirects([(302, "https://a.example/"), (302, "https://b.example/"), (302, "https://a.example/")])
        self.assertTrue(loop.loop and loop.final_url is None and "redirect_unfinished" in loop.problems)
        stays = web.analyse_redirects([(200, "http://example.com/")])
        self.assertIn("no_https_redirect", stays.problems)
        self.assertTrue(web.analyse_redirects([(301, "https://a.example/"), (200, "https://b.example/")]).leaves_host)


class FindingBuilderTests(unittest.TestCase):
    def test_finding(self):
        built = finding("No DMARC", "Spoofing is possible.", severity="MEDIUM", category="DNS", dedupe_key="dmarc:missing", evidence="record:dmarc")
        self.assertEqual((built.severity, built.evidence_reference), ("MEDIUM", "record:dmarc"))
        for kwargs in ({"severity": "SEVERE"}, {"category": "MAIL"}, {"dedupe_key": "has space"}):
            args = {"severity": "LOW", "category": "DNS", "dedupe_key": "k", **kwargs}
            with self.subTest(kwargs=kwargs), self.assertRaises(FindingBuildError):
                finding("t", "d", **args)
        with self.assertRaises(FindingBuildError):
            finding("", "d", severity="LOW", category="DNS", dedupe_key="k")

    def test_dedupe_key(self):
        self.assertEqual(dedupe_key("dmarc", "missing"), "dmarc:missing")
        self.assertEqual(dedupe_key("mx host", "a/b"), "mx-host:a-b")
        long = dedupe_key("x" * 100)
        self.assertEqual(len(long), 64)
        self.assertEqual(long, dedupe_key("x" * 100))
        self.assertNotEqual(long, dedupe_key("x" * 101))
        with self.assertRaises(FindingBuildError):
            dedupe_key()

    def test_severity_for_days(self):
        thresholds = [(0, "HIGH"), (14, "MEDIUM"), (30, "LOW")]
        self.assertEqual([severity_for_days(d, thresholds) for d in (-1, 0, 13, 29, 30)], ["HIGH", "MEDIUM", "MEDIUM", "LOW", None])
        self.assertEqual(severity_for_days(None, thresholds, "INFORMATIONAL"), "INFORMATIONAL")
        for bad in ([(14, "MEDIUM"), (0, "HIGH")], [(0, "URGENT")]):
            with self.subTest(bad=bad), self.assertRaises(FindingBuildError):
                severity_for_days(5, bad)


if __name__ == "__main__":
    unittest.main()
