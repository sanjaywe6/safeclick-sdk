"""SDK 1.4.0: live opt-in, names below the host, page facts, exposure checks, known-flaws data, check status, page order."""

import io
import json
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from safeclick_sdk import CheckContext, KnownFlaw, ReferenceData, dns_query, exposure_check, page_facts
from safeclick_sdk.checks import AssetSnapshot
from safeclick_sdk.devkit import livefake
from safeclick_sdk.devkit.cli import main
from safeclick_sdk.devkit.compat import run_checks
from safeclick_sdk.devkit.pretend import MAX_LOADED_RECORDS, PretendCore, run_project
from safeclick_sdk.devkit.project import ProjectError, find_project, load_fixture
from safeclick_sdk.manifest import ManifestError, load_manifest
from safeclick_sdk.operations import (
    EXPOSURE_ITEMS, KIND_TECHNIQUES, LIVE_KINDS, OPERATION_KINDS, OperationError, OperationRequest, name_prefix_valid,
    page_path_valid, query_name, request_problem, requests_problem,
)
from safeclick_sdk.reference import reference_for, version_key
from safeclick_sdk.schema import validate_schema, validate_value
from safeclick_sdk.shapes import RESULT_SHAPES, result_shape
from safeclick_sdk.status import CheckStatus
from safeclick_sdk.storage import RecordSet, StoredRecord, changes
from safeclick_sdk.views import ViewContext

from .devkit_support import NOW, ProjectCase

ADVANCED = Path(__file__).resolve().parent / "advanced_example"


class OperationTests(unittest.TestCase):
    def dns(self, **params):
        return OperationRequest("DNS_QUERY", "example.com", params={"record_type": "TXT", **params})

    def test_only_the_listed_names_below_the_host(self):
        for prefix in ("_dmarc", "_mta-sts", "_smtp._tls", "s1._domainkey", "a-b2._domainkey", "x" * 63 + "._domainkey"):
            self.assertTrue(name_prefix_valid(prefix), prefix)
            self.assertIsNone(request_problem(self.dns(name_prefix=prefix)), prefix)
        for prefix in ("", "www", "_domainkey", "._domainkey", "a.b._domainkey", "S1._domainkey", "-a._domainkey", "a-._domainkey",
                       "a_b._domainkey", "x" * 64 + "._domainkey", "_dmarc.", "_DMARC", "_dmarc\n", "s1._domainkey\n", "*._domainkey",
                       "_dmarc.other", "_acme-challenge", "é._domainkey", 1, True):
            self.assertFalse(name_prefix_valid(prefix), prefix)
            self.assertIn("name_prefix", request_problem(self.dns(name_prefix=prefix)) or "", prefix)

    def test_prefixed_questions_are_txt_or_cname_and_fit_in_a_name(self):
        self.assertIsNone(request_problem(OperationRequest("DNS_QUERY", "example.com", params={"record_type": "CNAME", "name_prefix": "s._domainkey"})))
        self.assertIn("record_type", request_problem(OperationRequest("DNS_QUERY", "example.com", params={"record_type": "A", "name_prefix": "_dmarc"})))
        long_host = ".".join(["a" * 60] * 4) + ".example"  # 251 characters
        self.assertIn("longer than 253", request_problem(OperationRequest("DNS_QUERY", long_host, params={"record_type": "TXT", "name_prefix": "_dmarc"})))

    def test_the_host_stays_the_asset_and_the_answer_names_the_question(self):
        request = dns_query("example.com", "TXT", name_prefix="_dmarc")
        self.assertEqual(request.target_host, "example.com")
        self.assertEqual(query_name(request), "_dmarc.example.com")
        self.assertEqual(query_name(dns_query("example.com", "TXT").to_dict()), "example.com")

    def test_a_1_3_0_request_with_an_unknown_parameter_is_still_a_valid_request(self):
        self.assertIsNone(request_problem(OperationRequest("DNS_QUERY", "example.com", params={"record_type": "MX", "note": "x"})))

    def test_page_paths(self):
        for path in ("/", "/checkout", "/shop/cart/", "/index.html", "/a/b/c.php", "/~user/"):
            self.assertTrue(page_path_valid(path), path)
            page_facts("example.com", path)
        for path in ("", "checkout", "//x", "/a//b", "/../x", "/.env", "/.git/HEAD", "/a/.well-known/", "/a%2e", "/a?b=1", "/a#b", "/a;b",
                     "/backup.zip", "/dump.sql", "/a.html.bak", "/a\\b", "/a\n", "/" + "a/" * 8 + "b", "/" + "a" * 65, "https://example.net/", None):
            self.assertFalse(page_path_valid(path), path)
        with self.assertRaises(OperationError):
            page_facts("example.com", "/.env")
        self.assertIn("params", request_problem(OperationRequest("WEB_PAGE_FACTS", "example.com", 443, "/", {"selector": "a"})))
        self.assertIn("port", request_problem(OperationRequest("WEB_PAGE_FACTS", "example.com", 8443, "/")))

    def test_an_exposure_check_names_an_item_and_never_a_path(self):
        for item in EXPOSURE_ITEMS:
            self.assertIsNone(request_problem(exposure_check("example.com", item)))
        with self.assertRaises(OperationError):
            exposure_check("example.com", "/etc/passwd")
        for bad in (OperationRequest("WEB_EXPOSURE_CHECK", "example.com", 443, "/.env", {"item": "environment_file"}),
                    OperationRequest("WEB_EXPOSURE_CHECK", "example.com", 443),
                    OperationRequest("WEB_EXPOSURE_CHECK", "example.com", 443, None, {"item": "environment_file", "path": "/x"}),
                    OperationRequest("WEB_EXPOSURE_CHECK", "example.com", 80, None, {"item": "environment_file"})):
            self.assertIsNotNone(request_problem(bad), bad)

    def test_caps(self):
        self.assertIsNone(requests_problem([exposure_check("example.com", EXPOSURE_ITEMS[0])] * 5))
        self.assertIn("more than 5", requests_problem([exposure_check("example.com", EXPOSURE_ITEMS[0])] * 6))
        self.assertIn("more than 5", requests_problem([page_facts("example.com")] * 6))

    def test_vocabulary_is_consistent(self):
        self.assertEqual(set(KIND_TECHNIQUES), OPERATION_KINDS)
        self.assertEqual(LIVE_KINDS, set(RESULT_SHAPES))
        self.assertEqual(OPERATION_KINDS - LIVE_KINDS, {"DNS_DISCOVERY_QUERY", "RDAP_QUERY", "WHOIS_QUERY", "IP_RDAP_QUERY"})


class ShapeTests(unittest.TestCase):
    def test_every_shape_is_a_valid_result_schema_and_its_examples_match(self):
        for kind, shape in RESULT_SHAPES.items():
            validate_schema(shape)
            params = {"item": "git_repository"} if kind == "WEB_EXPOSURE_CHECK" else {"record_type": "TXT"} if kind == "DNS_QUERY" else {}
            request = {"kind": kind, "target_host": "example.com", "port": None, "path": None, "params": params}
            first, second = (livefake.example_answer(request, v)["data"] for v in (0, 1))
            self.assertEqual(validate_value(shape, first), [], kind)
            self.assertEqual(validate_value(shape, second), [], kind)
            self.assertNotEqual(first, second)

    def test_no_shape_has_room_for_content(self):
        text = json.dumps(RESULT_SHAPES["WEB_PAGE_FACTS"]) + json.dumps(RESULT_SHAPES["WEB_EXPOSURE_CHECK"])
        for word in ('"body"', '"html"', '"text"', '"content"', '"url"', '"value"', '"cookie_names"', '"code"', '"snippet"'):
            self.assertNotIn(word, text)

    def test_result_shape_is_a_copy(self):
        result_shape("DNS_QUERY")["type"] = "x"
        self.assertEqual(RESULT_SHAPES["DNS_QUERY"]["type"], "object")

    def test_the_command_prints_it(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(["shape", "WEB_PAGE_FACTS"]), 0)
        self.assertEqual(json.loads(out.getvalue()), RESULT_SHAPES["WEB_PAGE_FACTS"])


class ManifestTests(ProjectCase):
    def problem(self, change) -> str:
        data = self.manifest()
        change(data)
        self.set_manifest(data)
        try:
            load_manifest(self.pkg / "safeclick.json")
        except ManifestError as error:
            return str(error)
        return ""

    def test_live_is_a_boolean_and_off_by_default(self):
        self.assertEqual(self.problem(lambda d: d["check_types"][0].pop("live")), "")
        self.assertFalse(load_manifest(self.pkg / "safeclick.json").check_types[0].live)
        self.assertIn("live", self.problem(lambda d: d["check_types"][0].update(live="yes")))
        self.assertEqual(self.problem(lambda d: d["check_types"][0].update(live=True)), "")

    def test_live_is_refused_for_kinds_without_a_live_form(self):
        for kind in ("RDAP_QUERY", "WHOIS_QUERY", "IP_RDAP_QUERY", "DNS_DISCOVERY_QUERY"):
            self.assertIn("no live form", self.problem(lambda d: d["check_types"][0].update(live=True, operations=[kind])))

    def test_an_exposure_check_type_is_verified_and_alone(self):
        self.assertIn("VERIFIED_NON_INTRUSIVE", self.problem(lambda d: d["check_types"][0].update(operations=["WEB_EXPOSURE_CHECK"])))
        self.assertIn("different testing techniques", self.problem(
            lambda d: d["check_types"][0].update(operations=["WEB_EXPOSURE_CHECK", "WEB_PAGE_FACTS"], assessment_class="VERIFIED_NON_INTRUSIVE")))
        self.assertEqual(self.problem(
            lambda d: d["check_types"][0].update(operations=["WEB_EXPOSURE_CHECK"], assessment_class="VERIFIED_NON_INTRUSIVE")), "")

    def test_page_order_and_icon(self):
        view = {"key": "PAGE_A", "title": "A", "placement": "extension_page", "provider": "mail_servers.views:MailServersView", "reads": ["mail_servers"]}
        self.assertEqual(self.problem(lambda d: d["views"].extend([
            view, {**view, "key": "PAGE_B", "order": 5, "icon": "bug"}, {**view, "key": "PAGE_C"}, {**view, "key": "PAGE_D", "order": 1}])), "")
        self.assertEqual([v.key for v in load_manifest(self.pkg / "safeclick.json").pages], ["PAGE_D", "PAGE_B", "PAGE_A", "PAGE_C"])
        self.assertIn("icon", self.problem(lambda d: d["views"][1].update(icon="https://example.net/x.png")))

    def test_page_fields_are_refused_elsewhere_and_out_of_range(self):
        self.assertIn("only for an extension_page", self.problem(lambda d: d["views"][0].update(order=1)))
        for value in (-1, 1000, True, "1", 1.5):
            self.setUp()
            self.assertIn("order", self.problem(lambda d: d["views"].append(
                {"key": "PAGE_A", "title": "A", "placement": "extension_page", "provider": "mail_servers.views:MailServersView", "order": value})))

    def test_reference_products(self):
        self.assertEqual(self.problem(lambda d: d.update(reference_products=["jquery"])), "")
        self.assertIn("duplicate", self.problem(lambda d: d.update(reference_products=["jquery", "jquery"])))
        self.assertIn("reference_products[0]", self.problem(lambda d: d.update(reference_products=["*"])))
        self.assertIn("reference_products", self.problem(lambda d: d.update(reference_products=[f"product-{i}" for i in range(51)])))


class LiveOptInTests(ProjectCase):
    def live_errors(self, adapter_body: str, live=True) -> str:
        self.write("src/mail_servers/adapter.py", "import json\n\n\ndef run(request, limits, net=None):\n" + adapter_body)
        data = self.manifest()
        data["check_types"][0]["live"] = live
        self.set_manifest(data)
        report = run_checks(find_project(self.root))
        return "\n".join(e for s in report.sections if s.name == "live" for e in s.errors)

    MADE_UP = ('    host = request["target_host"]\n    made_up = {"result_code": "ok", "data": {"name": host, "type": "MX", '
               '"status": "present", "records": ["10 mail." + host]}}\n')

    def test_the_template_passes(self):
        report = run_checks(find_project(self.root))
        self.assertTrue(report.ok, report.to_json())
        self.assertIn("live", [s.name for s in report.sections])

    def test_an_adapter_that_ignores_net_is_refused(self):
        self.assertIn("ignores net", self.live_errors(self.MADE_UP + "    return made_up\n"))

    def test_the_same_adapter_is_fine_without_live(self):
        self.assertEqual(self.live_errors(self.MADE_UP + "    return made_up\n", live=False), "")

    def test_an_adapter_that_calls_net_and_answers_by_itself_is_refused(self):
        body = self.MADE_UP + '    if net:\n        net["dns_query"]()\n    return made_up\n'
        self.assertIn("synthetic answer", self.live_errors(body))

    def test_a_different_but_still_made_up_live_answer_is_refused(self):
        body = self.MADE_UP + '    if net:\n        net["dns_query"]()\n        made_up["data"]["records"] = ["5 other." + host]\n    return made_up\n'
        self.assertIn("doesn't depend on what net answered", self.live_errors(body))

    def test_a_failure_from_net_must_not_become_an_answer(self):
        body = self.MADE_UP + ('    if net:\n        answer = net["dns_query"]()\n        if answer["result_code"] == "ok":\n'
                               '            return answer\n    return made_up\n')
        self.assertIn("reported a failure", self.live_errors(body))

    def test_calling_twice_is_refused(self):
        self.assertIn("once", self.live_errors(self.MADE_UP + '    if net:\n        net["dns_query"]()\n        return net["dns_query"]()\n    return made_up\n'))

    def test_run_live_refuses_an_adapter_that_ignores_net(self):
        self.live_errors(self.MADE_UP + "    return made_up\n")
        self.fixture("one", [self.mx_response()])
        report = run_project(find_project(self.root), [load_fixture(self.root / "fixtures" / "one.json")], live=True, now=NOW)
        self.assertIn("ignored net", self.problems(report))
        self.assertEqual(report.records, [])

    def test_run_live_skips_a_check_that_did_not_opt_in(self):
        data = self.manifest()
        del data["check_types"][0]["live"]
        self.set_manifest(data)
        self.fixture("one", [self.mx_response()])
        report = run_project(find_project(self.root), [load_fixture(self.root / "fixtures" / "one.json")], live=True, now=NOW)
        self.assertEqual([(c.status, c.outcome) for c in report.scenarios[0].checks], [("skipped", "extension_check_not_live")])

    def test_a_1_3_0_range_with_1_4_0_features_is_refused(self):
        data = self.manifest()
        data["sdk"] = ">=1.3.0,<2.0.0"
        self.set_manifest(data)
        report = run_checks(find_project(self.root))
        self.assertIn("live needs SDK 1.4.0", "\n".join(e for s in report.sections for e in s.errors))


class PretendTests(ProjectCase):
    def plan(self, expression: str):
        self.checks_py(plan_body=f"return {expression}")
        self.fixture("one", [self.mx_response()])
        return self.run_pretend("one")

    def outcome(self, report):
        return report.scenarios[0].checks[0].outcome

    def request(self, prefix):
        return ('OperationRequest(kind="DNS_QUERY", target_host=target.identifier, params={"record_type": "TXT", "name_prefix": '
                + repr(prefix) + "})")

    def test_a_refused_name_cancels_the_job(self):
        report = self.plan("[" + self.request("www") + "]")
        self.assertEqual(self.outcome(report), "extension_policy_denied")
        self.assertIn("name_prefix", self.problems(report))

    def test_an_spf_include_target_stays_refused(self):
        report = self.plan('[OperationRequest(kind="DNS_QUERY", target_host="spf.example.net", params={"record_type": "TXT"})]')
        self.assertEqual(self.outcome(report), "extension_policy_denied")
        report = self.plan('[OperationRequest(kind="DNS_QUERY", target_host="_dmarc.example.com", params={"record_type": "TXT"})]')
        self.assertEqual(self.outcome(report), "extension_plan_rejected")

    def test_a_second_record_of_a_kind_in_one_run_is_a_warning(self):
        self.checks_py(parse_body='return [Record("mail_servers", {"status": "present", "servers": []}), '
                                  'Record("mail_servers", {"status": "nxdomain", "servers": []})]')
        self.fixture("one", [self.mx_response()])
        report = self.run_pretend("one")
        self.assertTrue(report.ok)
        self.assertEqual(len(report.records), 1)
        self.assertEqual(len(report.warnings), 1)
        self.assertIn("keeps only the first", str(report.warnings[0]))
        self.assertIn("warnings", report.to_json())

    def test_no_warning_key_without_a_warning(self):
        self.fixture("one", [self.mx_response()])
        self.assertNotIn("warnings", self.run_pretend("one").to_json())

    def test_the_newest_record_of_every_kind_never_falls_off(self):
        core = PretendCore(find_project(self.root))
        row = {"version": 1, "check_type": "MX", "last_observed_at": "", "seen_count": 1, "payload": {}}
        core._records = [{**row, "kind": "quiet", "asset_id": "a1", "observed_at": "2020-01-01T00:00:00Z"}]
        core._records += [{**row, "kind": "busy", "asset_id": "a1", "observed_at": f"2026-01-01T{i // 60 % 24:02}:{i % 60:02}:00Z"} for i in range(MAX_LOADED_RECORDS + 50)]
        for r in core._records:
            r["last_observed_at"] = r["observed_at"]
        records, limited = core.select_records(["quiet", "busy"], None)
        self.assertEqual(len(records), MAX_LOADED_RECORDS)
        self.assertIsNotNone(records.latest("quiet"))
        self.assertFalse(limited)
        core._records = [{**r, "asset_id": f"a{i}"} for i, r in enumerate(core._records)]
        records, limited = core.select_records(["quiet", "busy"], None)
        self.assertEqual(len(records), MAX_LOADED_RECORDS)
        self.assertTrue(limited)


class FixtureTests(ProjectCase):
    def load(self, **extra):
        path = self.write("fixtures/x.json", json.dumps({
            "format": "safeclick-fixtures/1", "asset": {"asset_type": "DOMAIN", "identifier": "example.com", "verified": True},
            "responses": [], **extra}))
        return load_fixture(path)

    def test_optional_keys(self):
        self.assertEqual(self.load().schedule, "daily")
        self.assertIsNone(self.load().reference)
        flaw = {"product": "jquery", "affected_from": "", "affected_before": "3.5.0", "fixed_version": "3.5.0", "severity": "LOW", "link_id": "EXAMPLE-1-1"}
        reference = {"version": "x", "age_days": 1, "products": ["jquery"], "flaws": [flaw]}
        self.assertEqual(self.load(reference=reference, schedule="off").reference.flaws[0].product, "jquery")
        for bad in ({"schedule": "hourly"}, {"reference": {}}, {"reference": {**reference, "products": []}},
                    {"reference": {**reference, "flaws": [{**flaw, "link_id": "https://example.net"}]}}, {"extra": 1}):
            with self.assertRaises(ProjectError, msg=bad):
                self.load(**bad)


class ReferenceTests(unittest.TestCase):
    FLAWS = (KnownFlaw("jquery", "1.2", "3.5.0", "3.5.0", "MEDIUM", "EXAMPLE-2020-1"), KnownFlaw("jquery", "", "3.0.0", "3.0.0", "HIGH", "EXAMPLE-2019-1"),
             KnownFlaw("wordpress", "", "", "", "LOW", "EXAMPLE-2021-1"))

    def data(self, **changes):
        return reference_for(["jquery", "react"], **{"status": "current", "version": "v1", "covered": ["jquery", "wordpress"], "flaws": self.FLAWS, **changes})

    def test_lookup(self):
        self.assertEqual([f.link_id for f in self.data().lookup("jquery", "2.1").flaws], ["EXAMPLE-2019-1", "EXAMPLE-2020-1"])
        self.assertEqual(self.data().lookup("jquery", "3.4.1").status, "affected")
        self.assertEqual(self.data().lookup("jquery", "3.5.0").status, "none_known")

    def test_never_no_flaws_without_a_usable_set(self):
        for reference, version, reason in (
            (ReferenceData(declared=("jquery",)), "1.0", "no_data"), (self.data(status="old"), "1.0", "old_data"),
            (self.data(status="missing"), "1.0", "no_data"), (self.data(), "3.5.0-rc1", "version_unreadable"), (self.data(), "", "version_unreadable"),
        ):
            found = reference.lookup("jquery", version)
            self.assertEqual((found.status, found.reason), ("not_assessed", reason))
        self.assertEqual(self.data().lookup("react", "1.0").reason, "not_covered")
        self.assertEqual(self.data().lookup("wordpress", "1.0").reason, "not_declared")

    def test_a_rule_sees_only_what_it_declared(self):
        self.assertEqual({f.product for f in self.data().flaws}, {"jquery"})
        self.assertEqual(self.data().covered, ("jquery",))
        self.assertEqual(self.data(status="old").flaws, ())

    def test_a_gap_in_the_set_is_remembered(self):
        for reference, incomplete in ((self.data(), False), (self.data(status="old"), True), (self.data(status="missing"), True)):
            reference.lookup("jquery", "1.0")
            reference.lookup("wordpress", "1.0")
            self.assertEqual(reference.incomplete, incomplete)

    def test_versions(self):
        self.assertLess(version_key("1.9"), version_key("1.10"))
        self.assertEqual(version_key("1.2"), version_key("1.2.0"))
        self.assertLess(version_key("1.1.1"), version_key("1.1.1k"))
        for bad in ("", "latest", "1.2-beta", "1..2", "v1.2", "1.2.3.4.5", None, 1.2, "1.2\n"):
            self.assertIsNone(version_key(bad), bad)

    def test_flaws_are_validated(self):
        for bad in (("JQuery", "", "", "", "LOW", "EXAMPLE-1-1"), ("jquery", "x", "", "", "LOW", "EXAMPLE-1-1"),
                    ("jquery", "3", "2", "", "LOW", "EXAMPLE-1-1"), ("jquery", "", "", "", "URGENT", "EXAMPLE-1-1"), ("jquery", "", "", "", "LOW", "http://x")):
            with self.assertRaises(ValueError, msg=bad):
                KnownFlaw(*bad)


class ContextTests(unittest.TestCase):
    def test_1_3_0_construction_still_works(self):
        asset = AssetSnapshot("a", "DOMAIN", "example.com", True)
        context = CheckContext("o", asset, "simulated")
        self.assertEqual((context.now, context.reference.status), ("", "missing"))
        view = ViewContext(organisation_id="o", extension_id="e", view_key="V", placement="asset_tab", now="2026-01-01T00:00:00Z",
                           records=RecordSet([]), asset=asset)
        self.assertEqual((view.checks, view.assets, view.records_limited), ((), (), False))
        self.assertIsNone(view.check_status("X"))

    def test_check_state(self):
        early, late = "2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z"
        for status, state in ((CheckStatus("a", "X"), "never"), (CheckStatus("a", "X", module_on=False, last_attempt_at=late, last_success_at=late), "off"),
                              (CheckStatus("a", "X", last_attempt_at=late, last_success_at=early), "failed"),
                              (CheckStatus("a", "X", last_attempt_at=late, last_success_at=late), "ok")):
            self.assertEqual(status.state, state)
        same = dict(last_attempt_at=NOW_TEXT, last_success_at=NOW_TEXT)  # two runs in the same second
        self.assertEqual(CheckStatus("a", "MX", **same, last_failed=True).state, "failed")
        self.assertEqual(CheckStatus("a", "MX", **same, last_failed=False).state, "ok")
        with self.assertRaises(ValueError):
            CheckStatus("a", "X", last_attempt_at="yesterday")

    def test_a_simulated_and_a_live_record_are_never_compared(self):
        def record(at, value, simulated):
            return StoredRecord(kind="k", version=1, asset_id="a", observed_at=at, payload={"v": value}, simulated=simulated)

        old, live, live2 = record("2026-01-01T00:00:00Z", 1, True), record("2026-01-02T00:00:00Z", 2, False), record("2026-01-03T00:00:00Z", 3, False)
        found = dict((r.observed_at, len(diffs)) for r, diffs in changes([live2, live, old]))
        everything_new = len(changes([live])[0][1])
        self.assertEqual(found[live.observed_at], everything_new)
        self.assertEqual(found[live2.observed_at], 1)


class AdvancedExampleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.project = find_project(ADVANCED)
        cls.fixtures = [load_fixture(p) for p in cls.project.fixture_files()]

    def test_check_passes(self):
        report = run_checks(self.project)
        self.assertTrue(report.ok, report.to_json())
        self.assertEqual([w for s in report.sections for w in s.warnings if s.name == "fixtures"], [])

    def run_all(self, count=3, **options):
        report = run_project(self.project, self.fixtures[:count], now=NOW, **options)
        self.assertEqual(report.problems, [])
        return report

    def test_the_fixtures_open_and_resolve_findings(self):
        open_after = {f.id.split(".")[1] for f in self.run_all(2).findings if f.status == "open"}
        self.assertEqual(open_after, {"OUTDATED_SOFTWARE#jquery", "SUSPICIOUS_PAGE#hidden-frame", "SUSPICIOUS_PAGE#off-site-form",
                                      "EXPOSED_FILE#git_repository", "DMARC#dmarc"})
        # The last fixture's page timed out and its known-flaws set is old: what the page showed stays open.
        open_after = {f.id.split(".")[1] for f in self.run_all(3).findings if f.status == "open"}
        self.assertEqual(open_after, {"OUTDATED_SOFTWARE#jquery", "SUSPICIOUS_PAGE#hidden-frame", "SUSPICIOUS_PAGE#off-site-form"})

    def rows(self, report, view):
        data = next(v.data for v in report.views if v.view == view)
        return {r["cells"]["check"]: r["cells"]["state"] for b in data["blocks"] if b.get("title") == "Last checked" for r in b["rows"]}

    def test_views_tell_failed_from_switched_off(self):
        self.assertEqual(self.rows(self.run_all(), "OVERVIEW"), {"Website": "Last check failed", "Exposed files": "Checked", "Email": "Checked"})
        self.assertEqual(self.rows(self.run_all(disable=["EMAIL"]), "OVERVIEW")["Email"], "Switched off")

    def test_live_mode_gives_the_same_findings_from_net(self):
        simulated, live = self.run_all(), self.run_all(live=True)
        self.assertEqual([(f.id, f.status) for f in simulated.findings if "EXPOSED_FILE" not in f.id],
                         [(f.id, f.status) for f in live.findings])
        self.assertEqual({o.source for s in live.scenarios for c in s.checks for o in c.operations}, {"net"})
        texts = lambda report: json.dumps([v.data for v in report.views])  # noqa: E731
        self.assertIn("simulated", texts(simulated))
        self.assertNotIn("simulated", texts(live))

    def test_live_mode_refuses_the_kinds_safeclick_refuses(self):
        live = self.run_all(live=True)
        runs = {(c.check_type, c.status, c.outcome) for s in live.scenarios for c in s.checks if c.check_type == "EXPOSURE"}
        self.assertEqual(runs, {("EXPOSURE", "skipped", "live_kind_refused")})
        self.assertFalse([r for r in live.records if r.kind.startswith("exposed_")])

    def test_a_plan_over_a_cap_cancels_the_job(self):
        with mock.patch("safeclick_sdk.operations.MAX_EXPOSURE_OPERATIONS", 4):  # the example asks for all five items
            report = run_project(self.project, self.fixtures[:1], now=NOW)
        run = next(c for c in report.scenarios[0].checks if c.check_type == "EXPOSURE")
        self.assertEqual((run.status, run.outcome, run.operations), ("cancelled", "extension_policy_denied", []))
        self.assertIn("more than 4 WEB_EXPOSURE_CHECK", str(report.problems[0]))

    def test_a_live_run_refuses_a_fixture_answer_the_network_layer_never_gives(self):
        tmp = Path(tempfile.mkdtemp(prefix="sc-adv-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        data = json.loads((ADVANCED / "fixtures" / "a_healthy.json").read_text(encoding="utf-8"))
        for response in data["responses"]:
            if response["operation"]["kind"] == "WEB_PAGE_FACTS":
                response["data"]["html"] = "<title>x</title>"
        (tmp / "shape.json").write_text(json.dumps(data), encoding="utf-8")
        report = run_project(self.project, [load_fixture(tmp / "shape.json")], now=NOW, live=True)
        self.assertIn("documented shape", " ".join(str(p) for p in report.problems))

    def test_the_preview_shows_the_pages_in_order_with_navigation(self):
        from safeclick_sdk.devkit.preview import views_page

        html = views_page(self.run_all(), self.project.manifest, theme="light", )
        self.assertLess(html.index('id="page-OVERVIEW"'), html.index('id="page-WEBSITE"'))
        self.assertLess(html.index('id="page-WEBSITE"'), html.index('id="page-EMAIL"'))
        self.assertEqual(html.count('aria-current="page"'), 3)

    def test_an_exposure_answer_with_content_is_refused(self):
        tmp = Path(tempfile.mkdtemp(prefix="sc-adv-"))
        self.addCleanup(shutil.rmtree, tmp, True)
        path = tmp / "leak.json"
        data = json.loads((ADVANCED / "fixtures" / "a_healthy.json").read_text(encoding="utf-8"))
        for response in data["responses"]:
            if response["operation"]["kind"] == "WEB_EXPOSURE_CHECK":
                response["data"]["content"] = "PASSWORD=example"
        path.write_text(json.dumps(data), encoding="utf-8")
        report = run_project(self.project, [load_fixture(path)], now=NOW)
        self.assertFalse(report.ok)
        self.assertNotIn("exposed_git_repository", {r.kind for r in report.records})

NOW_TEXT = "2026-12-25T10:00:00Z"

if __name__ == "__main__":
    unittest.main()
