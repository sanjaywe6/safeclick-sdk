"""The dev kit's pretend SafeClick (`safeclick-ext run`): SafeClick's limits and validation, step by step."""

import json

from safeclick_sdk.devkit import pretend

from .devkit_support import MX_OPERATION, ProjectCase


class TemplateTests(ProjectCase):
    def test_the_template_runs_cleanly_with_fixtures_and_with_its_adapter(self):
        for use_adapter in (False, True):
            report = self.run_pretend("healthy", "no_mail", use_adapter=use_adapter)
            self.assertEqual(report.problems, [], self.problems(report))
            self.assertEqual([c.status for s in report.scenarios for c in s.checks], ["completed", "completed"])

    def test_findings_open_resolve_and_reopen_by_dedupe_key(self):
        report = self.run_pretend("no_mail", "healthy", "no_mail")
        changes = [change for scenario in report.scenarios for change in scenario.finding_changes]
        fid = "mail_servers.NO_MAIL_SERVERS#no-mx"
        self.assertEqual(changes, [(fid, "opened"), (fid, "resolved"), (fid, "reopened")])
        self.assertEqual([(f.id, f.status, f.severity, f.category) for f in report.findings], [(fid, "open", "LOW", "DNS")])

    def test_storage_keeps_history_only_on_change(self):
        report = self.run_pretend("healthy", "healthy", "no_mail")
        self.assertEqual([(r.payload["status"], r.seen_count) for r in report.records], [("no_records", 1), ("present", 2)])
        healthy = report.records[1]
        self.assertLess(healthy.observed_at, healthy.last_observed_at)

    def test_the_view_reads_the_stored_records(self):
        report = self.run_pretend("healthy")
        (view,) = report.views
        self.assertEqual((view.view, view.placement, view.problems), ("MAIL_SERVERS", "asset_tab", []))
        self.assertEqual(view.data["blocks"][0]["cards"][0]["value"], "2")

    def test_json_output_is_serialisable(self):
        json.dumps(self.run_pretend("healthy", "no_mail").to_json())


class PlanLimitTests(ProjectCase):
    def test_more_than_twenty_operations_reject_the_plan(self):
        self.checks_py(plan_body='return [OperationRequest(kind="DNS_QUERY", target_host=target.identifier, params={"n": i}) for i in range(21)]')
        report = self.run_pretend("healthy")
        self.assertEqual(report.scenarios[0].checks[0].outcome, "extension_plan_rejected")
        self.assertIn("at most 20", self.problems(report))

    def test_twenty_operations_are_allowed(self):
        self.checks_py(plan_body='return [OperationRequest(kind="DNS_QUERY", target_host=target.identifier, params={"record_type": "MX", "n": i}) for i in range(20)]')
        report = self.run_pretend("healthy")
        self.assertEqual(report.scenarios[0].checks[0].planned, 20)  # planned, then each lacks a fixture

    def test_a_slow_plan_is_rejected(self):
        self.checks_py(plan_body="time.sleep(1.5); return []")
        report = self.run_pretend("healthy")
        self.assertEqual(report.scenarios[0].checks[0].outcome, "extension_plan_rejected")
        self.assertIn("took longer than 1 s", self.problems(report))

    def test_a_plan_that_raises_or_returns_other_things_is_rejected(self):
        for body in ('raise RuntimeError("boom")', 'return ["not a request"]', "return None"):
            with self.subTest(body=body):
                self.checks_py(plan_body=body)
                report = self.run_pretend("healthy")
                self.assertEqual(report.scenarios[0].checks[0].outcome, "extension_plan_rejected")

    def test_an_oversized_request_is_rejected(self):
        self.checks_py(plan_body='return [OperationRequest(kind="DNS_QUERY", target_host=target.identifier, params={f"p{i}": "x" * 255 for i in range(9)})]')
        report = self.run_pretend("healthy")
        self.assertEqual(report.scenarios[0].checks[0].outcome, "extension_plan_rejected")


class PolicyTests(ProjectCase):
    def test_an_undeclared_operation_kind_cancels_the_job(self):
        self.checks_py(plan_body='return [OperationRequest(kind="WHOIS_QUERY", target_host=target.identifier)]')
        report = self.run_pretend("healthy")
        run = report.scenarios[0].checks[0]
        self.assertEqual((run.status, run.outcome, run.operations), ("cancelled", "extension_policy_denied", []))
        self.assertIn("not declared", self.problems(report))

    def test_another_host_cancels_the_job(self):
        self.checks_py(plan_body='return [OperationRequest(kind="DNS_QUERY", target_host="other.example", params={"record_type": "MX"})]')
        report = self.run_pretend("healthy")
        self.assertEqual(report.scenarios[0].checks[0].outcome, "extension_policy_denied")

    def test_a_subdomain_of_the_asset_is_another_host_too(self):
        self.checks_py(plan_body='return [OperationRequest(kind="DNS_QUERY", target_host="mail." + target.identifier, params={"record_type": "MX"})]')
        self.assertEqual(self.run_pretend("healthy").scenarios[0].checks[0].outcome, "extension_policy_denied")

    def test_an_unverified_asset_blocks_the_job(self):
        self.fixture("unverified", [self.mx_response()], verified=False)
        run = self.run_pretend("unverified").scenarios[0].checks[0]
        self.assertEqual((run.status, run.outcome), ("blocked", "asset_not_verified"))

    def test_an_asset_type_the_extension_does_not_cover_is_skipped(self):
        self.fixture("url", [], asset_type="URL", identifier="https://example.com/")
        self.assertEqual(self.run_pretend("url").scenarios[0].checks[0].outcome, "asset_type_not_covered")

    def test_a_module_that_is_off_skips_its_checks_and_views_until_enabled(self):
        data = self.manifest()
        data["modules"][0]["default"] = False
        self.set_manifest(data)
        report = self.run_pretend("healthy")
        self.assertEqual(report.scenarios[0].checks[0].outcome, "module_off")
        self.assertEqual(report.views, [])
        report = self.run_pretend("healthy", enable=["MAIL_SERVERS"])
        self.assertEqual(report.scenarios[0].checks[0].status, "completed")
        self.assertEqual(len(report.views), 1)


class ResponseTests(ProjectCase):
    def outcome(self, response):
        self.fixture("case", [response])
        report = self.run_pretend("case")
        return report.scenarios[0].checks[0].operations[0].result_code, self.problems(report)

    def test_a_missing_fixture_response_is_reported(self):
        self.fixture("case", [])
        report = self.run_pretend("case")
        self.assertEqual(report.scenarios[0].checks[0].operations[0].result_code, "executor_failed")
        self.assertIn("no fixture response", self.problems(report))

    def test_only_safeclicks_result_codes_are_accepted(self):
        self.assertEqual(self.outcome(self.mx_response(code="weird"))[0], "invalid_response")
        self.assertEqual(self.outcome(self.mx_response(code="no_records"))[0], "no_records")

    def test_timeout_and_executor_rejected_carry_empty_data(self):
        self.assertEqual(self.outcome(self.mx_response(code="timeout"))[0], "invalid_response")
        self.assertEqual(self.outcome({"operation": dict(MX_OPERATION), "result_code": "timeout", "data": {}})[0], "timeout")
        self.assertEqual(self.outcome({"operation": dict(MX_OPERATION), "result_code": "executor_rejected", "data": {}})[0], "executor_rejected")

    def test_data_must_match_the_result_schema(self):
        code, problems = self.outcome(self.mx_response(status="maybe"))
        self.assertEqual(code, "invalid_response")
        self.assertIn("result_schema", problems)
        self.assertEqual(self.outcome(self.mx_response(extra="x"))[0], "invalid_response")  # additionalProperties false

    def test_data_must_pass_safeclicks_re_sanitising(self):
        code, problems = self.outcome(self.mx_response(records=["10 m\u00e4il.example.com"]))
        self.assertEqual(code, "invalid_response")
        self.assertIn("re-sanitising", problems)

    def test_the_job_outcome_counts_failed_operations(self):
        self.checks_py(plan_body=('return [OperationRequest(kind="DNS_QUERY", target_host=target.identifier, params={"record_type": "MX"}), '
                                  'OperationRequest(kind="DNS_QUERY", target_host=target.identifier, params={"record_type": "MX", "n": 2})]'))
        second = dict(MX_OPERATION, params={"record_type": "MX", "n": 2})
        self.fixture("mixed", [self.mx_response(), {"operation": second, "result_code": "timeout", "data": {}}])
        self.fixture("all_failed", [{"operation": dict(MX_OPERATION), "result_code": "timeout", "data": {}},
                                    {"operation": second, "result_code": "timeout", "data": {}}])
        self.assertEqual(self.run_pretend("mixed").scenarios[0].checks[0].status, "partially_completed")
        run = self.run_pretend("all_failed").scenarios[0].checks[0]
        self.assertEqual((run.status, run.outcome), ("failed", "operations_failed"))


class SanitisingTests(ProjectCase):
    def test_sanitised_mirrors_safeclick(self):
        self.assertTrue(pretend.sanitised({"a": [1, 2.5, None, True, "text ~"], "b:c.d-e_f": {"x": 2**53}}))
        deep = "x"
        for _ in range(9):
            deep = [deep]
        for bad in ({"a": float("nan")}, {"a": float("inf")}, {"a": 2**53 + 1}, {"bad key": 1}, {"a": "a\nb"},
                    {"a": "x" * 2049}, {"k" * 65: 1}, {"a": b"bytes"}, deep, {"a": (1, 2)}):
            with self.subTest(bad=repr(bad)[:40]):
                self.assertFalse(pretend.sanitised(bad))
        self.assertTrue(pretend.sanitised("x" * 2048))
        # SafeClick's text check is re.match with "$", which also accepts ONE trailing newline; mirrored as it is.
        self.assertTrue(pretend.sanitised("text\n"))


class ParseTests(ProjectCase):
    def parse_outcome(self, body):
        self.checks_py(parse_body=body)
        report = self.run_pretend("healthy")
        return report.scenarios[0].checks[0].operations[0].result_code, self.problems(report)

    def test_too_many_observations_refuse_the_lot(self):
        code, problems = self.parse_outcome('return [Observation(key=f"k{i}") for i in range(65)]')
        self.assertEqual(code, "invalid_response")
        self.assertIn("more than 64", problems)
        self.assertEqual(self.parse_outcome('return [Observation(key=f"k{i}") for i in range(64)]')[0], "ok")

    def test_duplicate_keys_large_observations_and_other_items_are_refused(self):
        for body in ('return [Observation(key="a"), Observation(key="a")]',
                     'return [Observation(key="a", data={"x": "y" * 2000, "z": ["y" * 2000] * 4})]',
                     'return ["text"]', 'return {"not": "a list"}', 'raise ValueError("bad")', "time.sleep(1.5); return []"):
            with self.subTest(body=body):
                self.assertEqual(self.parse_outcome(body)[0], "invalid_response")

    def test_records_must_be_declared_valid_and_few(self):
        ok = 'return [Record(kind="mail_servers", payload={"status": "present", "servers": []})]'
        self.assertEqual(self.parse_outcome(ok)[0], "ok")
        for body in ('return [Record(kind="undeclared", payload={})]',
                     'return [Record(kind="mail_servers", payload={"status": "present"})]',
                     'return [Record(kind="mail_servers", payload={"status": "present", "servers": []})] * 33'):
            with self.subTest(body=body):
                self.assertEqual(self.parse_outcome(body)[0], "invalid_response")

    def test_an_unchanged_observation_only_moves_its_last_seen(self):
        report = self.run_pretend("healthy", "healthy")
        ((_, current),) = report.observations.items()
        self.assertEqual(list(current), ["mail:mx"])


class RuleTests(ProjectCase):
    def rule(self, body):
        self.write("src/mail_servers/rules.py", (
            "from safeclick_sdk import FindingRule, ProposedFinding\n\n\nclass NoMailServersRule(FindingRule):\n"
            f"    def evaluate(self, evidence, context):\n        {body}\n"
        ))
        report = self.run_pretend("no_mail")
        return report, self.problems(report)

    def proposal(self, severity="LOW", category="DNS", key="k"):
        return f'ProposedFinding(title="T", description="D", severity="{severity}", category="{category}", dedupe_key="{key}")'

    def test_a_valid_rule_opens_its_findings(self):
        report, problems = self.rule(f"return [{self.proposal()}]")
        self.assertEqual((problems, [f.id for f in report.findings]), ("", ["mail_servers.NO_MAIL_SERVERS#k"]))

    def test_invalid_proposals_skip_the_rule(self):
        for body in (f"return [{self.proposal(severity='SEVERE')}]", f"return [{self.proposal(category='OTHER')}]",
                     f"return [{self.proposal()}] * 21", 'return ["x"]', "return None", 'raise KeyError("x")'):
            with self.subTest(body=body[:40]):
                report, problems = self.rule(body)
                self.assertEqual(report.findings, [])
                self.assertIn("skipped", problems)

    def test_twenty_proposals_are_allowed(self):
        body = "return [" + ", ".join(self.proposal(key=f"k{i}") for i in range(20)) + "]"
        report, problems = self.rule(body)
        self.assertEqual((problems, len(report.findings)), ("", 20))


class ViewTests(ProjectCase):
    def view(self, body):
        self.write("src/mail_servers/views.py", (
            "import time\n\nfrom safeclick_sdk import ViewProvider\n\n\nclass MailServersView(ViewProvider):\n"
            f"    def render(self, context):\n        {body}\n"
        ))
        report = self.run_pretend("healthy")
        return report.views[0], self.problems(report)

    def test_invalid_view_data_is_unavailable(self):
        for body in ('return {"schema_version": 1, "blocks": [{"type": "notice", "tone": "info", "text": "<b>x</b>"}]}',
                     'return {"schema_version": 2, "blocks": []}', 'raise RuntimeError("x")', "time.sleep(1.5); return {}"):
            with self.subTest(body=body[:50]):
                view, problems = self.view(body)
                self.assertIsNone(view.data)
                self.assertIn("view MAIL_SERVERS", problems)

    def test_valid_view_data_renders(self):
        view, problems = self.view('return {"schema_version": 1, "blocks": [{"type": "notice", "tone": "info", "text": "1 < 2 & 3"}]}')
        self.assertEqual((problems, view.data["blocks"][0]["text"]), ("", "1 < 2 & 3"))


class AdapterTests(ProjectCase):
    def adapter(self, source):
        self.write("src/mail_servers/adapter.py", source)
        report = self.run_pretend("healthy", use_adapter=True)
        return report, self.problems(report)

    def test_the_adapter_is_loaded_without_its_package(self):
        report, problems = self.adapter("from . import checks\n\ndef run(request, limits, net=None):\n    return {}\n")
        self.assertIn("fails to load on its own", problems)

    def test_the_adapter_is_called_with_safeclicks_limits_and_no_net(self):
        report, problems = self.adapter(
            "def run(request, limits, net=None):\n"
            "    assert net is None and limits == {'deadline_seconds': 14.5, 'max_result_bytes': 65536}\n"
            "    return {'result_code': 'no_records', 'data': {'name': request['target_host'], 'type': 'MX', 'status': 'no_records', 'records': []}}\n"
        )
        self.assertEqual(problems, "")
        self.assertEqual(report.scenarios[0].checks[0].operations[0].result_code, "no_records")

    def test_a_bad_adapter_answer_is_an_executor_failure(self):
        for body in ("return {'result_code': 'ok'}", "return {'result_code': 1, 'data': {}}",
                     "return {'result_code': 'ok', 'data': {'x': 'y' * 70000}}", "raise RuntimeError('boom')",
                     "return {'result_code': 'ok', 'data': {'x': float('nan')}}"):
            with self.subTest(body=body[:40]):
                report, problems = self.adapter(f"def run(request, limits, net=None):\n    {body}\n")
                self.assertEqual(report.scenarios[0].checks[0].operations[0].result_code, "executor_failed")
