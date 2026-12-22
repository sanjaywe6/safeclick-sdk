"""Shared helpers for the dev kit tests: a fresh extension project from the template, in a temporary folder."""

import json
import shutil
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from safeclick_sdk.devkit.pretend import run_project
from safeclick_sdk.devkit.project import find_project, load_fixture
from safeclick_sdk.devkit.scaffold import create

NOW = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)
MX_OPERATION = {"kind": "DNS_QUERY", "target_host": "example.com", "port": None, "path": None, "params": {"record_type": "MX"}}


class ProjectCase(unittest.TestCase):
    """Each test gets its own copy of the template project (`self.root`, package folder `self.pkg`)."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="sc-devkit-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = create(self.tmp / "mail-servers", "mail-servers", publisher="Example Ltd")
        self.pkg = self.root / "src" / "mail_servers"

    # ---- editing the project

    def edit(self, relative: str, old: str, new: str) -> None:
        path = self.root / relative
        text = path.read_text(encoding="utf-8")
        self.assertEqual(text.count(old), 1, f"{old!r} must occur once in {relative}")
        path.write_text(text.replace(old, new), encoding="utf-8", newline="\n")

    def write(self, relative: str, text: str) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        return path

    def manifest(self) -> dict:
        return json.loads((self.pkg / "safeclick.json").read_text(encoding="utf-8"))

    def set_manifest(self, data: dict) -> None:
        (self.pkg / "safeclick.json").write_text(json.dumps(data, indent=2), encoding="utf-8", newline="\n")

    def checks_py(self, plan_body: str = None, parse_body: str = None) -> None:
        """Replace the check with one whose plan/parse bodies are given (indented 8 spaces)."""
        plan_body = plan_body or 'return [OperationRequest(kind="DNS_QUERY", target_host=target.identifier, params={"record_type": "MX"})]'
        parse_body = parse_body or 'return [Observation(key="mail:mx", data={"status": validated_result["status"], "servers": []})]'
        self.write("src/mail_servers/checks.py", (
            "import time\n\nfrom safeclick_sdk import Check, Observation, OperationRequest, Record\n\n\n"
            "class MailServersCheck(Check):\n"
            f"    def plan(self, target, context):\n        {plan_body}\n\n"
            f"    def parse(self, request, validated_result, context):\n        {parse_body}\n"
        ))

    def fixture(self, name: str, responses: list, *, verified: bool = True, asset_type: str = "DOMAIN",
                identifier: str = "example.com") -> None:
        self.write(f"fixtures/{name}.json", json.dumps({
            "format": "safeclick-fixtures/1",
            "asset": {"asset_type": asset_type, "identifier": identifier, "verified": verified},
            "responses": responses,
        }))

    def mx_response(self, records=("10 mx1.example.com",), status="present", code="ok", **overrides):
        data = {"name": "example.com", "type": "MX", "status": status, "records": list(records)}
        data.update(overrides)
        return {"operation": dict(MX_OPERATION), "result_code": code, "data": data}

    # ---- running

    def run_pretend(self, *names, use_adapter=False, enable=()):
        project = find_project(self.root)
        fixtures = [load_fixture(self.root / "fixtures" / f"{n}.json") for n in names]
        return run_project(project, fixtures, use_adapter=use_adapter, enable=enable, now=NOW)

    def problems(self, report) -> str:
        return "\n".join(str(p) for p in report.problems)
