"""
The pretend SafeClick behind `safeclick-ext run` (standard library only): no database, no server, no network.

It runs an extension's checks, rules, storage and views the way SafeClick does, with SafeClick's limits, against
fixture files (see `project.load_fixture`). Each step mirrors SafeClick's code path:

  1. Only check types of modules that are on (a module's `default`, plus `--enable`), only for an asset type the
     manifest covers. Every check runs on a testing-authorisation basis, which needs a verified asset (a fixture with
     `"verified": false` ends the job `blocked`).
  2. `Check.plan()` in a bounded thread (1 s); at most 20 requests, each `OperationRequest`, each at most 2048 bytes as
     JSON; otherwise the job fails `extension_plan_rejected`.
  3. Each request: its kind must be one the manifest declares for the check type and its `target_host` must be the
     asset's host; since 1.4.0 it must also pass `operations.request_problem` (names below the host, page paths,
     exposure items) and the whole plan `operations.requests_problem` (caps). Otherwise the job is cancelled
     `extension_policy_denied` (nothing further runs).
  4. The response: from the fixture (default) or from the extension's own adapter run as SafeClick's simulated executor
     runs it (`--adapter`: the adapter file loaded on its own, `run(request, limits, None)`). Its result code must be
     one of ok, no_records, timeout, executor_rejected; timeout and executor_rejected carry `{}`; data must match the
     check type's `result_schema` and pass SafeClick's re-sanitising. Otherwise: `invalid_response`.
  5. `Check.parse()` in a bounded thread (1 s); observations (at most 64, unique keys, at most 8192 bytes each,
     sanitised) and storage records (declared kinds, at most 32, valid payloads). Any bad item refuses the lot
     (`invalid_response`).
  6. Observations and records are stored as SafeClick stores them: an unchanged observation or record payload only
     moves its "last seen" time; a changed one starts a new entry.
  7. Job outcome: completed (no failed operation), partially_completed (some), failed (all).
  8. Finding rules evaluate the CURRENT observations of their check type for the asset. A rule that raises or
     proposes something invalid (more than 20 findings, a severity SafeClick doesn't have, a category other than
     the one it declares) is skipped. Findings are opened, kept, resolved and reopened by dedupe key
     (`<extension>.<RULE>#<dedupe_key>`).
  9. Views render with the stored records of the kinds they `read` (newest first, at most 500; the newest record of
     every kind and asset always first in line) and must pass `view_problems()`.

Live mode (`run --live`, since 1.4.0): only check types that declare `"live": true` run, and not those of
`operations.LIVE_REFUSED_KINDS`, which SafeClick doesn't run live yet. The adapter gets `net`, whose one
callable answers with the fixture's response, which must have the documented shape (`safeclick_sdk.shapes`). Nothing
here opens a connection.

Unlike SafeClick, the pretend Core TELLS the developer why something was refused (exception text, schema problems).
Where SafeClick's behaviour depends on its server state (organisation settings, schedules, retries, accepted risks)
the pretend Core does the simplest thing and says so in the developer guide.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
import threading
import traceback
import uuid
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from types import MappingProxyType
from typing import Callable
from urllib.parse import urlsplit

from ..checks import AssetSnapshot, Check, CheckContext, CheckLimits, Observation
from ..manifest import Manifest
from ..operations import LIVE_REFUSED_KINDS, OperationRequest, request_problem, requests_problem
from ..reference import MAX_AGE_DAYS, ReferenceData, reference_for
from ..rules import FindingRule, ProposedFinding
from ..schema import validate_value
from ..shapes import RESULT_SHAPES
from ..status import AssetInfo, CheckStatus
from ..storage import MAX_RECORDS_PER_RUN, Record, RecordSet, StoredRecord, record_problems
from ..views import ViewContext, ViewProvider, view_problems
from ..vocabulary import SEVERITIES
from .livefake import RecordingNet
from .project import Fixture, Project, ProjectError, import_class

# SafeClick's limits (kept equal to SafeClick's by its own tests).
PLAN_SECONDS = CheckLimits().plan_seconds
PARSE_SECONDS = 1.0
VIEW_SECONDS = 1.0
RULE_SECONDS = 5.0  # SafeClick does not time rules; the pretend Core stops a runaway one so the developer sees it
MAX_OPERATIONS = 20  # min(SafeClick's per-job cap 200, 20)
MAX_REQUEST_BYTES = 2048
MAX_OBSERVATION_BYTES = 8192
MAX_RESULT_BYTES = 65536
MAX_PROPOSALS = 20
MAX_LOADED_RECORDS = 500
OPERATION_DEADLINE_SECONDS = 15
RESULT_CODES = frozenset({"ok", "no_records", "timeout", "executor_rejected"})
SUCCESS_CODES = frozenset({"ok", "no_records"})
TRANSIENT_CODES = frozenset({"timeout", "executor_timeout", "executor_failed"})
ADAPTER_MODULE = "_safeclick_extension_adapter"
HOST_ASSET_TYPES = frozenset({"DOMAIN", "SUBDOMAIN", "URL", "WEB_APPLICATION"})

_DATA_KEY = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_PRINTABLE = re.compile(r"^[\x20-\x7e]*$")
_MAX_DEPTH = 8
_MAX_TEXT = 2048
DEV_ORGANISATION = "00000000-0000-4000-8000-00000000d0c5"


def sanitised(value, depth: int = 0) -> bool:
    """SafeClick's re-sanitising of extension data (adapter results, observations, record payloads)."""
    if depth > _MAX_DEPTH:
        return False
    if value is None or isinstance(value, bool):
        return True
    if isinstance(value, int):
        return -(2**53) <= value <= 2**53
    if isinstance(value, float):
        return value == value and value not in (float("inf"), float("-inf"))
    if isinstance(value, str):
        return len(value) <= _MAX_TEXT and bool(_PRINTABLE.match(value))
    if isinstance(value, list):
        return all(sanitised(item, depth + 1) for item in value)
    if isinstance(value, dict):
        return all(isinstance(k, str) and _DATA_KEY.fullmatch(k) and sanitised(v, depth + 1) for k, v in value.items())
    return False


def _canonical(payload) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _stamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def host_for(asset_type: str, identifier: str) -> str:
    """The host SafeClick approves for a host-named asset ('' when the asset has none)."""
    if asset_type in ("DOMAIN", "SUBDOMAIN"):
        return identifier.strip().lower().rstrip(".")
    if asset_type in ("URL", "WEB_APPLICATION"):
        return (urlsplit(identifier).hostname or "").lower()
    return ""


class _CallFailed(Exception):
    def __init__(self, kind: str, detail: str):
        super().__init__(detail)
        self.kind = kind  # "timeout" | "error"
        self.detail = detail


def _bounded(call: Callable, seconds: float):
    """`call()` in a daemon thread for at most `seconds` (an overrunning thread is left behind, as in SafeClick)."""
    box: dict = {}

    def target():
        try:
            box["value"] = call()
        except BaseException as error:  # noqa: BLE001 — reported to the developer
            box["error"] = "".join(traceback.format_exception_only(type(error), error)).strip()
            box["trace"] = traceback.format_exc(limit=-3)

    thread = threading.Thread(target=target, name="safeclick-ext-call", daemon=True)
    thread.start()
    thread.join(seconds)
    if thread.is_alive():
        raise _CallFailed("timeout", f"took longer than {seconds:g} s")
    if "error" in box:
        raise _CallFailed("error", box["error"] + "\n" + box["trace"])
    return box.get("value")


# --------------------------------------------------------------------------------------------------------- results


@dataclass
class OperationResult:
    request: dict
    source: str  # "fixture" | "adapter"
    result_code: str
    observations: int = 0
    records: int = 0


@dataclass
class CheckRun:
    check_type: str
    status: str  # completed | partially_completed | failed | cancelled | blocked | skipped
    outcome: str
    operations: list[OperationResult] = field(default_factory=list)
    planned: int = 0


@dataclass
class FindingState:
    id: str
    rule: str
    asset_id: str
    title: str
    description: str
    severity: str
    category: str
    status: str  # open | resolved
    first_seen: str
    last_seen: str
    evidence: str = ""


@dataclass
class ViewRender:
    view: str
    placement: str
    asset_id: str | None
    data: dict | None
    problems: list[str] = field(default_factory=list)


@dataclass
class ScenarioRun:
    name: str
    at: str
    asset: AssetSnapshot | None
    checks: list[CheckRun] = field(default_factory=list)
    finding_changes: list[tuple[str, str]] = field(default_factory=list)  # (finding id, opened|reopened|resolved)


@dataclass
class Problem:
    where: str
    message: str

    def __str__(self) -> str:
        return f"{self.where}: {self.message}"


@dataclass
class RunReport:
    extension: str
    scenarios: list[ScenarioRun] = field(default_factory=list)
    findings: list[FindingState] = field(default_factory=list)
    views: list[ViewRender] = field(default_factory=list)
    records: list[StoredRecord] = field(default_factory=list)
    observations: dict = field(default_factory=dict)  # (asset id, check type) -> {key: data}
    problems: list[Problem] = field(default_factory=list)
    warnings: list[Problem] = field(default_factory=list)  # worth fixing, but SafeClick accepts it
    live: bool = False

    @property
    def ok(self) -> bool:
        return not self.problems

    def to_json(self) -> dict:
        def run_json(run: CheckRun) -> dict:
            return {"check_type": run.check_type, "status": run.status, "outcome": run.outcome, "planned": run.planned,
                    "operations": [vars(o) for o in run.operations]}

        extra = {"warnings": [str(w) for w in self.warnings]} if self.warnings else {}
        if self.live:
            extra["mode"] = "live"
        return extra | {
            "extension": self.extension,
            "ok": self.ok,
            "problems": [str(p) for p in self.problems],
            "scenarios": [{"name": s.name, "at": s.at, "asset": vars(s.asset) if s.asset else None,
                           "checks": [run_json(c) for c in s.checks],
                           "finding_changes": [list(c) for c in s.finding_changes]} for s in self.scenarios],
            "observations": [{"asset_id": a, "check_type": c, "current": data} for (a, c), data in sorted(self.observations.items())],
            "records": [{"kind": r.kind, "version": r.version, "asset_id": r.asset_id, "observed_at": r.observed_at,
                         "last_observed_at": r.last_observed_at, "seen_count": r.seen_count, "payload": _thaw(r.payload)}
                        for r in self.records],
            "findings": [vars(f) for f in self.findings],
            "views": [{"view": v.view, "placement": v.placement, "asset_id": v.asset_id, "problems": v.problems,
                       "data": v.data} for v in self.views],
        }


def _thaw(value):
    if isinstance(value, (dict, MappingProxyType)):
        return {k: _thaw(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_thaw(v) for v in value]
    return value


# ------------------------------------------------------------------------------------------------------ the engine


class PretendCore:
    """One pretend SafeClick organisation with the extension installed. Feed it scenarios in order with `run()`."""

    def __init__(self, project: Project, *, enable=(), use_adapter: bool = False, live: bool = False, disable=()):
        self.project = project
        self.manifest: Manifest = project.require_manifest()
        self.live = live
        self.mode = "live" if live else "simulated"
        self.use_adapter = use_adapter or live
        known = {m.key for m in self.manifest.modules}
        unknown = sorted((set(enable) | set(disable)) - known)
        if unknown:
            raise ProjectError(f"--{'enable' if unknown[0] in enable else 'disable'}: no module {unknown[0]!r} (modules: {sorted(known) or 'none'})")
        self.enabled = ({m.key for m in self.manifest.modules if m.default} | set(enable)) - set(disable)
        self.report = RunReport(self.manifest.id, live=live)
        self._status: dict[tuple[str, str], CheckStatus] = {}
        self._schedules: dict[str, str] = {}
        self._observations: dict[tuple[str, str], dict[str, dict]] = {}
        self._records: list[dict] = []
        self._findings: dict[tuple[str, str], FindingState] = {}
        self._assets: dict[tuple[str, str], AssetSnapshot] = {}
        self._adapters: dict[str, object] = {}

    # ---------------------------------------------------------------------------------------------------- helpers

    def problem(self, where: str, message: str) -> None:
        self.report.problems.append(Problem(where, message))

    def check_on(self, key: str) -> bool:
        module = self.manifest.module_of_check(key)
        return module is None or module.key in self.enabled

    def view_on(self, key: str) -> bool:
        module = self.manifest.module_of_view(key)
        return module is None or module.key in self.enabled

    def asset(self, fixture: Fixture) -> AssetSnapshot:
        key = (fixture.asset.asset_type, fixture.asset.identifier)
        found = self._assets.get(key)
        verified = fixture.asset.verified
        snapshot = AssetSnapshot(
            id=found.id if found else str(uuid.uuid5(uuid.NAMESPACE_URL, "safeclick-ext:" + "|".join(key))),
            asset_type=key[0], identifier=key[1], verified=verified,
        )
        self._assets[key] = snapshot
        return snapshot

    def _adapter(self, spec):
        """The adapter loaded on its own from its file, as SafeClick's executor loads it (no package __init__)."""
        if spec.adapter in self._adapters:
            return self._adapters[spec.adapter]
        package, _, rest = spec.adapter.partition(".")
        path = self.project.package_dir.joinpath(*rest.split(".")).with_suffix(".py")
        if package != self.project.package or not path.is_file() or path.is_symlink():
            raise ProjectError(f"adapter {spec.adapter!r}: no file {path.name} inside the package (an adapter is one module file)")
        module_spec = importlib.util.spec_from_file_location(ADAPTER_MODULE, str(path))
        module = importlib.util.module_from_spec(module_spec)
        previous = sys.modules.get(ADAPTER_MODULE)
        sys.modules[ADAPTER_MODULE] = module
        try:
            module_spec.loader.exec_module(module)
        except Exception as error:  # noqa: BLE001
            raise ProjectError(f"adapter {spec.adapter!r} fails to load on its own (as SafeClick's executor loads it, "
                               f"without its package): {type(error).__name__}: {error}") from None
        finally:
            if previous is None:
                sys.modules.pop(ADAPTER_MODULE, None)
            else:
                sys.modules[ADAPTER_MODULE] = previous
        if not callable(getattr(module, "run", None)):
            raise ProjectError(f"adapter {spec.adapter!r} has no run(request, limits, net=None) function")
        self._adapters[spec.adapter] = module
        return module

    # ------------------------------------------------------------------------------------------------- operations

    def _respond(self, spec, request: OperationRequest, fixture: Fixture, where: str) -> tuple[str, dict, str]:
        """(result code, data, source) as SafeClick's coordinator sees an executor's answer."""
        if self.use_adapter:
            module = self._adapter(spec)
            limits = {"deadline_seconds": max(0.5, OPERATION_DEADLINE_SECONDS - 0.5), "max_result_bytes": MAX_RESULT_BYTES}
            net = None
            if self.live:
                found = fixture.response_for(request)
                if found is None:
                    self.problem(where, f"no fixture response in {fixture.name}.json for {json.dumps(request.to_dict(), sort_keys=True)}")
                    return "executor_failed", {}, "net"
                bad = validate_value(RESULT_SHAPES[request.kind], dict(found.data)) if found.result_code in SUCCESS_CODES else []
                if bad:
                    self.problem(where, "SafeClick's network code answers in the documented shape; this fixture doesn't: " + "; ".join(bad[:5]))
                    return "executor_failed", {}, "net"
                net = RecordingNet(request.kind, {"result_code": found.result_code, "data": found.data})
            try:
                output = _bounded(lambda: module.run(json.loads(json.dumps(request.to_dict())), dict(limits), net.mapping() if net else None),
                                  OPERATION_DEADLINE_SECONDS)
                if net is not None and not net.calls:
                    raise _CallFailed("error", "ignored net and answered by itself; a live result must come from net")
            except _CallFailed as failure:
                code = "executor_timeout" if failure.kind == "timeout" else "executor_failed"
                self.problem(where, f"the adapter {failure.detail.strip()} ({code})")
                return code, {}, "adapter"
            if not isinstance(output, dict) or set(output) != {"result_code", "data"}:
                self.problem(where, "the adapter must return exactly {'result_code': str, 'data': dict} (executor_failed)")
                return "executor_failed", {}, "adapter"
            code, data = output["result_code"], output["data"]
            if not isinstance(code, str) or len(code) > 40 or not isinstance(data, dict):
                self.problem(where, "the adapter's result_code must be a string and data an object (executor_failed)")
                return "executor_failed", {}, "adapter"
            try:
                size = len(json.dumps(data, separators=(",", ":"), ensure_ascii=True, allow_nan=False))
            except (TypeError, ValueError):
                self.problem(where, "the adapter's data holds non-JSON values (executor_failed)")
                return "executor_failed", {}, "adapter"
            if size > MAX_RESULT_BYTES:
                self.problem(where, f"the adapter's data is {size} bytes, more than {MAX_RESULT_BYTES} (executor_failed)")
                return "executor_failed", {}, "adapter"
            source = "net" if self.live else "adapter"
        else:
            found = fixture.response_for(request)
            if found is None:
                self.problem(where, f"no fixture response in {fixture.name}.json for {json.dumps(request.to_dict(), sort_keys=True)}")
                return "executor_failed", {}, "fixture"
            code, data, source = found.result_code, json.loads(json.dumps(found.data)), "fixture"
        # validate_extension_response
        if code not in RESULT_CODES:
            self.problem(where, f"result code {code!r} is not one of {sorted(RESULT_CODES)} (invalid_response)")
            return "invalid_response", {}, source
        if code in ("timeout", "executor_rejected"):
            if data != {}:
                self.problem(where, f"a {code} result carries empty data {{}} (invalid_response)")
                return "invalid_response", {}, source
            return code, {}, source
        problems = validate_value(spec.result_schema, data)
        if problems:
            self.problem(where, "data doesn't match the check type's result_schema (invalid_response): " + "; ".join(problems[:5]))
            return "invalid_response", {}, source
        if not sanitised(data):
            self.problem(where, "data fails SafeClick's re-sanitising: printable ASCII text up to 2048 characters, keys of "
                                "letters, digits and _ . : - (1-64), at most 8 levels, integers within +/- 2**53 (invalid_response)")
            return "invalid_response", {}, source
        return code, data, source

    def _parse(self, check: Check, request, data: dict, context: CheckContext, where: str):
        """(observations, records) or None (the lot refused: invalid_response)."""
        frozen = MappingProxyType(json.loads(json.dumps(data)))
        try:
            output = _bounded(lambda: check.parse(request, frozen, context), PARSE_SECONDS)
        except _CallFailed as failure:
            self.problem(where, f"parse() {failure.detail.strip()} (invalid_response)")
            return None
        if not isinstance(output, (list, tuple)):
            self.problem(where, "parse() must return a list (invalid_response)")
            return None
        records = [item for item in output if isinstance(item, Record)]
        observations = [item for item in output if not isinstance(item, Record)]
        if len(observations) > context.limits.max_observations:
            self.problem(where, f"parse() returned {len(observations)} observations, more than {context.limits.max_observations} (invalid_response)")
            return None
        if len(records) > MAX_RECORDS_PER_RUN:
            self.problem(where, f"parse() returned {len(records)} records, more than {MAX_RECORDS_PER_RUN} (invalid_response)")
            return None
        for record in records:
            kind = self.manifest.storage_kind(record.kind)
            if kind is None:
                self.problem(where, f"record kind {record.kind!r} is not declared in the manifest's storage (invalid_response)")
                return None
            try:
                payload = json.loads(_canonical(dict(record.payload)))
            except (TypeError, ValueError):
                self.problem(where, f"record {record.kind!r}: the payload is not plain JSON (invalid_response)")
                return None
            problems = record_problems(kind, payload)
            if problems or not sanitised(payload):
                self.problem(where, f"record {record.kind!r} refused (invalid_response): " + "; ".join(problems[:5] or ["fails re-sanitising"]))
                return None
        keys = set()
        for observation in observations:
            if not isinstance(observation, Observation):
                self.problem(where, f"parse() returned a {type(observation).__name__}; only Observation and Record items (invalid_response)")
                return None
            if observation.key in keys:
                self.problem(where, f"observation key {observation.key!r} returned twice (invalid_response)")
                return None
            keys.add(observation.key)
            try:
                text = json.dumps(json.loads(json.dumps(dict(observation.data), allow_nan=False)), separators=(",", ":"), ensure_ascii=True)
            except (TypeError, ValueError):
                self.problem(where, f"observation {observation.key!r}: data is not plain JSON (invalid_response)")
                return None
            if len(text) > MAX_OBSERVATION_BYTES or not sanitised(json.loads(text)):
                self.problem(where, f"observation {observation.key!r}: larger than {MAX_OBSERVATION_BYTES} bytes or fails "
                                    "re-sanitising (invalid_response)")
                return None
        return observations, records

    def _store(self, asset: AssetSnapshot, check_type: str, observations, records, now: str, where: str) -> tuple[int, int]:
        current = self._observations.setdefault((asset.id, check_type), {})
        for observation in observations:
            data = json.loads(json.dumps(dict(observation.data)))
            row = current.get(observation.key)
            if row is not None and row["data"] == data and row["confidence"] == observation.confidence:
                row["last_seen"], row["count"] = now, row["count"] + 1
            else:
                current[observation.key] = {"data": data, "confidence": observation.confidence, "first_seen": now,
                                            "last_seen": now, "count": 1}
        for record in records:
            kind = self.manifest.storage_kind(record.kind)
            payload = json.loads(_canonical(dict(record.payload)))
            series = [r for r in self._records if (r["kind"], r["asset_id"], r["version"]) == (record.kind, asset.id, kind.version)]
            newest = max(series, key=lambda r: r["observed_at"]) if series else None
            if newest is not None and now <= newest["last_observed_at"]:
                if _canonical(newest["payload"]) != _canonical(payload):
                    warning = Problem(where, f"a second {record.kind!r} record for the same asset in one run: SafeClick keeps only the "
                                             "first. Put everything one run finds in one record, or use another kind")
                    if str(warning) not in {str(w) for w in self.report.warnings}:
                        self.report.warnings.append(warning)
                continue
            if newest is not None and _canonical(newest["payload"]) == _canonical(payload):
                newest["last_observed_at"], newest["seen_count"] = now, newest["seen_count"] + 1
            else:
                self._records.append({"kind": record.kind, "version": kind.version, "asset_id": asset.id, "payload": payload,
                                      "observed_at": now, "last_observed_at": now, "seen_count": 1})
        return len(observations), len(records)

    def _run_check(self, spec, asset: AssetSnapshot, fixture: Fixture, now: str) -> CheckRun:
        where = f"{fixture.name}: {spec.key}"
        if asset.asset_type not in self.manifest.asset_types:
            return CheckRun(spec.key, "skipped", "asset_type_not_covered")
        if self.live and not spec.live:
            return CheckRun(spec.key, "skipped", "extension_check_not_live")
        if self.live and set(spec.operations) <= LIVE_REFUSED_KINDS:
            return CheckRun(spec.key, "skipped", "live_kind_refused")
        host = host_for(asset.asset_type, asset.identifier)
        if not host:
            self.problem(where, f"the pretend Core runs checks on host-named assets only ({', '.join(sorted(HOST_ASSET_TYPES))})")
            return CheckRun(spec.key, "skipped", "no_host")
        if not asset.verified:
            return CheckRun(spec.key, "blocked", "asset_not_verified")
        check = import_class(spec.check, Check)()
        snapshot = AssetSnapshot(id=asset.id, asset_type=asset.asset_type, identifier=host, verified=asset.verified)
        context = CheckContext(organisation_id=DEV_ORGANISATION, asset=snapshot, mode=self.mode,
                               limits=CheckLimits(max_operations=MAX_OPERATIONS))
        try:
            requests = _bounded(lambda: check.plan(snapshot, context), PLAN_SECONDS)
        except _CallFailed as failure:
            self.problem(where, f"plan() {failure.detail.strip()} (extension_plan_rejected)")
            return CheckRun(spec.key, "failed", "extension_plan_rejected")
        if not isinstance(requests, (list, tuple)) or len(requests) > MAX_OPERATIONS:
            self.problem(where, f"plan() must return a list of at most {MAX_OPERATIONS} OperationRequest (extension_plan_rejected)")
            return CheckRun(spec.key, "failed", "extension_plan_rejected")
        for request in requests:
            if not isinstance(request, OperationRequest) or len(
                json.dumps(request.to_dict(), separators=(",", ":"), ensure_ascii=True)
            ) > MAX_REQUEST_BYTES:
                self.problem(where, f"plan() returned something other than an OperationRequest of at most {MAX_REQUEST_BYTES} "
                                    "bytes (extension_plan_rejected)")
                return CheckRun(spec.key, "failed", "extension_plan_rejected")
        run = CheckRun(spec.key, "completed", "completed", planned=len(requests))
        over = requests_problem(requests)
        if over:
            self.problem(where, f"{over} (extension_policy_denied: the job is cancelled)")
            run.status, run.outcome = "cancelled", "extension_policy_denied"
            return run
        succeeded = failed = 0
        for index, request in enumerate(requests):
            at = f"{where} operation {index + 1} ({request.kind})"
            if request.kind not in spec.operations or request.target_host != host:
                reason = (f"kind {request.kind} is not declared for {spec.key} {list(spec.operations)}"
                          if request.kind not in spec.operations else f"target_host {request.target_host!r} is not the asset's host {host!r}")
                self.problem(at, f"{reason} (extension_policy_denied: the job is cancelled)")
                run.status, run.outcome = "cancelled", "extension_policy_denied"
                return run
            refused = request_problem(request)
            if refused:
                self.problem(at, f"{refused} (extension_policy_denied: the job is cancelled)")
                run.status, run.outcome = "cancelled", "extension_policy_denied"
                return run
            code, data, source = self._respond(spec, request, fixture, at)
            result = OperationResult(request.to_dict(), source, code)
            if code in SUCCESS_CODES:
                parsed = self._parse(check, request, data, context, at)
                if parsed is None:
                    code = result.result_code = "invalid_response"
                else:
                    result.observations, result.records = self._store(asset, spec.key, parsed[0], parsed[1], now, at)
            run.operations.append(result)
            if code in SUCCESS_CODES:
                succeeded += 1
            else:
                failed += 1
        if failed and succeeded:
            run.status = run.outcome = "partially_completed"
        elif failed:
            run.status, run.outcome = "failed", "operations_failed"
        return run

    # ------------------------------------------------------------------------------------------------------ rules

    def _reference(self, fixture: Fixture, now: str) -> ReferenceData:
        """The known-flaws data of the manifest's declared products, from the fixture's set (none: missing)."""
        declared, found = self.manifest.reference_products, fixture.reference
        if found is None:
            return reference_for(declared, status="missing")
        published = datetime.strptime(now, "%Y-%m-%dT%H:%M:%SZ") - timedelta(days=found.age_days)
        return reference_for(declared, status="current" if found.age_days <= MAX_AGE_DAYS else "old", version=found.version,
                             published_at=_stamp(published), covered=found.products, flaws=found.flaws)

    def _evaluate(self, asset: AssetSnapshot, now: str, changes: list, fixture: Fixture) -> None:
        for spec in self.manifest.finding_rules:
            current = self._observations.get((asset.id, spec.check_type))
            if not current or not self.check_on(spec.check_type):
                continue
            where = f"rule {spec.key} on {asset.identifier}"
            evidence = tuple(Observation(key=k, data=v["data"], confidence=v["confidence"]) for k, v in sorted(current.items()))
            reference = self._reference(fixture, now)
            context = CheckContext(organisation_id=DEV_ORGANISATION, asset=asset, mode=self.mode, now=now, reference=reference)
            try:
                rule = import_class(spec.rule, FindingRule)()
                proposals = _bounded(lambda: rule.evaluate(evidence, context), RULE_SECONDS)
            except ProjectError as error:
                self.problem(where, f"{error} (the rule is skipped)")
                continue
            except _CallFailed as failure:
                self.problem(where, f"evaluate() {failure.detail.strip()} (the rule is skipped)")
                continue
            if not isinstance(proposals, (list, tuple)) or len(proposals) > MAX_PROPOSALS:
                self.problem(where, f"evaluate() must return a list of at most {MAX_PROPOSALS} ProposedFinding (the rule is skipped)")
                continue
            bad = next((p for p in proposals if not isinstance(p, ProposedFinding) or p.severity not in SEVERITIES
                        or p.category != spec.category), None)
            if bad is not None:
                detail = (f"severity {bad.severity!r} / category {bad.category!r}" if isinstance(bad, ProposedFinding)
                          else f"a {type(bad).__name__}")
                self.problem(where, f"evaluate() proposed {detail}; each must be a ProposedFinding with one of SafeClick's "
                                    f"severities and the rule's category {spec.category} (the rule is skipped)")
                continue
            rule_id = self.manifest.namespaced(spec.key)
            proposed = set()
            for proposal in proposals:
                finding_id = f"{rule_id}#{proposal.dedupe_key}"
                proposed.add(finding_id)
                found = self._findings.get((asset.id, finding_id))
                if found is None:
                    self._findings[(asset.id, finding_id)] = FindingState(
                        finding_id, rule_id, asset.id, proposal.title, proposal.description, proposal.severity,
                        proposal.category, "open", now, now, proposal.evidence_reference,
                    )
                    changes.append((finding_id, "opened"))
                else:
                    if found.status == "resolved":
                        changes.append((finding_id, "reopened"))
                    found.status, found.last_seen, found.title = "open", now, proposal.title
                    found.description, found.severity, found.evidence = proposal.description, proposal.severity, proposal.evidence_reference
            if reference.incomplete:  # not assessed is not "no flaws": nothing is resolved
                continue
            for (asset_id, finding_id), found in self._findings.items():
                if asset_id == asset.id and found.rule == rule_id and found.status == "open" and finding_id not in proposed:
                    found.status = "resolved"
                    changes.append((finding_id, "resolved"))

    # ------------------------------------------------------------------------------------------------------ views

    def select_records(self, kinds, asset_id: str | None) -> tuple[RecordSet, bool]:
        """(records, limited) as SafeClick loads them: the newest of every kind and asset first, then older history up to
        the limit. `limited` is True when even the newest ones didn't all fit."""
        rows = [r for r in self._records if r["kind"] in set(kinds) and (asset_id is None or r["asset_id"] == asset_id)]
        rows.sort(key=lambda r: r["observed_at"], reverse=True)
        newest, older, seen = [], [], set()
        for row in rows:
            series = (row["kind"], row["asset_id"])
            (older if series in seen else newest).append(row)
            seen.add(series)
        limited = len(newest) > MAX_LOADED_RECORDS
        rows = (newest + older)[:MAX_LOADED_RECORDS]
        return self._as_records(rows), limited

    def record_set(self, kinds, asset_id: str | None) -> RecordSet:
        return self.select_records(kinds, asset_id)[0]

    def _as_records(self, rows) -> RecordSet:
        return RecordSet(StoredRecord(kind=r["kind"], version=r["version"], asset_id=r["asset_id"], observed_at=r["observed_at"],
                                      payload=r["payload"], last_observed_at=r["last_observed_at"], seen_count=r["seen_count"],
                                      simulated=not self.live) for r in rows)

    def check_statuses(self, asset_id: str | None) -> tuple[CheckStatus, ...]:
        out = []
        for asset in self._assets.values():
            if (asset_id is not None and asset.id != asset_id) or asset.asset_type not in self.manifest.asset_types:
                continue
            for spec in self.manifest.check_types:
                found = self._status.get((asset.id, spec.key)) or CheckStatus(asset.id, spec.key, simulated=not self.live)
                on = self.check_on(spec.key)
                out.append(replace(found, module_on=on, schedule=self._schedules.get(asset.id, "off") if on else "off"))
        return tuple(out)

    def _note_status(self, asset: AssetSnapshot, run: CheckRun, now: str) -> None:
        if run.status == "skipped":
            return
        before = self._status.get((asset.id, run.check_type))
        success = now if run.status in ("completed", "partially_completed") else (before.last_success_at if before else "")
        self._status[(asset.id, run.check_type)] = CheckStatus(
            asset.id, run.check_type, last_attempt_at=now, last_success_at=success, last_result=run.outcome, simulated=not self.live,
            last_failed=run.status not in ("completed", "partially_completed"))

    def render_view(self, view, asset: AssetSnapshot | None, now: str) -> ViewRender:
        where = f"view {view.key}" + (f" on {asset.identifier}" if asset else "")
        out = ViewRender(view.key, view.placement, asset.id if asset else None, None)
        try:
            provider = import_class(view.provider, ViewProvider)()
        except ProjectError as error:
            out.problems = [str(error)]
            self.problem(where, str(error))
            return out
        records, limited = self.select_records(view.reads, asset.id if asset else None)
        infos = tuple(AssetInfo(a.id, a.identifier, a.asset_type) for a in self._assets.values() if a.asset_type in self.manifest.asset_types)
        context = ViewContext(organisation_id=DEV_ORGANISATION, extension_id=self.manifest.id, view_key=view.key,
                              placement=view.placement, now=now, records=records, asset=asset,
                              checks=self.check_statuses(asset.id if asset else None),
                              assets=infos if view.placement == "extension_page" else (), records_limited=limited,
                              simulated=not self.live)
        try:
            data = _bounded(lambda: provider.render(context), VIEW_SECONDS)
        except _CallFailed as failure:
            out.problems = [f"render() {failure.detail.strip()}"]
            self.problem(where, out.problems[0] + " (SafeClick shows 'view unavailable')")
            return out
        problems = view_problems(data)
        if problems:
            out.problems = problems
            self.problem(where, "invalid view data (SafeClick shows 'view unavailable'): " + "; ".join(problems[:5]))
            return out
        out.data = data
        return out

    def render_views(self, now: str) -> list[ViewRender]:
        renders = []
        for view in self.manifest.views:
            if not self.view_on(view.key):
                continue
            if view.placement == "asset_tab":
                allowed = view.asset_types or self.manifest.asset_types
                for asset in self._assets.values():
                    if asset.asset_type in allowed:
                        renders.append(self.render_view(view, asset, now))
            else:
                renders.append(self.render_view(view, None, now))
        return renders

    # -------------------------------------------------------------------------------------------------------- run

    def run(self, fixture: Fixture, now: str) -> ScenarioRun:
        asset = self.asset(fixture)
        scenario = ScenarioRun(fixture.name, now, asset)
        self._schedules[asset.id] = fixture.schedule
        by_key = {c.key: c for c in self.manifest.check_types}
        order = [k for k in self.manifest.run_order if k in by_key] or list(by_key)
        for key in order:
            if not self.check_on(key):
                scenario.checks.append(CheckRun(key, "skipped", "module_off"))
                continue
            try:
                scenario.checks.append(self._run_check(by_key[key], asset, fixture, now))
            except ProjectError as error:
                self.problem(f"{fixture.name}: {key}", str(error))
                scenario.checks.append(CheckRun(key, "failed", "invalid_target"))
            self._note_status(asset, scenario.checks[-1], now)
        self._evaluate(asset, now, scenario.finding_changes, fixture)
        self.report.scenarios.append(scenario)
        return scenario

    def finish(self, now: str) -> RunReport:
        self.report.views = self.render_views(now)
        self.report.findings = sorted(self._findings.values(), key=lambda f: (f.asset_id, f.id))
        self.report.records = list(self.record_set({r["kind"] for r in self._records}, None))
        self.report.observations = {key: {k: v["data"] for k, v in rows.items()} for key, rows in self._observations.items()}
        return self.report


def times(count: int, now: datetime | None = None, step: timedelta = timedelta(hours=1)) -> list[str]:
    """`count` timestamps one `step` apart, the last one `now` (UTC, whole seconds)."""
    end = (now or datetime.now(timezone.utc)).replace(microsecond=0)
    return [_stamp(end - step * (count - 1 - i)) for i in range(count)]


def run_project(project: Project, fixtures: list[Fixture], *, enable=(), use_adapter: bool = False,
                now: datetime | None = None, live: bool = False, disable=()) -> RunReport:
    """Run `fixtures` in order (one hour apart, the last at `now`) through a fresh pretend Core."""
    from .project import imported

    with imported(project):
        core = PretendCore(project, enable=enable, use_adapter=use_adapter, live=live, disable=disable)
        stamps = times(len(fixtures), now)
        for fixture, stamp in zip(fixtures, stamps):
            core.run(fixture, stamp)
        return core.finish(stamps[-1] if stamps else _stamp(now or datetime.now(timezone.utc)))
