"""
Extension manifests: `safeclick.json` in an extension package (standard library only).

`load_manifest(source, vocabulary)` parses and validates a manifest and returns a frozen `Manifest`, or raises
`ManifestError` whose `path` points at the problem (e.g. `check_types[0].operations[1]`). The values SafeClick accepts
(asset types, finding categories, severities, marketplace categories, icons) are this SDK's public constants
(`safeclick_sdk.vocabulary.CORE_VOCABULARY`, the default). Validation is strict: unknown keys, wrong types, out-of-range
sizes and duplicate JSON keys are errors.

SafeClick namespaces an extension's check-type and finding-rule keys as `<id>.<KEY>` (`Manifest.namespaced`).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path


from .operations import OPERATION_KINDS
from .schema import SchemaError, validate_schema
from .version import parse_range, parse_version

MAX_MANIFEST_BYTES = 65536
ID_PATTERN = re.compile(r"^[a-z][a-z0-9_]{2,40}$")
KEY_PATTERN = re.compile(r"^[A-Z][A-Z0-9_]{1,39}$")  # upper snake case
MODULE_PATTERN = re.compile(r"^[a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)+$")
CLASS_PATTERN = re.compile(r"^[a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)+:[A-Za-z_][A-Za-z0-9_]*$")
COMMAND_PATTERN = re.compile(r"^[a-z][a-z0-9_]{2,60}$")
NAV_PATH_SEGMENT = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}$")

VERIFICATION = frozenset({"NONE", "VERIFIED"})
# Which plans may install the extension: "free" on every plan; "premium" needs a paid plan. Required in every manifest.
TIERS = frozenset({"free", "premium"})
AUTHORISATION = frozenset({"TESTING_AUTHORISATION", "PUBLIC_AUDIT"})
ASSESSMENT_CLASSES = frozenset({"PUBLIC_PASSIVE", "VERIFIED_NON_INTRUSIVE"})
SLOTS = frozenset({"asset.detail.panel", "finding.detail.source", "overview.card"})
MIN_INTERVAL_MINUTES, MAX_INTERVAL_MINUTES = 5, 10080  # five minutes .. one week

_TOP_KEYS = {
    "id", "name", "version", "sdk", "summary", "description", "publisher", "category", "icon", "asset_types",
    "tier", "verification", "authorisation", "check_types", "uses_core_checks", "run_order", "finding_rules", "scheduled_jobs",
    "ui", "signature",
}
# No dependencies between extensions: shared logic belongs in the SDK and network operations in SafeClick. Any of these keys is refused with its own message (any other unknown key is "unknown key").
DEPENDENCY_KEYS = frozenset({"depends_on", "dependencies", "requires", "extensions", "peer_dependencies"})
_REQUIRED_TOP = _TOP_KEYS - {"summary", "check_types", "uses_core_checks", "run_order", "finding_rules", "scheduled_jobs", "ui", "signature"}


class ManifestError(ValueError):
    """A manifest problem. `path` locates it (`$` is the whole document)."""

    def __init__(self, path: str, message: str):
        super().__init__(f"{path}: {message}")
        self.path = path
        self.message = message


@dataclass(frozen=True)
class CoreVocabulary:
    """The SafeClick values a manifest may use (the SDK's own constants are `vocabulary.CORE_VOCABULARY`)."""

    asset_types: frozenset[str]
    core_check_types: frozenset[str] = frozenset()
    finding_categories: frozenset[str] = frozenset()
    severities: frozenset[str] = frozenset()
    categories: frozenset[str] = frozenset()  # marketplace categories
    icons: frozenset[str] = frozenset()


@dataclass(frozen=True)
class CheckTypeSpec:
    key: str
    name: str
    assessment_class: str
    operations: tuple[str, ...]
    adapter: str  # module path of the executor adapter
    check: str  # "package.module:ClassName" implementing safeclick_sdk.checks.Check
    result_schema: dict


@dataclass(frozen=True)
class FindingRuleSpec:
    key: str
    check_type: str  # the extension's own check type whose evidence it evaluates (un-namespaced key)
    category: str
    default_severity: str
    rule: str  # "package.module:ClassName" implementing safeclick_sdk.rules.FindingRule


@dataclass(frozen=True)
class ScheduledJob:
    command: str
    interval_minutes: int


@dataclass(frozen=True)
class NavSpec:
    path: str
    icon: str


@dataclass(frozen=True)
class UiSpec:
    nav: NavSpec | None
    slots: tuple[str, ...]


@dataclass(frozen=True)
class Signature:
    key_id: str
    value: str


@dataclass(frozen=True)
class Manifest:
    id: str
    name: str
    version: str
    sdk: str
    description: str
    publisher: str
    category: str
    icon: str
    asset_types: tuple[str, ...]
    verification: str
    authorisation: tuple[str, ...]
    tier: str  # "free" or "premium" (TIERS)
    check_types: tuple[CheckTypeSpec, ...] = ()
    uses_core_checks: tuple[str, ...] = ()
    run_order: tuple[str, ...] = ()
    finding_rules: tuple[FindingRuleSpec, ...] = ()
    scheduled_jobs: tuple[ScheduledJob, ...] = ()
    ui: UiSpec = UiSpec(nav=None, slots=())
    summary: str = ""
    signature: Signature | None = None

    def namespaced(self, key: str) -> str:
        """Core's name for one of this extension's check-type or finding-rule keys: `<id>.<KEY>`."""
        return f"{self.id}.{key}"

    @property
    def check_type_keys(self) -> tuple[str, ...]:
        return tuple(self.namespaced(c.key) for c in self.check_types)

    @property
    def rule_keys(self) -> tuple[str, ...]:
        return tuple(self.namespaced(r.key) for r in self.finding_rules)


# ------------------------------------------------------------------------------------------------------------ parsing


def _reject_duplicates(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise ManifestError("$", f"duplicate key {key!r}")
        seen[key] = value
    return seen


def _read(source) -> dict:
    if isinstance(source, dict):
        return source
    if not isinstance(source, (str, Path)):
        raise ManifestError("$", "a manifest is a path or a dict")
    path = Path(source)
    try:
        raw = path.read_bytes()
    except OSError:
        raise ManifestError("$", "the manifest file can't be read") from None
    if len(raw) > MAX_MANIFEST_BYTES:
        raise ManifestError("$", f"larger than {MAX_MANIFEST_BYTES} bytes")
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicates)
    except ManifestError:
        raise
    except (UnicodeDecodeError, ValueError) as error:
        raise ManifestError("$", f"not valid JSON ({type(error).__name__})") from None
    if not isinstance(data, dict):
        raise ManifestError("$", "the manifest is a JSON object")
    return data


def _text(data: dict, key: str, path: str, *, max_length: int, required: bool = True) -> str:
    if key not in data:
        if required:
            raise ManifestError(f"{path}{key}", "required")
        return ""
    value = data[key]
    if not isinstance(value, str) or not value.strip() or len(value) > max_length or value != value.strip():
        raise ManifestError(f"{path}{key}", f"a non-empty string of at most {max_length} characters, no surrounding spaces")
    return value


def _list(data: dict, key: str, path: str, *, max_items: int, required: bool = False, non_empty: bool = False) -> list:
    if key not in data:
        if required:
            raise ManifestError(f"{path}{key}", "required")
        return []
    value = data[key]
    if not isinstance(value, list) or len(value) > max_items:
        raise ManifestError(f"{path}{key}", f"a list of at most {max_items} items")
    if non_empty and not value:
        raise ManifestError(f"{path}{key}", "must not be empty")
    return value


def _choices(values: list, path: str, allowed: frozenset[str], what: str) -> tuple[str, ...]:
    seen = []
    for index, value in enumerate(values):
        if not isinstance(value, str) or value not in allowed:
            raise ManifestError(f"{path}[{index}]", f"unknown {what} {value!r}")
        if value in seen:
            raise ManifestError(f"{path}[{index}]", f"duplicate {what} {value!r}")
        seen.append(value)
    return tuple(seen)


def _object(value, path: str, keys: set[str], required: set[str]) -> dict:
    if not isinstance(value, dict):
        raise ManifestError(path, "an object")
    unknown = set(value) - keys
    if unknown:
        raise ManifestError(f"{path}.{sorted(unknown)[0]}", "unknown key")
    missing = required - set(value)
    if missing:
        raise ManifestError(f"{path}.{sorted(missing)[0]}", "required")
    return value


def _check_type(value, path: str) -> CheckTypeSpec:
    keys = {"key", "name", "assessment_class", "operations", "adapter", "check", "result_schema"}
    data = _object(value, path, keys, keys)
    key = data["key"]
    if not isinstance(key, str) or not KEY_PATTERN.fullmatch(key):
        raise ManifestError(f"{path}.key", "UPPER_SNAKE_CASE, 2-40 characters")
    name = _text(data, "name", f"{path}.", max_length=80)
    if data["assessment_class"] not in ASSESSMENT_CLASSES:
        raise ManifestError(f"{path}.assessment_class", f"one of {sorted(ASSESSMENT_CLASSES)}")
    operations = _choices(_list(data, "operations", f"{path}.", max_items=8, non_empty=True), f"{path}.operations", OPERATION_KINDS, "operation kind")
    for field_name, pattern, what in (("adapter", MODULE_PATTERN, "a module path"), ("check", CLASS_PATTERN, "'package.module:ClassName'")):
        if not isinstance(data[field_name], str) or len(data[field_name]) > 200 or not pattern.fullmatch(data[field_name]):
            raise ManifestError(f"{path}.{field_name}", what)
    try:
        validate_schema(data["result_schema"], f"{path}.result_schema")
    except SchemaError as error:
        raise ManifestError(error.path, error.message) from None
    return CheckTypeSpec(key, name, data["assessment_class"], operations, data["adapter"], data["check"], data["result_schema"])


def load_manifest(source, vocabulary: CoreVocabulary | None = None) -> Manifest:
    """Parse and validate a manifest (a path to `safeclick.json`, or the parsed dict) against `vocabulary` (default:
    the SDK's `CORE_VOCABULARY`). Raises ManifestError."""
    if vocabulary is None:
        from .vocabulary import CORE_VOCABULARY as vocabulary
    raw = _read(source)
    if isinstance(raw, dict):
        declared = sorted(DEPENDENCY_KEYS & set(raw))
        if declared:
            raise ManifestError(
                f"$.{declared[0]}",
                "extensions can't depend on other extensions: shared logic belongs in the SDK, network operations in Core",
            )
    data = _object(raw, "$", _TOP_KEYS, _REQUIRED_TOP)
    p = ""
    ext_id = data["id"]
    if not isinstance(ext_id, str) or not ID_PATTERN.fullmatch(ext_id):
        raise ManifestError("id", "lower-case letters, digits and underscores, 3-41 characters, starting with a letter")
    name = _text(data, "name", p, max_length=80)
    try:
        parse_version(data["version"])
    except ValueError:
        raise ManifestError("version", "MAJOR.MINOR.PATCH") from None
    try:
        parse_range(data["sdk"])
    except ValueError as error:
        raise ManifestError("sdk", str(error)) from None
    summary = _text(data, "summary", p, max_length=200, required=False)
    description = _text(data, "description", p, max_length=2000)
    publisher = _text(data, "publisher", p, max_length=80)
    if data["category"] not in vocabulary.categories:
        raise ManifestError("category", f"one of {sorted(vocabulary.categories)}")
    if data["icon"] not in vocabulary.icons:
        raise ManifestError("icon", f"one of {sorted(vocabulary.icons)}")
    asset_types = _choices(_list(data, "asset_types", p, max_items=20, required=True, non_empty=True), "asset_types", vocabulary.asset_types, "asset type")
    if data["verification"] not in VERIFICATION:
        raise ManifestError("verification", f"one of {sorted(VERIFICATION)}")
    if not isinstance(data["tier"], str) or data["tier"] not in TIERS:
        raise ManifestError("tier", f"one of {sorted(TIERS)}")
    authorisation = _choices(_list(data, "authorisation", p, max_items=2, required=True, non_empty=True), "authorisation", AUTHORISATION, "authorisation")

    check_types = tuple(_check_type(item, f"check_types[{i}]") for i, item in enumerate(_list(data, "check_types", p, max_items=20)))
    own_keys = [c.key for c in check_types]
    for index, key in enumerate(own_keys):
        if key in own_keys[:index]:
            raise ManifestError(f"check_types[{index}].key", f"duplicate check type {key!r}")
    uses_core = _choices(_list(data, "uses_core_checks", p, max_items=10), "uses_core_checks", vocabulary.core_check_types, "core check type")
    run_order = _list(data, "run_order", p, max_items=30)
    expected = set(own_keys) | set(uses_core)
    if expected or run_order:
        for index, key in enumerate(run_order):
            if not isinstance(key, str) or key not in expected:
                raise ManifestError(f"run_order[{index}]", f"{key!r} is not one of this extension's or its used core check types")
            if key in run_order[:index]:
                raise ManifestError(f"run_order[{index}]", f"duplicate {key!r}")
        if set(run_order) != expected:
            missing = sorted(expected - set(run_order))
            raise ManifestError("run_order", f"must list every own and used core check type exactly once; missing {missing}")

    rules = []
    rule_keys: list[str] = []
    for index, item in enumerate(_list(data, "finding_rules", p, max_items=50)):
        path = f"finding_rules[{index}]"
        keys = {"key", "check_type", "category", "default_severity", "rule"}
        rule = _object(item, path, keys, keys)
        if not isinstance(rule["key"], str) or not KEY_PATTERN.fullmatch(rule["key"]):
            raise ManifestError(f"{path}.key", "UPPER_SNAKE_CASE, 2-40 characters")
        if rule["key"] in rule_keys:
            raise ManifestError(f"{path}.key", f"duplicate finding rule {rule['key']!r}")
        rule_keys.append(rule["key"])
        if rule["check_type"] not in own_keys:
            raise ManifestError(f"{path}.check_type", "one of this extension's own check types")
        if rule["category"] not in vocabulary.finding_categories:
            raise ManifestError(f"{path}.category", f"one of {sorted(vocabulary.finding_categories)}")
        if rule["default_severity"] not in vocabulary.severities:
            raise ManifestError(f"{path}.default_severity", f"one of {sorted(vocabulary.severities)}")
        if not isinstance(rule["rule"], str) or len(rule["rule"]) > 200 or not CLASS_PATTERN.fullmatch(rule["rule"]):
            raise ManifestError(f"{path}.rule", "'package.module:ClassName'")
        rules.append(FindingRuleSpec(rule["key"], rule["check_type"], rule["category"], rule["default_severity"], rule["rule"]))

    jobs = []
    for index, item in enumerate(_list(data, "scheduled_jobs", p, max_items=10)):
        path = f"scheduled_jobs[{index}]"
        job = _object(item, path, {"command", "interval_minutes"}, {"command", "interval_minutes"})
        if not isinstance(job["command"], str) or not COMMAND_PATTERN.fullmatch(job["command"]):
            raise ManifestError(f"{path}.command", "a management command name (lower snake case)")
        if type(job["interval_minutes"]) is not int or not MIN_INTERVAL_MINUTES <= job["interval_minutes"] <= MAX_INTERVAL_MINUTES:
            raise ManifestError(f"{path}.interval_minutes", f"an integer from {MIN_INTERVAL_MINUTES} to {MAX_INTERVAL_MINUTES}")
        jobs.append(ScheduledJob(job["command"], job["interval_minutes"]))

    ui = UiSpec(nav=None, slots=())
    if "ui" in data:
        raw_ui = _object(data["ui"], "ui", {"nav", "slots"}, set())
        nav = None
        if "nav" in raw_ui:
            raw_nav = _object(raw_ui["nav"], "ui.nav", {"path", "icon"}, {"path", "icon"})
            base = f"/dashboard/ext/{ext_id}"
            nav_path = raw_nav["path"]
            rest = nav_path[len(base):] if isinstance(nav_path, str) and nav_path.startswith(base) else None
            if rest is None or (rest and not (rest.startswith("/") and all(NAV_PATH_SEGMENT.fullmatch(s) for s in rest[1:].split("/")))):
                raise ManifestError("ui.nav.path", f"{base} or a path below it")
            if raw_nav["icon"] not in vocabulary.icons:
                raise ManifestError("ui.nav.icon", f"one of {sorted(vocabulary.icons)}")
            nav = NavSpec(nav_path, raw_nav["icon"])
        slots = _choices(_list(raw_ui, "slots", "ui.", max_items=len(SLOTS)), "ui.slots", SLOTS, "slot")
        ui = UiSpec(nav=nav, slots=slots)

    signature = None
    if "signature" in data:
        raw_sig = _object(data["signature"], "signature", {"key_id", "value"}, {"key_id", "value"})
        key_id = _text(raw_sig, "key_id", "signature.", max_length=100)
        value = _text(raw_sig, "value", "signature.", max_length=2048)
        signature = Signature(key_id, value)

    return Manifest(
        id=ext_id, name=name, version=data["version"], sdk=data["sdk"], description=description, publisher=publisher,
        category=data["category"], icon=data["icon"], asset_types=asset_types, verification=data["verification"],
        authorisation=authorisation, tier=data["tier"], check_types=check_types, uses_core_checks=uses_core, run_order=tuple(run_order),
        finding_rules=tuple(rules), scheduled_jobs=tuple(jobs), ui=ui, summary=summary, signature=signature,
    )


__all__ = [
    "CheckTypeSpec", "CoreVocabulary", "FindingRuleSpec", "Manifest", "ManifestError", "NavSpec", "ScheduledJob",
    "Signature", "TIERS", "UiSpec", "load_manifest",
]

