"""
An extension project on disk, as the dev kit sees it (standard library only).

Layout (what `safeclick-ext new` creates):

    <project>/
        pyproject.toml          optional: [project] name, version (= the manifest's) and license, for the wheel
        src/<package>/          the extension's only top-level package (also accepted: <project>/<package>/)
            safeclick.json      the manifest
            entry.py            SAFECLICK_EXTENSION = ExtensionEntry(manifest_path=...)
            adapter.py, checks.py, rules.py, views.py ...
        fixtures/<scenario>.json  responses for `run`, `preview` and `check` (see `load_fixture`)
        tests/

A fixture file is what SafeClick's executor would return for each operation the checks plan, for one asset:

    {"format": "safeclick-fixtures/1",
     "asset": {"asset_type": "DOMAIN", "identifier": "example.com", "verified": true},
     "responses": [{"operation": {"kind": "DNS_QUERY", "target_host": "example.com", "port": null, "path": null,
                                  "params": {"record_type": "MX"}},
                    "result_code": "ok", "data": {...}}]}

A response matches a planned operation when its `operation` equals the request's `to_dict()` exactly.

Since SDK 1.4.0 a fixture may also hold (both optional):

    "schedule": "daily" | "weekly" | "monthly" | "off"      what views see in `context.checks` (default daily)
    "reference": {"version": "2026-12", "age_days": 3, "products": ["jquery"],
                  "flaws": [{"product", "affected_from", "affected_before", "fixed_version", "severity", "link_id"}]}
                                                            the known-flaws set rules read (default: none)
"""

from __future__ import annotations

import contextlib
import importlib
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

from ..manifest import Manifest, ManifestError, load_manifest
from ..operations import OperationError, OperationRequest
from ..reference import MAX_PRODUCTS, PRODUCT_PATTERN, KnownFlaw
from ..status import SCHEDULES

FIXTURE_FORMAT = "safeclick-fixtures/1"
MAX_FIXTURE_BYTES = 2 * 1024 * 1024
MAX_FIXTURE_RESPONSES = 500
ENTRY_MODULE = "entry"
ENTRY_ATTRIBUTE = "SAFECLICK_EXTENSION"


class ProjectError(Exception):
    """The project can't be used as it is. The message says what to fix."""


@dataclass
class Project:
    root: Path
    package: str
    package_dir: Path
    raw_manifest: dict
    manifest: Manifest | None
    manifest_error: str = ""
    pyproject: dict = field(default_factory=dict)

    @property
    def fixtures_dir(self) -> Path:
        return self.root / "fixtures"

    def fixture_files(self) -> list[Path]:
        if not self.fixtures_dir.is_dir():
            return []
        return sorted(p for p in self.fixtures_dir.glob("*.json") if p.is_file())

    def require_manifest(self) -> Manifest:
        if self.manifest is None:
            raise ProjectError(f"safeclick.json is invalid: {self.manifest_error}")
        return self.manifest

    @property
    def distribution(self) -> str:
        """The wheel's distribution name (pyproject's [project] name, else the manifest id)."""
        name = self.pyproject.get("name") if isinstance(self.pyproject.get("name"), str) else ""
        return name or str(self.raw_manifest.get("id", self.package))

    @property
    def licence(self) -> str:
        value = self.pyproject.get("license")
        if isinstance(value, str):
            return value
        if isinstance(value, dict) and isinstance(value.get("text"), str):
            return value["text"]
        return ""


def _reject_duplicates(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise ProjectError(f"safeclick.json repeats the key {key!r}")
        seen[key] = value
    return seen


def find_project(start: str | Path = ".") -> Project:
    """The extension project at `start` (its root folder). Raises ProjectError."""
    root = Path(start).resolve()
    if not root.is_dir():
        raise ProjectError(f"{root} is not a folder")
    candidates = sorted(root.glob("src/*/safeclick.json")) or sorted(root.glob("*/safeclick.json"))
    candidates = [c for c in candidates if not c.parent.name.startswith((".", "_"))]
    if not candidates:
        raise ProjectError("no extension package found: expected src/<package>/safeclick.json")
    if len(candidates) > 1:
        raise ProjectError("more than one package has a safeclick.json; an extension has exactly one package")
    manifest_path = candidates[0]
    package_dir = manifest_path.parent
    raw_bytes = manifest_path.read_bytes()
    try:
        raw = json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=_reject_duplicates)
    except (UnicodeDecodeError, ValueError) as error:
        raise ProjectError(f"safeclick.json is not JSON: {error}") from None
    if not isinstance(raw, dict):
        raise ProjectError("safeclick.json must hold a JSON object")
    manifest, problem = None, ""
    try:
        manifest = load_manifest(raw)
    except ManifestError as error:
        problem = str(error)
    pyproject = {}
    toml_path = root / "pyproject.toml"
    if toml_path.is_file():
        import tomllib

        try:
            pyproject = tomllib.loads(toml_path.read_text(encoding="utf-8")).get("project", {}) or {}
        except (tomllib.TOMLDecodeError, UnicodeDecodeError) as error:
            raise ProjectError(f"pyproject.toml is not valid TOML: {error}") from None
    return Project(root, package_dir.name, package_dir, raw, manifest, problem, pyproject)


@contextlib.contextmanager
def imported(project: Project):
    """Make the project's package importable from exactly its own folder for the duration (then forget it again).
    No bytecode is written meanwhile: an edit made within the same second as the last run must still be picked up."""
    parent = str(project.package_dir.parent)

    def forget():
        for name in [n for n in sys.modules if n == project.package or n.startswith(project.package + ".")]:
            del sys.modules[name]

    forget()
    previous_flag = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    sys.path.insert(0, parent)
    importlib.invalidate_caches()
    try:
        module = importlib.import_module(project.package)
        location = Path(getattr(module, "__file__", "") or next(iter(getattr(module, "__path__", []) or []), "")).resolve()
        if project.package_dir.resolve() not in (location, location.parent):
            raise ProjectError(f"the package {project.package!r} imports from {location}, not from {project.package_dir}; "
                               "rename it or remove the other copy")
        yield
    finally:
        with contextlib.suppress(ValueError):
            sys.path.remove(parent)
        sys.dont_write_bytecode = previous_flag
        forget()


def import_class(dotted: str, base: type):
    """The class at 'package.module:ClassName', which must subclass `base`. Raises ProjectError."""
    module_name, _, class_name = dotted.partition(":")
    try:
        module = importlib.import_module(module_name)
    except Exception as error:  # noqa: BLE001 — reported to the developer with its type and text
        raise ProjectError(f"{dotted}: importing {module_name} failed: {type(error).__name__}: {error}") from None
    cls = getattr(module, class_name, None)
    if not isinstance(cls, type) or not issubclass(cls, base):
        raise ProjectError(f"{dotted}: not a subclass of safeclick_sdk {base.__name__}")
    return cls


# ---------------------------------------------------------------------------------------------------------- fixtures


@dataclass(frozen=True)
class FixtureAsset:
    asset_type: str
    identifier: str
    verified: bool = True


@dataclass(frozen=True)
class FixtureResponse:
    operation: dict
    result_code: str
    data: dict


@dataclass(frozen=True)
class FixtureReference:
    version: str
    age_days: int
    products: tuple[str, ...]
    flaws: tuple[KnownFlaw, ...]


def _reference(value, where: str) -> FixtureReference:
    if not isinstance(value, dict) or set(value) != {"version", "age_days", "products", "flaws"}:
        raise ProjectError(f"{where}: reference has exactly version, age_days, products and flaws")
    if not isinstance(value["version"], str) or not 1 <= len(value["version"]) <= 40:
        raise ProjectError(f"{where}: reference.version is a string of 1-40 characters")
    if type(value["age_days"]) is not int or not 0 <= value["age_days"] <= 3650:
        raise ProjectError(f"{where}: reference.age_days is a number of days")
    products = value["products"]
    if not isinstance(products, list) or len(products) > MAX_PRODUCTS or not all(
        isinstance(p, str) and PRODUCT_PATTERN.fullmatch(p) for p in products
    ):
        raise ProjectError(f"{where}: reference.products is a list of product ids")
    if not isinstance(value["flaws"], list):
        raise ProjectError(f"{where}: reference.flaws is a list")
    flaws = []
    for index, item in enumerate(value["flaws"]):
        try:
            flaws.append(KnownFlaw(**item))
        except (TypeError, ValueError) as error:
            raise ProjectError(f"{where}: reference.flaws[{index}]: {error}") from None
        if flaws[-1].product not in products:
            raise ProjectError(f"{where}: reference.flaws[{index}]: its product isn't in reference.products")
    return FixtureReference(value["version"], value["age_days"], tuple(products), tuple(flaws))


@dataclass(frozen=True)
class Fixture:
    name: str
    asset: FixtureAsset
    responses: tuple[FixtureResponse, ...]
    schedule: str = "daily"
    reference: FixtureReference | None = None

    def response_for(self, request: OperationRequest) -> FixtureResponse | None:
        wanted = request.to_dict()
        return next((r for r in self.responses if r.operation == wanted), None)


def load_fixture(path: str | Path) -> Fixture:
    """A fixture file, checked for shape (responses are validated later, exactly as SafeClick validates executor
    results). Raises ProjectError."""
    path = Path(path)
    where = path.name
    try:
        raw_bytes = path.read_bytes()
    except OSError as error:
        raise ProjectError(f"{where}: can't be read ({error.strerror})") from None
    if len(raw_bytes) > MAX_FIXTURE_BYTES:
        raise ProjectError(f"{where}: larger than {MAX_FIXTURE_BYTES} bytes")
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise ProjectError(f"{where}: not JSON ({error})") from None
    if not isinstance(data, dict) or data.get("format") != FIXTURE_FORMAT:
        raise ProjectError(f"{where}: not a {FIXTURE_FORMAT} file")
    unknown = sorted(set(data) - {"format", "asset", "responses", "description", "schedule", "reference"})
    if unknown:
        raise ProjectError(f"{where}: unknown key {unknown[0]!r}")
    asset = data.get("asset")
    if not isinstance(asset, dict) or set(asset) - {"asset_type", "identifier", "verified"}:
        raise ProjectError(f"{where}: asset is {{asset_type, identifier, verified}}")
    if not isinstance(asset.get("asset_type"), str) or not isinstance(asset.get("identifier"), str) or not asset["identifier"]:
        raise ProjectError(f"{where}: asset needs asset_type and identifier")
    verified = asset.get("verified", True)
    if not isinstance(verified, bool):
        raise ProjectError(f"{where}: asset.verified is true or false")
    schedule = data.get("schedule", "daily")
    if schedule not in SCHEDULES:
        raise ProjectError(f"{where}: schedule is one of {sorted(SCHEDULES)}")
    reference = _reference(data["reference"], where) if "reference" in data else None
    responses = data.get("responses", [])
    if not isinstance(responses, list) or len(responses) > MAX_FIXTURE_RESPONSES:
        raise ProjectError(f"{where}: responses is a list of at most {MAX_FIXTURE_RESPONSES}")
    parsed = []
    for index, item in enumerate(responses):
        at = f"{where}: responses[{index}]"
        if not isinstance(item, dict) or set(item) != {"operation", "result_code", "data"}:
            raise ProjectError(f"{at} has exactly operation, result_code and data")
        try:
            operation = OperationRequest.from_dict(item["operation"]).to_dict()
        except (OperationError, TypeError) as error:
            raise ProjectError(f"{at}.operation: {error}") from None
        if not isinstance(item["result_code"], str) or not isinstance(item["data"], dict):
            raise ProjectError(f"{at}: result_code is a string and data an object")
        if any(r.operation == operation for r in parsed):
            raise ProjectError(f"{at}: a second response for the same operation")
        parsed.append(FixtureResponse(operation, item["result_code"], item["data"]))
    return Fixture(path.stem, FixtureAsset(asset["asset_type"], asset["identifier"], verified), tuple(parsed), schedule, reference)
