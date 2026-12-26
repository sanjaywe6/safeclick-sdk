"""
`safeclick-ext check`: the compatibility check (standard library only).

It runs, before a release, what SafeClick will run on it, and reports every problem at once:

  keys          no private key file anywhere in the project folder (`devkit.keyfiles`): the release key belongs only
                in the GitHub secret
  layout        one top-level package with safeclick.json and entry.py; not a Django app (no apps.py), no
                `migrations/` package, no symlinks, no compiled files
  manifest      valid against SafeClick's vocabulary (the SDK's CORE_VOCABULARY, which SafeClick keeps equal to its
                own); no dependency on another extension; TESTING_AUTHORISATION accepted; the `sdk` range includes this
                SDK; no scheduled jobs (they need a Django app); the statement add-on's format; modules
  code          every module the manifest names (adapters, checks, finding rules, view providers) is a file inside
                the package and its class subclasses the SDK's; entry.py defines an ExtensionEntry pointing at the
                package's own safeclick.json, without app_config
  imports       no Django, no cryptography, no network or process modules, no dev kit, and nothing outside the
                standard library, the SDK and the package itself (SafeClick installs a release without
                dependencies). An adapter is loaded on its own by SafeClick's executor: standard library only, no
                relative imports, no file or environment access
  fixtures      every fixture file runs through the pretend Core twice: with its responses, and with the extension's
                own simulated adapter (as SafeClick runs it today); operation kinds, caps and timeouts, result
                schemas, observations, records, rules and views as in `safeclick-ext run`
  live          (only when a check type declares "live": true) its adapter answers from `net`: tested with a recording
                fake for every request the check plans (`devkit.livefake`), never with the network
  release       a wheel built in memory passes the installer's wheel and manifest checks (`devkit.layout`), with the
                same refusal codes

Things that depend on the server (a name already used there, an older version than the installed one, the catalogue)
are listed in `devkit.layout` and can't be checked here.
"""

from __future__ import annotations

import ast
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

from ..checks import AssetSnapshot, Check, CheckContext, CheckLimits
from ..entry import ExtensionEntry
from ..operations import KIND_TECHNIQUES, OperationRequest, request_problem
from ..rules import FindingRule
from ..views import ViewProvider
from . import keyfiles, layout
from .project import ENTRY_ATTRIBUTE, ENTRY_MODULE, Project, ProjectError, import_class, imported, load_fixture

# Never in extension code (SafeClick's runtime refuses some of these and its review refuses all of them).
FORBIDDEN_IMPORTS = frozenset({
    "django", "rest_framework", "cryptography", "socket", "ssl", "http", "urllib", "urllib3", "requests", "httpx",
    "aiohttp", "subprocess", "asyncio", "smtplib", "ftplib", "poplib", "imaplib", "telnetlib", "socketserver", "xmlrpc",
    "multiprocessing", "ctypes", "select", "selectors", "signal", "webbrowser", "pty", "pickle", "marshal", "shelve",
    "sqlite3", "dbm", "importlib", "runpy", "code", "codeop", "os", "shutil", "tempfile", "glob", "fileinput", "pathlib",
    "sys", "builtins", "threading", "concurrent", "_thread",
})
# entry.py computes the manifest path, so it may use these.
ENTRY_ALLOWED = frozenset({"pathlib", "os"})
FORBIDDEN_CALLS = frozenset({"eval", "exec", "compile", "__import__", "open", "breakpoint", "input", "globals", "vars"})


@dataclass
class Section:
    name: str
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors


@dataclass
class CheckReport:
    sections: list[Section] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(s.ok for s in self.sections)

    def section(self, name: str) -> Section:
        found = Section(name)
        self.sections.append(found)
        return found

    def to_json(self) -> dict:
        return {"ok": self.ok, "sections": [vars(s) | {"ok": s.ok} for s in self.sections]}


def _stdlib(name: str) -> bool:
    return name in sys.stdlib_module_names or name == "__future__"


def _module_file(project: Project, dotted: str) -> Path | None:
    package, _, rest = dotted.partition(".")
    if package != project.package:
        return None
    base = project.package_dir.joinpath(*rest.split(".")) if rest else project.package_dir
    for candidate in (base.with_suffix(".py"), base / "__init__.py"):
        if candidate.is_file() and not candidate.is_symlink():
            return candidate
    return None


def check_layout(project: Project, out: Section) -> None:
    if not project.package.isidentifier():
        out.errors.append(f"the package folder {project.package!r} is not a Python identifier")
    if (project.package_dir / "apps.py").exists():
        out.errors.append("apps.py: an SDK-based extension is not a Django app")
    if (project.package_dir / "migrations").exists():
        out.errors.append("migrations/: an SDK-based extension may not ship migrations [migrations_not_allowed]")
    if not (project.package_dir / f"{ENTRY_MODULE}.py").is_file():
        out.errors.append(f"{ENTRY_MODULE}.py is missing: it defines {ENTRY_ATTRIBUTE} = ExtensionEntry(manifest_path=...)")
    from .wheel import package_files

    try:
        files = package_files(project)
        out.notes.append(f"{len(files)} files go into the wheel")
    except ProjectError as error:
        out.errors.append(str(error))


def check_manifest(project: Project, out: Section) -> None:
    from ..manifest import DEPENDENCY_KEYS
    from ..version import SDK_VERSION, is_compatible

    declared = sorted(DEPENDENCY_KEYS & set(project.raw_manifest))
    if declared:
        out.errors.append(f"{declared[0]}: extensions can't depend on other extensions [extension_dependency]")
        return
    manifest = project.manifest
    if manifest is None:
        out.errors.append(f"{project.manifest_error} [bad_manifest]")
        return
    if "TESTING_AUTHORISATION" not in manifest.authorisation:
        out.errors.append("authorisation: every extension must accept TESTING_AUTHORISATION [bad_manifest]")
    if not is_compatible(manifest.sdk):
        out.errors.append(f"sdk: {manifest.sdk} doesn't include this SDK {SDK_VERSION} [sdk_incompatible]")
    newer = uses_140(project.raw_manifest)
    if newer and is_compatible(manifest.sdk, "1.3.0"):
        out.errors.append(f"sdk: {newer} needs SDK 1.4.0; start the range at >=1.4.0 [sdk_incompatible]")
    for spec in manifest.check_types:
        techniques = sorted({KIND_TECHNIQUES[kind] for kind in spec.operations})
        if len(techniques) > 1:
            out.errors.append(f"check type {spec.key}: its operations need more than one testing technique {techniques}; "
                              "SafeClick refuses that. Use a check type for each [bad_manifest]")
    if manifest.scheduled_jobs:
        out.errors.append("scheduled_jobs: management commands need a Django app; an SDK-based extension can't declare them")
    if manifest.statement_addon is not None:
        out.warnings.append("statement_addon: SafeClick shows this text as extra detail only. It grants nothing: SafeClick's "
                            "operator decides whether the extension needs verified assets")
    if not manifest.check_types and not manifest.views:
        out.warnings.append("the extension declares no check types and no views: it does nothing")
    out.notes.append(f"{manifest.id} {manifest.version}: {len(manifest.check_types)} check types, "
                     f"{len(manifest.finding_rules)} finding rules, {len(manifest.views)} views, {len(manifest.modules)} modules, "
                     f"{len(manifest.storage)} storage kinds")


def uses_140(raw: dict) -> str:
    """The first manifest feature that SDK 1.3.0 doesn't know ("" when there is none)."""
    if "reference_products" in raw:
        return "reference_products"
    for check in raw.get("check_types", []):
        if "live" in check:
            return f"check type {check['key']}: live"
        for kind in ("WEB_PAGE_FACTS", "WEB_EXPOSURE_CHECK"):
            if kind in check["operations"]:
                return f"check type {check['key']}: {kind}"
    for view in raw.get("views", []):
        for name in ("order", "icon"):
            if name in view:
                return f"view {view['key']}: {name}"
    return ""


def check_code(project: Project, out: Section) -> None:
    manifest = project.manifest
    if manifest is None:
        out.errors.append("skipped: the manifest is invalid")
        return
    try:
        with imported(project):
            import importlib

            entry_module = importlib.import_module(f"{project.package}.{ENTRY_MODULE}")
            entry = getattr(entry_module, ENTRY_ATTRIBUTE, None)
            if not isinstance(entry, ExtensionEntry):
                out.errors.append(f"{ENTRY_MODULE}.py: {ENTRY_ATTRIBUTE} must be a safeclick_sdk ExtensionEntry")
            else:
                if Path(entry.manifest_path).resolve() != (project.package_dir / "safeclick.json").resolve():
                    out.errors.append(f"{ENTRY_MODULE}.py: manifest_path must be the package's own safeclick.json")
                if entry.app_config:
                    out.errors.append(f"{ENTRY_MODULE}.py: leave app_config out (an SDK-based extension is not a Django app)")
            named = []
            for spec in manifest.check_types:
                named.append((f"check type {spec.key} adapter", spec.adapter, None))
                named.append((f"check type {spec.key} check", spec.check, Check))
            named += [(f"finding rule {r.key}", r.rule, FindingRule) for r in manifest.finding_rules]
            named += [(f"view {v.key}", v.provider, ViewProvider) for v in manifest.views]
            for label, dotted, base in named:
                module = dotted.partition(":")[0]
                if _module_file(project, module) is None:
                    out.errors.append(f"{label}: {module} is not a module file inside the package {project.package!r}")
                    continue
                if base is not None:
                    try:
                        import_class(dotted, base)
                    except ProjectError as error:
                        out.errors.append(f"{label}: {error}")
    except ProjectError as error:
        out.errors.append(str(error))
    except Exception as error:  # noqa: BLE001 — the developer's package failed to import
        out.errors.append(f"importing the package failed: {type(error).__name__}: {error}")


def _imports(tree: ast.AST):
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield node, alias.name, 0
        elif isinstance(node, ast.ImportFrom):
            yield node, node.module or "", node.level


def check_imports(project: Project, out: Section) -> None:
    manifest = project.manifest
    adapters = {s.adapter for s in manifest.check_types} if manifest else set()
    for path in sorted(project.package_dir.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        relative = path.relative_to(project.package_dir.parent).as_posix()
        module = relative.removesuffix(".py").removesuffix("/__init__").replace("/", ".")
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=relative)
        except (SyntaxError, UnicodeDecodeError) as error:
            out.errors.append(f"{relative}: does not parse ({type(error).__name__})")
            continue
        is_adapter = module in adapters
        is_entry = module == f"{project.package}.{ENTRY_MODULE}"
        for node, name, level in _imports(tree):
            root = name.split(".")[0]
            where = f"{relative}:{node.lineno}"
            if level:
                if is_adapter:
                    out.errors.append(f"{where}: an adapter is loaded on its own (without its package): no relative imports")
                continue
            if name == "safeclick_sdk.devkit" or name.startswith("safeclick_sdk.devkit."):
                out.errors.append(f"{where}: the dev kit is for development only; SafeClick doesn't load it")
            elif root in FORBIDDEN_IMPORTS and not (is_entry and root in ENTRY_ALLOWED):
                out.errors.append(f"{where}: {name} is not allowed in extension code")
            elif is_adapter and not _stdlib(root):
                out.errors.append(f"{where}: an adapter uses the standard library only ({name})")
            elif not (_stdlib(root) or root == "safeclick_sdk" or root == project.package):
                out.errors.append(f"{where}: {name} is not in the standard library, the SDK or this package; SafeClick "
                                  "installs a release without dependencies")
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in FORBIDDEN_CALLS:
                if is_entry and node.func.id == "open":
                    continue
                out.errors.append(f"{relative}:{node.lineno}: {node.func.id}() is not allowed in extension code")


def check_fixtures(project: Project, out: Section) -> list:
    """Run every fixture (fixture responses, then the extension's simulated adapter). Returns the fixture reports."""
    from .pretend import run_project

    if project.manifest is None:
        out.errors.append("skipped: the manifest is invalid")
        return []
    files = project.fixture_files()
    if not files:
        if project.manifest.check_types:
            out.warnings.append("no fixtures/*.json: the checks, rules and views were not exercised")
        return []
    fixtures = []
    for path in files:
        try:
            fixture = load_fixture(path)
        except ProjectError as error:
            out.errors.append(str(error))
            continue
        if fixture.asset.asset_type not in project.manifest.asset_types:
            out.errors.append(f"{path.name}: asset type {fixture.asset.asset_type} is not one of the extension's "
                              f"{list(project.manifest.asset_types)}")
            continue
        fixtures.append(fixture)
    reports = []
    for use_adapter in (False, True):
        label = "adapter" if use_adapter else "fixtures"
        for fixture in fixtures:
            try:
                report = run_project(project, [fixture], use_adapter=use_adapter)
            except ProjectError as error:
                out.errors.append(f"{fixture.name} ({label}): {error}")
                continue
            reports.append(report)
            out.errors.extend(f"({label}) {problem}" for problem in report.problems)
            out.warnings.extend(f"({label}) {warning}" for warning in report.warnings)
            if report.ok:
                findings = sum(1 for f in report.findings if f.status == "open")
                out.notes.append(f"{fixture.name} ({label}): {len(report.views)} views, {findings} open findings")
    return reports


def check_live(project: Project, out: Section) -> None:
    """Every live check type's adapter must answer from `net` (see `livefake`)."""
    from .livefake import adapter_problems
    from .pretend import DEV_ORGANISATION, MAX_OPERATIONS, PLAN_SECONDS, PretendCore, _bounded, _CallFailed, host_for

    manifest = project.require_manifest()
    assets = set()
    for path in project.fixture_files():
        try:
            asset = load_fixture(path).asset
        except ProjectError:
            continue  # reported by the fixtures section
        if host_for(asset.asset_type, asset.identifier):
            assets.add((asset.asset_type, host_for(asset.asset_type, asset.identifier)))
    assets = sorted(assets) or [(manifest.asset_types[0], "example.com")]
    limits = {"deadline_seconds": 10.0, "max_result_bytes": 65536}
    try:
        with imported(project):
            core = PretendCore(project, live=True)
            for spec in (s for s in manifest.check_types if s.live):
                check, requests = import_class(spec.check, Check)(), {}
                for asset_type, host in assets:
                    snapshot = AssetSnapshot(id="live-check", asset_type=asset_type, identifier=host, verified=True)
                    context = CheckContext(DEV_ORGANISATION, snapshot, "live", CheckLimits(max_operations=MAX_OPERATIONS))
                    try:
                        planned = _bounded(lambda: check.plan(snapshot, context), PLAN_SECONDS)
                    except _CallFailed as failure:
                        out.errors.append(f"{spec.key}: plan() {failure.detail.strip()}")
                        continue
                    for request in planned if isinstance(planned, (list, tuple)) else ():
                        if isinstance(request, OperationRequest) and request.kind in spec.operations and not request_problem(request):
                            requests[json.dumps(request.to_dict(), sort_keys=True)] = request.to_dict()
                if not requests:
                    out.errors.append(f"{spec.key}: declares live, but plans no request to test its adapter with")
                    continue
                run = core._adapter(spec).run
                for text, request in requests.items():
                    out.errors.extend(f"{spec.key}: {problem} [{text}]" for problem in adapter_problems(run, request, limits, spec.result_schema))
                out.notes.append(f"{spec.key}: {len(requests)} requests answered from net")
    except ProjectError as error:
        out.errors.append(str(error))


def check_release(project: Project, out: Section) -> None:
    from .wheel import build_wheel, release_json

    if not isinstance(project.raw_manifest.get("version"), str) or not isinstance(project.raw_manifest.get("id"), str):
        out.errors.append("skipped: the manifest has no id or version")
        return
    try:
        wheel_name, wheel = build_wheel(project)
        meta = release_json(project, wheel_name=wheel_name, wheel=wheel, branch="main", commit="0" * 40)
        layout.check_release(meta, wheel_name, wheel)
        out.notes.append(f"{wheel_name} ({len(wheel)} bytes) passes the installer's wheel and manifest checks")
    except layout.Refusal as refusal:
        out.errors.append(str(refusal))
    except ProjectError as error:
        out.errors.append(str(error))


def check_keys(root: Path, out: Section, where: str = "the project folder") -> None:
    out.errors.extend(keyfiles.refusals(keyfiles.private_key_files(root), where))


def run_checks(project: Project) -> CheckReport:
    report = CheckReport()
    check_keys(project.root, report.section("keys"))
    check_layout(project, report.section("layout"))
    check_manifest(project, report.section("manifest"))
    check_code(project, report.section("code"))
    check_imports(project, report.section("imports"))
    check_fixtures(project, report.section("fixtures"))
    if project.manifest is not None and any(spec.live for spec in project.manifest.check_types):
        check_live(project, report.section("live"))
    check_release(project, report.section("release"))
    return report


def check_built_release(out_dir: Path, *, branch: str | None = None, public_key: str | None = None) -> CheckReport:
    """The installer's checks on a built (and possibly signed) release folder."""
    from .wheel import read_release

    report = CheckReport()
    check_keys(out_dir, report.section("keys"), "the release folder")
    out = report.section("release")
    try:
        meta, wheel_name, wheel = read_release(out_dir)
        report.sections[0].errors.extend(keyfiles.refusals(keyfiles.private_keys_in_wheel(wheel), "the wheel"))
        release, _info, manifest = layout.check_release(meta, wheel_name, wheel, branch=branch)
        out.notes.append(f"{manifest.id} {manifest.version} from {release['branch']} at {release['commit'][:12]}")
    except (layout.Refusal, ProjectError) as error:
        out.errors.append(str(error))
        return report
    signature = out_dir / "release.json.sig"
    if not signature.is_file():
        out.warnings.append("release.json.sig is missing: the installer refuses an unsigned release [not_signed]")
    elif public_key:
        from .signing import SigningError, verify

        try:
            if verify(public_key, signature.read_bytes(), meta):
                out.notes.append("the signature matches the public key")
            else:
                out.errors.append("the signature does not match this public key [bad_signature]")
        except SigningError as error:
            out.errors.append(f"{error} [bad_signature]")
    else:
        out.notes.append("signed (give --public-key to verify the signature)")
    return report
