"""The `safeclick-ext` command (dev kit only). Exit codes: 0 fine, 1 problems found, 2 the command couldn't run."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from ..shapes import RESULT_SHAPES
from ..version import SDK_VERSION
from .project import ProjectError, find_project, load_fixture

OK, PROBLEMS, FAILED = 0, 1, 2


def _say(text: str = "") -> None:
    print(text)


def _err(text: str) -> None:
    print(f"safeclick-ext: {text}", file=sys.stderr)


def _fixtures(project, names):
    paths = [Path(n) for n in names] if names else project.fixture_files()
    if not paths:
        raise ProjectError("no fixtures: give fixture files, or add fixtures/*.json")
    return [load_fixture(p if p.suffix == ".json" or p.exists() else project.fixtures_dir / f"{p}.json") for p in paths]


def _now(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        raise ProjectError("--now: 'YYYY-MM-DDTHH:MM:SSZ'") from None


# ---------------------------------------------------------------------------------------------------------- commands


def cmd_new(args) -> int:
    from .scaffold import ScaffoldError, create

    target = Path(args.dir) if args.dir else Path(args.name)
    try:
        root = create(target, args.name, title=args.title, publisher=args.publisher)
    except ScaffoldError as error:
        _err(str(error))
        return FAILED
    _say(f"Created {root}")
    _say("Next: cd into it, then `safeclick-ext check`, `safeclick-ext run` and `safeclick-ext preview`; README.md has the release steps.")
    return OK


def _print_run(report) -> None:
    for scenario in report.scenarios:
        _say(f"{scenario.name} at {scenario.at} on {scenario.asset.identifier if scenario.asset else '?'}")
        for run in scenario.checks:
            ops = ", ".join(f"{o.request['kind']} {o.result_code} ({o.source}; {o.observations} obs, {o.records} rec)" for o in run.operations)
            _say(f"  {run.check_type}: {run.status}" + (f" [{run.outcome}]" if run.outcome != run.status else "") + (f": {ops}" if ops else ""))
        for finding_id, change in scenario.finding_changes:
            _say(f"  finding {finding_id}: {change}")
    open_findings = [f for f in report.findings if f.status == "open"]
    _say(f"Findings: {len(open_findings)} open, {len(report.findings) - len(open_findings)} resolved")
    for finding in report.findings:
        _say(f"  [{finding.status}] {finding.severity} {finding.title} ({finding.id})")
    _say(f"Records stored: {len(report.records)}")
    for view in report.views:
        state = "ok" if view.data is not None else "unavailable"
        _say(f"View {view.view} ({view.placement}): {state}")
    if report.warnings:
        _say(f"\n{len(report.warnings)} warning(s):")
        for warning in report.warnings:
            _say(f"  - {warning}")
    if report.problems:
        _say(f"\n{len(report.problems)} problem(s):")
        for problem in report.problems:
            _say(f"  - {problem}")
    else:
        _say("\nNo problems.")


def cmd_run(args) -> int:
    from .pretend import run_project

    project = find_project(args.project)
    report = run_project(project, _fixtures(project, args.fixtures), enable=args.enable, disable=args.disable,
                         use_adapter=args.adapter, live=args.live, now=_now(args.now))
    if args.json:
        _say(json.dumps(report.to_json(), indent=2, sort_keys=True))
    else:
        _print_run(report)
    return OK if report.ok else PROBLEMS


def cmd_check(args) -> int:
    from .compat import check_built_release, run_checks

    if args.release:
        public_key = args.public_key
        if args.public_key_file:
            public_key = Path(args.public_key_file).read_text(encoding="ascii").strip()
        report = check_built_release(Path(args.release), branch=args.branch, public_key=public_key)
    else:
        report = run_checks(find_project(args.project))
    if args.json:
        _say(json.dumps(report.to_json(), indent=2, sort_keys=True))
        return OK if report.ok else PROBLEMS
    for section in report.sections:
        _say(f"{'ok  ' if section.ok else 'FAIL'} {section.name}")
        for error in section.errors:
            _say(f"       error: {error}")
        for warning in section.warnings:
            _say(f"       warning: {warning}")
        for note in section.notes:
            _say(f"       {note}")
    _say("\nReady for a release." if report.ok and not args.release else ("\nThe release passes." if report.ok else "\nFix the errors above."))
    return OK if report.ok else PROBLEMS


def cmd_build(args) -> int:
    from . import gitinfo, keyfiles, layout
    from .compat import run_checks
    from .wheel import read_release, write_release

    project = find_project(args.project)
    # Always, even with --skip-check: a private key must never sit beside what is built and published.
    keys = keyfiles.refusals(keyfiles.private_key_files(project.root), "the project folder")
    if keys:
        for problem in keys:
            _err(f"keys: {problem}")
        _err("a private key file is in the project folder; nothing built")
        return PROBLEMS
    if not args.skip_check:
        report = run_checks(project)
        if not report.ok:
            for section in report.sections:
                for error in section.errors:
                    _err(f"{section.name}: {error}")
            _err("the compatibility check failed; nothing built (see `safeclick-ext check`)")
            return PROBLEMS
    try:
        commit = args.commit or gitinfo.head_commit(project.root)
        branch = args.branch or gitinfo.current_branch(project.root)
    except gitinfo.GitError as error:
        _err(f"{error} (or give --commit and --branch)")
        return FAILED
    if not gitinfo.COMMIT.fullmatch(commit) or not gitinfo.valid_branch(branch):
        _err("--commit is a 40-character lower-case commit id and --branch a branch name")
        return FAILED
    try:
        if not gitinfo.commit_on_branch(project.root, commit, branch):
            _err(f"commit {commit[:12]} is not on {branch}: the installer refuses it [not_on_branch]")
            return PROBLEMS
        if gitinfo.is_dirty(project.root) and not args.allow_dirty:
            _err("the working tree has uncommitted changes: the wheel would not match the commit (commit first, or --allow-dirty)")
            return PROBLEMS
    except gitinfo.GitError as error:
        _err(str(error))
        return FAILED
    paths = write_release(project, Path(args.out), branch=branch, commit=commit)
    meta, wheel_name, wheel = read_release(Path(args.out))
    try:
        layout.check_release(meta, wheel_name, wheel, branch=branch)
    except layout.Refusal as refusal:
        _err(f"the built release would be refused: {refusal}")
        return PROBLEMS
    for role in ("wheel", "manifest", "release", "sums"):
        _say(f"wrote {paths[role]}")
    _say(f"Next: safeclick-ext sign --dist {args.out} --key-env SAFECLICK_RELEASE_SIGNING_KEY  (or --key-file)")
    return OK


def cmd_sign(args) -> int:
    from .signing import SigningError, fingerprint, load_private_key, public_key_text, sign_release

    release = Path(args.dist) / "release.json"
    if not release.is_file():
        _err(f"{release} not found (run `safeclick-ext build` first)")
        return FAILED
    try:
        key = load_private_key(key_file=args.key_file, env=args.key_env)
        target = sign_release(release, key)
        public = public_key_text(key)
    except SigningError as error:
        _err(str(error))
        return FAILED
    _say(f"wrote {target}")
    _say(f"signed with public key {public} (fingerprint {fingerprint(public)[:16]}); SafeClick must trust this key")
    return OK


def cmd_keygen(args) -> int:
    from .signing import SECRET_NAME, SigningError, fingerprint, keygen

    try:
        public = keygen(args.out)
    except SigningError as error:
        _err(str(error))
        return FAILED
    _say(f"Public key (paste it into SafeClick's console as a trusted signing key):\n  {public}")
    _say(f"Fingerprint: {fingerprint(public)}")
    _say(f"\nThe PRIVATE key is in {args.out}. Put its whole contents into the GitHub repository secret {SECRET_NAME},")
    _say("then DELETE the file. Never commit it, send it or paste it anywhere else. Anyone holding it can sign releases.")
    return OK


def cmd_record(args) -> int:
    from ..checks import AssetSnapshot, Check, CheckContext, CheckLimits
    from ..operations import OperationRequest
    from ..schema import validate_value
    from .pretend import MAX_OPERATIONS, PLAN_SECONDS, _bounded, _CallFailed, sanitised
    from .project import FIXTURE_FORMAT, import_class, imported
    from .record import RecordError, perform

    if not args.own_domain:
        _err("record contacts real servers. Use it only on a domain you own, and confirm with --own-domain")
        return FAILED
    project = find_project(args.project)
    manifest = project.require_manifest()
    host = args.domain.strip().lower().rstrip(".")
    out = Path(args.out) if args.out else project.fixtures_dir / f"recorded-{host.replace('.', '_')}.json"
    if out.exists() and not args.force:
        _err(f"{out} exists (use --force to replace it)")
        return FAILED
    _say("DEVELOPMENT ONLY: recording real answers from your own domain. Nothing here ships in the extension.")
    asset = AssetSnapshot(id="recorded", asset_type=args.asset_type, identifier=host, verified=True)
    context = CheckContext(organisation_id="recorded", asset=asset, mode="offline", limits=CheckLimits(max_operations=MAX_OPERATIONS))
    responses, warnings, count = [], [], 0
    enabled = {m.key for m in manifest.modules if m.default} | set(args.enable)
    with imported(project):
        for spec in manifest.check_types:
            module = manifest.module_of_check(spec.key)
            if module is not None and module.key not in enabled:
                continue
            check = import_class(spec.check, Check)()
            try:
                requests = _bounded(lambda: check.plan(asset, context), PLAN_SECONDS)
            except _CallFailed as failure:
                _err(f"{spec.key}: plan() {failure.detail.strip()}")
                return PROBLEMS
            for request in requests or []:
                if not isinstance(request, OperationRequest) or request.kind not in spec.operations or request.target_host != host:
                    _err(f"{spec.key}: plan() asked for something SafeClick would refuse (kind or host); not recorded")
                    return PROBLEMS
                count += 1
                if count > MAX_OPERATIONS:
                    _err(f"more than {MAX_OPERATIONS} operations planned; stopped")
                    return PROBLEMS
                operation = request.to_dict()
                if any(r["operation"] == operation for r in responses):
                    continue
                try:
                    code, data = perform(operation, resolver=args.resolver)
                except (RecordError, OSError) as error:
                    warnings.append(f"{spec.key} {request.kind}: not recorded ({error})")
                    continue
                problems = validate_value(spec.result_schema, data)
                if problems or not sanitised(data):
                    warnings.append(f"{spec.key} {request.kind}: recorded, but it doesn't match the result_schema: {'; '.join(problems[:3]) or 're-sanitising'}")
                responses.append({"operation": operation, "result_code": code, "data": data})
                _say(f"  {request.kind} {host} {json.dumps(operation['params'], sort_keys=True)}: {code}")
    fixture = {"format": FIXTURE_FORMAT, "description": f"Recorded from {host} (dev only).",
               "asset": {"asset_type": args.asset_type, "identifier": host, "verified": True}, "responses": responses}
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(fixture, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    _say(f"wrote {out} ({len(responses)} responses)")
    for warning in warnings:
        _say(f"  warning: {warning}")
    return OK if not warnings else PROBLEMS


def cmd_shape(args) -> int:
    from .livefake import example_answer

    if args.example:
        params = {"DNS_QUERY": {"record_type": "TXT"}, "WEB_EXPOSURE_CHECK": {"item": "git_repository"}}.get(args.kind, {})
        request = {"kind": args.kind, "target_host": "example.com", "port": None, "path": None, "params": params}
        _say(json.dumps(example_answer(request)["data"], indent=2))
    else:
        _say(json.dumps(RESULT_SHAPES[args.kind], indent=2))
    return OK


def cmd_preview(args) -> int:
    from .preview import DEFAULT_PORT, HOST, make_server, views_page
    from .pretend import run_project

    project = find_project(args.project)
    manifest = project.require_manifest()
    names = args.fixtures

    def render(theme: str) -> str:
        fresh = find_project(args.project)  # pick up edits on every reload
        report = run_project(fresh, _fixtures(fresh, names), enable=args.enable, disable=args.disable,
                             use_adapter=args.adapter, live=args.live)
        return views_page(report, fresh.manifest or manifest, theme=theme)

    render("light")  # fail early on a broken project
    server = make_server(render, args.port if args.port is not None else DEFAULT_PORT)
    port = server.server_address[1]
    _say(f"Preview of {manifest.name} on http://{HOST}:{port}/  (block gallery: /gallery, dark theme: ?theme=dark)")
    _say("Development only, this computer only. Ctrl+C stops it.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        _say("stopped")
    finally:
        server.server_close()
    return OK


# ------------------------------------------------------------------------------------------------------------ parser


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="safeclick-ext", description=f"SafeClick extension dev kit (SDK {SDK_VERSION}). Development only.")
    root.add_argument("--version", action="version", version=f"safeclick-ext {SDK_VERSION}")
    sub = root.add_subparsers(dest="command", required=True)

    p = sub.add_parser("new", help="create a working extension from the template")
    p.add_argument("name", help="the extension id, e.g. mail-servers")
    p.add_argument("--dir", help="the folder to create (default: the name)")
    p.add_argument("--title", help="the display name")
    p.add_argument("--publisher", help="the publisher shown in the catalogue")
    p.set_defaults(func=cmd_new)

    def project_arg(q):
        q.add_argument("--project", default=".", help="the extension project folder (default: here)")

    def run_args(q):
        q.add_argument("fixtures", nargs="*", help="fixture files or names in fixtures/ (default: all, in name order)")
        q.add_argument("--adapter", action="store_true", help="answer with the extension's simulated adapter instead of the fixture responses")
        q.add_argument("--enable", action="append", default=[], metavar="MODULE", help="turn on a module that is off by default")
        q.add_argument("--disable", action="append", default=[], metavar="MODULE", help="turn off a module that is on by default")
        q.add_argument("--live", action="store_true", help="pretend live mode: run only the live check types and give their adapter "
                       "`net`, which answers from the fixtures (no network)")

    p = sub.add_parser("run", help="run checks, rules, storage and views against fixtures (a pretend SafeClick)")
    project_arg(p)
    run_args(p)
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--now", help="the time of the last fixture, 'YYYY-MM-DDTHH:MM:SSZ' (default: now)")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("record", help="DEV ONLY: save real answers from your own domain as a fixture")
    project_arg(p)
    p.add_argument("--domain", required=True, help="a domain you own")
    p.add_argument("--own-domain", action="store_true", help="confirm that you own the domain")
    p.add_argument("--resolver", help="IP address of the DNS resolver to ask (needed for DNS_QUERY)")
    p.add_argument("--asset-type", default="DOMAIN", choices=["DOMAIN", "SUBDOMAIN"])
    p.add_argument("--out", help="the fixture file to write (default: fixtures/recorded-<domain>.json)")
    p.add_argument("--force", action="store_true", help="replace an existing fixture file")
    p.add_argument("--enable", action="append", default=[], metavar="MODULE")
    p.set_defaults(func=cmd_record)

    p = sub.add_parser("preview", help="draw the views with SafeClick's look on http://127.0.0.1")
    project_arg(p)
    run_args(p)
    p.add_argument("--port", type=int, help="the local port (default 8765)")
    p.set_defaults(func=cmd_preview)

    p = sub.add_parser("check", help="the compatibility check (or, with --release, check a built release)")
    project_arg(p)
    p.add_argument("--release", metavar="DIR", help="check a built release folder instead (e.g. dist)")
    p.add_argument("--public-key", help="with --release: verify the signature with this base64 public key")
    p.add_argument("--public-key-file", help="with --release: read the public key from a file")
    p.add_argument("--branch", help="with --release: the branch the SafeClick source follows")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("shape", help="print what SafeClick's network code answers for an operation kind, as a result schema")
    p.add_argument("kind", choices=sorted(RESULT_SHAPES), metavar="KIND", help=", ".join(sorted(RESULT_SHAPES)))
    p.add_argument("--example", action="store_true", help="print an invented answer instead of the schema")
    p.set_defaults(func=cmd_shape)

    p = sub.add_parser("build", help="build the wheel, manifest, release file and checksums")
    project_arg(p)
    p.add_argument("--out", default="dist", help="output folder (default: dist)")
    p.add_argument("--branch", help="the release branch (default: the current branch)")
    p.add_argument("--commit", help="the commit (default: HEAD)")
    p.add_argument("--allow-dirty", action="store_true", help="build even with uncommitted changes")
    p.add_argument("--skip-check", action="store_true", help="don't run the compatibility check first")
    p.set_defaults(func=cmd_build)

    p = sub.add_parser("sign", help="sign release.json with your Ed25519 key (needs safeclick-sdk[dev])")
    p.add_argument("--dist", default="dist", help="the build folder (default: dist)")
    key = p.add_mutually_exclusive_group(required=True)
    key.add_argument("--key-file", help="the private key file (PEM)")
    key.add_argument("--key-env", metavar="VARIABLE", help="an environment variable holding the private key (PEM), e.g. in CI")
    p.set_defaults(func=cmd_sign)

    p = sub.add_parser("keygen", help="make a release-signing key pair (needs safeclick-sdk[dev])")
    p.add_argument("--out", default="safeclick-release-key.pem", help="where to write the private key (must not exist)")
    p.set_defaults(func=cmd_keygen)
    return root


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        return args.func(args)
    except ProjectError as error:
        _err(str(error))
        return FAILED
