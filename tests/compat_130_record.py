"""Writes tests/compat_130/expected/ with the SDK in use. Run it ONLY with SDK 1.3.0: the files are frozen."""

import json
import re
from datetime import datetime, timezone
from pathlib import Path

from safeclick_sdk.devkit.compat import run_checks
from safeclick_sdk.devkit.pretend import run_project
from safeclick_sdk.devkit.project import find_project, load_fixture
from safeclick_sdk.manifest import load_manifest

PROJECT = Path(__file__).resolve().parent / "compat_130"
EXPECTED = PROJECT / "expected"
NOW = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)
FIXTURES = ("a_healthy", "b_problems", "c_partial")


def plain(value):
    """Plain JSON (the manifest's dataclasses become objects). A wheel's compressed size depends on the platform's zlib,
    so the one note that names it says "N bytes"."""
    text = json.dumps(value, default=lambda v: v.__dict__ if hasattr(v, "__dict__") else str(v))
    return json.loads(re.sub(r"\(\d+ bytes\)", "(N bytes)", text))


def results() -> dict:
    """Everything the SDK says about the frozen project: {file name: content}."""
    project = find_project(PROJECT)
    fixtures = [load_fixture(PROJECT / "fixtures" / f"{name}.json") for name in FIXTURES]
    return {
        "manifest": plain(load_manifest(PROJECT / "src" / "compat_130" / "safeclick.json")),
        "check": plain(run_checks(project).to_json()),
        "run_fixtures": run_project(project, fixtures, now=NOW).to_json(),
        "run_adapter": run_project(project, fixtures, use_adapter=True, now=NOW).to_json(),
    }


def main() -> None:
    from safeclick_sdk import SDK_VERSION

    if SDK_VERSION != "1.3.0":
        raise SystemExit("expected/ is frozen: it is written by SDK 1.3.0 only")
    EXPECTED.mkdir(exist_ok=True)
    for name, content in results().items():
        (EXPECTED / f"{name}.json").write_text(json.dumps(content, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
