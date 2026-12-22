"""
`safeclick-ext new <name>`: a working extension project from the template kept inside the SDK (standard library only).

The template's files end in `.tmpl` (so the SDK never imports them); `__package__` in a path becomes the package name
and `dot-` at the start of a file name becomes `.`. Placeholders: {{id}}, {{name}}, {{package}}, {{dist}},
{{publisher}}, {{sdk_range}}, {{sdk_pin}}.
"""

from __future__ import annotations

import re
from importlib import resources
from pathlib import Path

from ..manifest import ID_PATTERN
from ..version import SDK_VERSION, parse_version

PLACEHOLDER = re.compile(r"\{\{([a-z_]+)\}\}")


class ScaffoldError(Exception):
    pass


def names_for(name: str, title: str | None = None, publisher: str | None = None) -> dict[str, str]:
    ext_id = name.strip().lower().replace("-", "_")
    if not ID_PATTERN.fullmatch(ext_id):
        raise ScaffoldError("the name: 3-41 lower-case letters, digits, '-' or '_', starting with a letter")
    major, minor, _ = parse_version(SDK_VERSION)
    display = title or " ".join(part.capitalize() for part in ext_id.split("_"))
    if not display.strip() or len(display) > 80 or any(ch in display for ch in '"\\<>{}'):
        raise ScaffoldError("--title: 1-80 characters, no quotes, backslashes, braces or angle brackets")
    who = publisher or "Your name"
    if len(who) > 80 or any(ch in who for ch in '"\\<>{}'):
        raise ScaffoldError("--publisher: at most 80 characters, no quotes, backslashes, braces or angle brackets")
    return {
        "id": ext_id, "package": ext_id, "dist": ext_id.replace("_", "-"), "name": display, "publisher": who,
        "sdk_range": f">={major}.{minor}.0,<{major + 1}.0.0", "sdk_pin": f">={major}.{minor}.0,<{major + 1}.0.0",
        "sdk_version": SDK_VERSION,
    }


def template_files():
    """(relative path, text) of every template file."""
    root = resources.files(__package__).joinpath("template")

    def walk(node, prefix):
        for child in sorted(node.iterdir(), key=lambda c: c.name):
            if child.name == "__pycache__":
                continue
            if child.is_dir():
                yield from walk(child, f"{prefix}{child.name}/")
            elif child.name.endswith(".tmpl"):
                yield f"{prefix}{child.name}", child.read_text(encoding="utf-8")

    yield from walk(root, "")


def render(text: str, values: dict[str, str]) -> str:
    def replace(match):
        key = match.group(1)
        if key not in values:
            raise ScaffoldError(f"the template uses an unknown placeholder {{{{{key}}}}}")
        return values[key]

    return PLACEHOLDER.sub(replace, text)


def create(target: str | Path, name: str, *, title: str | None = None, publisher: str | None = None) -> Path:
    """Create the project in `target` (a new or empty folder). Returns the project folder."""
    values = names_for(name, title, publisher)
    root = Path(target)
    if root.exists() and any(root.iterdir()):
        raise ScaffoldError(f"{root} already exists and is not empty")
    written = []
    for relative, text in template_files():
        parts = relative.removesuffix(".tmpl").split("/")
        parts = [values["package"] if p == "__package__" else p for p in parts]
        parts = ["." + p[4:] if p.startswith("dot-") else p for p in parts]
        path = root.joinpath(*parts)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(render(text, values), encoding="utf-8", newline="\n")
        written.append(path)
    return root
