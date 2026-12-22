"""
`safeclick-ext build`: the release files SafeClick's console installer expects (standard library only).

    dist/<dist>-<version>-py3-none-any.whl   the extension package and its .dist-info (METADATA, WHEEL,
                                             entry_points.txt with one [safeclick.extensions] entry, RECORD)
    dist/safeclick.json                      a copy of the manifest, for the release page
    dist/release.json                        safeclick-release/1, exactly the bytes `sign` signs
    dist/SHA256SUMS                          sha256sum format, for the three files above

The wheel is reproducible: entries sorted, fixed timestamps and permissions, `__pycache__`, compiled files and hidden
files left out. A symlink in the package is refused (the installer refuses it too). Nothing outside the package goes
into the wheel: not the fixtures, not the tests, not the dev kit.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import zipfile
from pathlib import Path

from .layout import ENTRY_GROUP, RELEASE_FORMAT
from .project import ENTRY_ATTRIBUTE, ENTRY_MODULE, Project, ProjectError

ZIP_DATE = (1980, 1, 1, 0, 0, 0)
GENERATOR = "safeclick-ext"
SKIP_DIRS = {"__pycache__"}
SKIP_SUFFIXES = {".pyc", ".pyo", ".pyd", ".so", ".dll", ".dylib", ".exe"}


def _record_hash(data: bytes) -> str:
    return "sha256=" + base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")


def _normalise_dist(name: str) -> str:
    return "".join(ch if ch.isalnum() else "_" for ch in name).strip("_") or "extension"


def package_files(project: Project) -> dict[str, bytes]:
    """{archive name: bytes} of every file the wheel carries from the package."""
    files: dict[str, bytes] = {}
    base = project.package_dir
    for path in sorted(base.rglob("*")):
        relative = path.relative_to(base)
        if any(part in SKIP_DIRS or part.startswith(".") for part in relative.parts):
            continue
        if path.is_symlink():
            raise ProjectError(f"{project.package}/{relative.as_posix()} is a symlink; the installer refuses symlinks")
        if path.is_dir():
            continue
        if path.suffix in SKIP_SUFFIXES:
            if path.suffix in (".pyc", ".pyo"):
                continue
            raise ProjectError(f"{project.package}/{relative.as_posix()}: compiled code can't be released (pure Python only)")
        files[f"{project.package}/{relative.as_posix()}"] = path.read_bytes()
    return files


def build_wheel(project: Project, *, extra_files: dict[str, bytes] | None = None) -> tuple[str, bytes]:
    """(file name, bytes) of the extension's wheel. `extra_files` is for tests that need a broken wheel."""
    manifest = project.raw_manifest
    version = manifest.get("version")
    ext_id = manifest.get("id")
    if not isinstance(version, str) or not isinstance(ext_id, str):
        raise ProjectError("safeclick.json needs an id and a version before a build")
    py_version = project.pyproject.get("version")
    if isinstance(py_version, str) and py_version != version:
        raise ProjectError(f"pyproject.toml says version {py_version}, safeclick.json {version}: keep them equal")
    if not (project.package_dir / f"{ENTRY_MODULE}.py").is_file():
        raise ProjectError(f"{project.package}/{ENTRY_MODULE}.py is missing (it defines {ENTRY_ATTRIBUTE})")
    dist = _normalise_dist(project.distribution)
    dist_info = f"{dist}-{version}.dist-info"
    files = package_files(project)
    files.update(extra_files or {})
    licence = project.licence
    metadata = f"Metadata-Version: 2.1\nName: {project.distribution}\nVersion: {version}\n"
    if licence:
        metadata += f"License: {licence}\n"
    files[f"{dist_info}/METADATA"] = metadata.encode("utf-8")
    files[f"{dist_info}/WHEEL"] = (
        f"Wheel-Version: 1.0\nGenerator: {GENERATOR}\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
    ).encode("ascii")
    files.setdefault(
        f"{dist_info}/entry_points.txt",
        f"[{ENTRY_GROUP}]\n{ext_id} = {project.package}.{ENTRY_MODULE}:{ENTRY_ATTRIBUTE}\n".encode("ascii"),
    )
    names = sorted(files)
    record = "".join(f"{name},{_record_hash(files[name])},{len(files[name])}\n" for name in names)
    record += f"{dist_info}/RECORD,,\n"
    files[f"{dist_info}/RECORD"] = record.encode("utf-8")
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        # Package files first, .dist-info last (RECORD at the very end), as wheel tools write them.
        for name in sorted(files, key=lambda n: (n.startswith(dist_info), n == f"{dist_info}/RECORD", n)):
            info = zipfile.ZipInfo(name, date_time=ZIP_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (0o100644 & 0xFFFF) << 16
            info.create_system = 3
            archive.writestr(info, files[name])
    return f"{dist}-{version}-py3-none-any.whl", buffer.getvalue()


def release_json(project: Project, *, wheel_name: str, wheel: bytes, branch: str, commit: str) -> bytes:
    """safeclick-release/1, serialised exactly as SafeClick's tooling serialises it (sorted keys)."""
    version = project.raw_manifest["version"]
    data = {
        "format": RELEASE_FORMAT, "extension": project.raw_manifest["id"], "version": version, "tag": f"v{version}",
        "branch": branch, "commit": commit, "wheel": wheel_name, "wheel_sha256": hashlib.sha256(wheel).hexdigest(),
    }
    return json.dumps(data, sort_keys=True).encode("utf-8")


def write_release(project: Project, out_dir: Path, *, branch: str, commit: str) -> dict[str, Path]:
    """Build into `out_dir` (created if needed; earlier release files there are replaced). Returns {role: path}."""
    out_dir.mkdir(parents=True, exist_ok=True)
    for old in list(out_dir.glob("*.whl")) + [out_dir / n for n in ("release.json", "release.json.sig", "safeclick.json", "SHA256SUMS")]:
        if old.is_file():
            old.unlink()
    wheel_name, wheel = build_wheel(project)
    meta = release_json(project, wheel_name=wheel_name, wheel=wheel, branch=branch, commit=commit)
    manifest_bytes = (project.package_dir / "safeclick.json").read_bytes()
    paths = {"wheel": out_dir / wheel_name, "manifest": out_dir / "safeclick.json", "release": out_dir / "release.json"}
    paths["wheel"].write_bytes(wheel)
    paths["manifest"].write_bytes(manifest_bytes)
    paths["release"].write_bytes(meta)
    sums = "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in (paths["wheel"], paths["manifest"], paths["release"]))
    paths["sums"] = out_dir / "SHA256SUMS"
    paths["sums"].write_text(sums, encoding="ascii", newline="\n")
    return paths


def read_release(out_dir: Path) -> tuple[bytes, str, bytes]:
    """(release.json bytes, wheel name, wheel bytes) from a build folder. Raises ProjectError."""
    release = out_dir / "release.json"
    wheels = sorted(out_dir.glob("*.whl"))
    if not release.is_file() or len(wheels) != 1:
        raise ProjectError(f"{out_dir} holds no single build (run `safeclick-ext build` first)")
    return release.read_bytes(), wheels[0].name, wheels[0].read_bytes()
