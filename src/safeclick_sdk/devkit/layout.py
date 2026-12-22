"""
The release checks SafeClick's console installer makes, reproduced for `safeclick-ext check` and `build`
(standard library only; the signature itself is checked by `devkit.signing`).

Same order, same rules and the same refusal codes as the installer's fetch, signature and manifest steps:

    release.json        format safeclick-release/1; extension, version, tag, branch, commit (40 hex), wheel,
                        wheel_sha256 (64 hex); the wheel is a pure-Python `<dist>-<version>-py3-none-any.whl`
    signature           Ed25519 over the exact release.json bytes; the wheel's SHA-256; tag = version or v<version>;
                        the branch the source follows
    wheel               a valid zip of at most 2000 entries and 200 MiB, no file twice, no absolute path, `..`, `:` or
                        symlink, no `.data` folder, exactly one .dist-info, exactly one `[safeclick.extensions]` entry
                        point inside the wheel, `<package>/safeclick.json` (at most 64 KiB, JSON, no repeated key),
                        no `migrations/` package in an SDK-based extension
    manifest            no dependency on another extension, valid against SafeClick's vocabulary, id and version
                        equal to release.json, TESTING_AUTHORISATION accepted, the SDK range includes SafeClick's SDK

What this can't reproduce, because it depends on the server: whether the extension id or a top-level package name is
already used there (name_clash), whether the version is newer than the installed one (not_newer), the catalogue's
verdict on the build, and whether the tag's commit is on the branch on GitHub (checked from the git repository
instead when `build` runs).
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import zipfile
from dataclasses import dataclass
from pathlib import PurePosixPath

from ..manifest import DEPENDENCY_KEYS, Manifest, ManifestError, load_manifest
from ..version import SDK_VERSION, is_compatible

RELEASE_FORMAT = "safeclick-release/1"
RELEASE_KEYS = ("extension", "version", "tag", "branch", "commit", "wheel", "wheel_sha256")
MAX_SMALL_ASSET = 65536
MAX_WHEEL_ENTRIES = 2000
MAX_WHEEL_UNPACKED = 200 * 1024 * 1024
MAX_MANIFEST_BYTES = 65536
WHEEL_NAME = re.compile(r"^(?P<dist>[A-Za-z0-9_.]+)-(?P<version>[0-9][0-9.]*)-py3-none-any\.whl$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
ENTRY = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*=\s*([A-Za-z_][A-Za-z0-9_.]*):([A-Za-z_][A-Za-z0-9_]*)\s*$")
ENTRY_GROUP = "safeclick.extensions"


class Refusal(Exception):
    """What SafeClick's installer would refuse, with its refusal code."""

    def __init__(self, message: str, code: str):
        super().__init__(message)
        self.message = message
        self.code = code

    def __str__(self) -> str:
        return f"{self.message} [{self.code}]"


@dataclass(frozen=True)
class WheelInfo:
    package: str
    raw_manifest: dict
    top_level: tuple[str, ...]
    django_app: bool
    metadata: dict


def parse_release_json(raw: bytes) -> dict:
    if len(raw) > MAX_SMALL_ASSET:
        raise Refusal("release.json is larger than the installer reads.", "bad_release_file")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise Refusal("release.json is not JSON.", "bad_release_file") from None
    if not isinstance(data, dict) or data.get("format") != RELEASE_FORMAT:
        raise Refusal(f"release.json is not {RELEASE_FORMAT}.", "bad_release_file")
    for key in RELEASE_KEYS:
        if not isinstance(data.get(key), str) or not data[key]:
            raise Refusal(f"release.json has no {key}.", "bad_release_file")
    if not COMMIT.fullmatch(data["commit"]) or not SHA256.fullmatch(data["wheel_sha256"]):
        raise Refusal("release.json has a malformed commit or digest.", "bad_release_file")
    if not WHEEL_NAME.fullmatch(data["wheel"]):
        raise Refusal("Only a pure-Python wheel (...-py3-none-any.whl) can be installed.", "bad_wheel")
    return data


def check_release_facts(release: dict, wheel_name: str, wheel: bytes, *, tag: str | None = None, branch: str | None = None) -> None:
    """The installer's checks of release.json against the wheel, the tag and the branch (not the signature)."""
    if release["wheel"] != wheel_name:
        raise Refusal("The wheel named in release.json is not attached to the release.", "bad_release_file")
    if hashlib.sha256(wheel).hexdigest() != release["wheel_sha256"]:
        raise Refusal("The wheel's SHA-256 differs from the signed release file.", "wheel_hash_mismatch")
    tag = release["tag"] if tag is None else tag
    if release["tag"] != tag or tag not in (release["version"], f"v{release['version']}"):
        raise Refusal("The signed tag and version don't match the release.", "tag_mismatch")
    if branch is not None and release["branch"] != branch:
        raise Refusal(f"The release was built from {release['branch']}, not {branch}.", "wrong_branch")


def _reject_duplicate_keys(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise Refusal(f"The manifest repeats the key {key!r}.", "bad_manifest")
        seen[key] = value
    return seen


def inspect_wheel(wheel_name: str, wheel: bytes, version: str) -> WheelInfo:
    """The installer's reading of the wheel as a zip archive (nothing extracted or run)."""
    match = WHEEL_NAME.fullmatch(wheel_name)
    if match is None:
        raise Refusal("Only a pure-Python wheel (...-py3-none-any.whl) can be installed.", "bad_wheel")
    if match.group("version") != version:
        raise Refusal("The wheel's version differs from the release.", "bad_wheel")
    try:
        archive = zipfile.ZipFile(io.BytesIO(wheel))
        infos = archive.infolist()
    except (zipfile.BadZipFile, ValueError):
        raise Refusal("The wheel is not a valid archive.", "bad_wheel") from None
    if len(infos) > MAX_WHEEL_ENTRIES or sum(i.file_size for i in infos) > MAX_WHEEL_UNPACKED:
        raise Refusal("The wheel is too large.", "bad_wheel")
    names = [i.filename for i in infos]
    if len(set(names)) != len(names):
        raise Refusal("The wheel lists a file twice.", "bad_wheel")
    tops, dist_infos = set(), set()
    for info in infos:
        parts = PurePosixPath(info.filename.replace("\\", "/")).parts
        if (info.filename.startswith(("/", "\\")) or ".." in parts or ":" in info.filename
                or (info.external_attr >> 28) == 0xA or not parts):
            raise Refusal("The wheel contains a path outside its package.", "bad_wheel")
        if parts[0].endswith(".dist-info"):
            dist_infos.add(parts[0])
        elif parts[0].endswith(".data"):
            raise Refusal("The wheel installs scripts or data outside its package; refused.", "bad_wheel")
        else:
            tops.add(parts[0].removesuffix(".py"))
    if len(dist_infos) != 1 or not tops:
        raise Refusal("The wheel must hold exactly one distribution and a package.", "bad_wheel")
    dist_info = dist_infos.pop()
    try:
        entry_points = archive.read(f"{dist_info}/entry_points.txt").decode("utf-8")
        metadata = archive.read(f"{dist_info}/METADATA").decode("utf-8", "replace")
    except (KeyError, UnicodeDecodeError):
        raise Refusal("The wheel declares no SafeClick entry point.", "bad_wheel") from None
    group, entries = None, []
    for line in entry_points.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            group = stripped[1:-1].strip()
        elif stripped and not stripped.startswith("#") and group == ENTRY_GROUP:
            found = ENTRY.fullmatch(line)
            if not found:
                raise Refusal("The SafeClick entry point is malformed.", "bad_wheel")
            entries.append(found.group(2))
    if len(entries) != 1:
        raise Refusal("The wheel must declare exactly one SafeClick entry point.", "bad_wheel")
    package = entries[0].split(".")[0]
    if package not in tops:
        raise Refusal("The entry point is not inside the wheel.", "bad_wheel")
    try:
        raw = archive.read(f"{package}/safeclick.json")
    except KeyError:
        raise Refusal(f"The wheel has no {package}/safeclick.json manifest.", "bad_manifest") from None
    if len(raw) > MAX_MANIFEST_BYTES:
        raise Refusal("The manifest is too large.", "bad_manifest")
    try:
        manifest = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeDecodeError, ValueError):
        raise Refusal("The manifest is not JSON.", "bad_manifest") from None
    django_app = f"{package}/apps.py" in names
    if not django_app and any(n.startswith(f"{package}/migrations/") for n in names):
        raise Refusal("An SDK-based extension may not ship migrations: its data belongs in SafeClick's extension storage.",
                      "migrations_not_allowed")
    if not isinstance(manifest, dict):
        raise Refusal("The manifest is a JSON object.", "bad_manifest")
    meta = {
        line.split(":", 1)[0].strip(): line.split(":", 1)[1].strip()
        for line in metadata.split("\n\n", 1)[0].splitlines() if ":" in line and not line.startswith(" ")
    }
    return WheelInfo(package, manifest, tuple(sorted(tops)), django_app, meta)


def check_manifest(raw: dict, release: dict) -> Manifest:
    """The installer's manifest step (the part that doesn't depend on the server)."""
    declared = sorted(DEPENDENCY_KEYS & set(raw))
    if declared:
        raise Refusal(f"The release declares a dependency on other extensions ({', '.join(declared)}); refused. Shared "
                      "logic belongs in the SDK and network operations in SafeClick.", "extension_dependency")
    try:
        manifest = load_manifest(raw)
    except ManifestError as error:
        raise Refusal(f"The manifest is invalid: {error}", "bad_manifest") from None
    if manifest.id != release["extension"] or manifest.version != release["version"]:
        raise Refusal("The manifest's id or version differs from the signed release file.", "bad_manifest")
    if "TESTING_AUTHORISATION" not in manifest.authorisation:
        raise Refusal("Every extension must accept a testing authorisation.", "bad_manifest")
    if not is_compatible(manifest.sdk):
        raise Refusal(f"The release needs SDK {manifest.sdk}; this SDK is {SDK_VERSION}.", "sdk_incompatible")
    return manifest


def check_release(release_json: bytes, wheel_name: str, wheel: bytes, *, tag: str | None = None,
                  branch: str | None = None) -> tuple[dict, WheelInfo, Manifest]:
    """Every portable installer check of a built release, in the installer's order (the signature apart)."""
    release = parse_release_json(release_json)
    check_release_facts(release, wheel_name, wheel, tag=tag, branch=branch)
    info = inspect_wheel(wheel_name, wheel, release["version"])
    manifest = check_manifest(info.raw_manifest, release)
    return release, info, manifest
