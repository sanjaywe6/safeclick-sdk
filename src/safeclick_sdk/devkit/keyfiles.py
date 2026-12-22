"""
Private keys never sit in an extension's tree (dev kit only, standard library only).

The release-signing key belongs in the GitHub repository secret and nowhere else. `safeclick-ext check` and
`safeclick-ext build` (always, even with `--skip-check`) refuse a project folder that holds a private key file, and
`check --release` refuses a release folder or wheel that holds one. A file counts as a private key file when:

  - it is named like the file `safeclick-ext keygen` writes (`safeclick-release-key.pem`), or its name ends in `.key`;
  - or its content holds a PEM private-key block (PKCS#8, encrypted PKCS#8, RSA, EC, DSA, OpenSSH, ...), whatever its
    name. A `.pem` holding only certificates or a public key is fine.

Everything under the folder is scanned except `.git` (whose objects are compressed: a key committed earlier must be
removed from the history, which this can't see). A file that can't be read is reported too (fail closed). Files over
`MAX_SCANNED_BYTES` are checked by name only. Reports name the file, never its content.
"""

from __future__ import annotations

import os
import re
import zipfile
from pathlib import Path

DEFAULT_KEY_FILE = "safeclick-release-key.pem"  # what `safeclick-ext keygen` writes by default
KEY_SUFFIXES = frozenset({".key"})
PRIVATE_KEY_PEM = re.compile(rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")
MAX_SCANNED_BYTES = 4 * 1024 * 1024
SKIP_DIRS = frozenset({".git"})
CODE = "private_key_file"


def _named_like_a_key(name: str) -> bool:
    lowered = name.lower()
    return lowered == DEFAULT_KEY_FILE or os.path.splitext(lowered)[1] in KEY_SUFFIXES


def holds_private_key(data: bytes) -> bool:
    return PRIVATE_KEY_PEM.search(data) is not None


def private_key_files(root: str | Path) -> list[str]:
    """Paths (relative, `/`-separated) of the private key files under `root`, with the reason for unreadable ones."""
    root = Path(root)
    found = []
    for directory, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            path = Path(directory) / name
            relative = path.relative_to(root).as_posix()
            if _named_like_a_key(name):
                found.append(relative)
                continue
            try:
                if path.stat().st_size > MAX_SCANNED_BYTES:
                    continue
                if holds_private_key(path.read_bytes()):
                    found.append(relative)
            except OSError:
                found.append(f"{relative} (couldn't be read to rule out a private key)")
    return found


def private_keys_in_wheel(wheel: bytes) -> list[str]:
    """Entries of a wheel that are private key files (by name or content)."""
    import io

    found = []
    with zipfile.ZipFile(io.BytesIO(wheel)) as archive:
        for info in archive.infolist():
            if info.is_dir():
                continue
            name = info.filename.rsplit("/", 1)[-1]
            if _named_like_a_key(name) or (info.file_size <= MAX_SCANNED_BYTES and holds_private_key(archive.read(info))):
                found.append(info.filename)
    return found


def refusals(paths: list[str], where: str) -> list[str]:
    from .signing import SECRET_NAME

    return [f"{path}: a private key file in {where}. Move it out of the folder and delete it: the release key belongs "
            f"only in the GitHub secret {SECRET_NAME} [{CODE}]" for path in paths]
