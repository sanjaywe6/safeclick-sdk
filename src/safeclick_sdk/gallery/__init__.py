"""
The block gallery: example view data for every block type, and examples SafeClick must refuse (standard library only).

`valid()` returns name -> view data that passes `safeclick_sdk.validate_view`; `invalid()` returns name ->
{"view": ..., "path": the first problem's path}. The same file is tested by this SDK, by SafeClick's backend (which
validates it with this package) and by SafeClick's frontend renderer, so the three never drift apart. The dev kit's
preview draws it too.
"""

from __future__ import annotations

import hashlib
import json
from importlib import resources

FILE = "views.json"


def raw_bytes() -> bytes:
    return resources.files(__name__).joinpath(FILE).read_bytes()


def sha256() -> str:
    """SHA-256 of the gallery file, for checking that a copy is identical."""
    return hashlib.sha256(raw_bytes()).hexdigest()


def _load() -> dict:
    return json.loads(raw_bytes().decode("utf-8"))


def valid() -> dict:
    return _load()["valid"]


def invalid() -> dict:
    return _load()["invalid"]


__all__ = ["FILE", "invalid", "raw_bytes", "sha256", "valid"]
