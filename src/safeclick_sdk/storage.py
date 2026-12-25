"""
Extension storage (standard library only; since SDK 1.2.0).

An extension keeps its data in SafeClick, not in tables of its own: no models, no migrations, no API endpoints. It
declares the KINDS of record it stores in its manifest (`storage`), each with a version, a payload schema (the same
subset as result schemas, `safeclick_sdk.schema`) and a size cap:

    "storage": [{"kind": "mail_setup", "version": 1, "max_bytes": 8192, "schema": {"type": "object", ...}}]

Writing: a check's `parse()` may return `Record(kind, payload)` items next to its observations. SafeClick validates
each one against its kind (declared, schema, size), then stores it for the organisation, the installation and the
job's asset, stamped with the time SafeClick observed it. A payload equal to the newest stored record of the same
kind and asset only moves that record's `last_observed_at` (and `seen_count`), so history grows only on a change.

Reading: view providers get a `RecordSet` of `StoredRecord`s that SafeClick loaded for the request, queried by kind,
asset and time range (`ViewContext.records`). Retention is set by SafeClick (records older than its retention period
are removed); uninstalling an extension keeps its records. Records written under an earlier `version` of a kind are
kept as they were: read `StoredRecord.version` and convert old payloads when you change a kind's schema.

Payload values are plain JSON that SafeClick re-checks like observations: strings and keys are printable ASCII
(space to `~`, at most 2048 characters; encode international names as punycode), nesting is at most 8 levels deep and
integers stay within +/- 2**53.

`diff()` and `changes()` are the change-detection helpers: what changed between two payloads, and between each
record and the one before it.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Iterable, Mapping

from .schema import SchemaError, validate_schema, validate_value

KIND_PATTERN = re.compile(r"^[a-z][a-z0-9_]{1,39}$")
DEFAULT_MAX_BYTES = 16384
MAX_MAX_BYTES = 65536
MAX_KIND_VERSION = 1000
MAX_RECORDS_PER_RUN = 32  # records one parse() may return
MAX_DEPTH = 8
MAX_TEXT = 2048
_PRINTABLE_ASCII = re.compile(r"^[\x20-\x7e]*$")
_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


class StorageError(ValueError):
    """A storage declaration or a record is invalid."""


@dataclass(frozen=True)
class StorageKind:
    """One kind of record an extension stores (manifest `storage[]`)."""

    kind: str
    version: int
    schema: Mapping[str, Any]
    max_bytes: int = DEFAULT_MAX_BYTES

    def __post_init__(self):
        if not isinstance(self.kind, str) or not KIND_PATTERN.fullmatch(self.kind):
            raise StorageError("kind: lower snake case, 2-40 characters, starting with a letter")
        if type(self.version) is not int or not 1 <= self.version <= MAX_KIND_VERSION:
            raise StorageError(f"version: an integer from 1 to {MAX_KIND_VERSION}")
        if type(self.max_bytes) is not int or not 1 <= self.max_bytes <= MAX_MAX_BYTES:
            raise StorageError(f"max_bytes: an integer from 1 to {MAX_MAX_BYTES}")
        try:
            validate_schema(dict(self.schema), "schema")
        except SchemaError as error:
            raise StorageError(str(error)) from None


def payload_size(payload) -> int:
    """The size SafeClick counts against `max_bytes`: compact JSON, UTF-8."""
    return len(json.dumps(payload, separators=(",", ":"), ensure_ascii=False, allow_nan=False, sort_keys=True).encode("utf-8"))


def record_problems(kind: StorageKind, payload) -> list[str]:
    """Every reason SafeClick would refuse `payload` for `kind` (empty when it would store it)."""
    try:
        size = payload_size(payload)
    except (TypeError, ValueError):
        return ["payload: JSON values only (no NaN or infinity)"]
    if size > kind.max_bytes:
        return [f"payload: {size} bytes, more than this kind's {kind.max_bytes}"]
    plain = _plain_problem(payload, "payload", 0)
    if plain:
        return [plain]
    return validate_value(dict(kind.schema), payload, "payload")


def _text_ok(value: str) -> bool:
    return len(value) <= MAX_TEXT and bool(_PRINTABLE_ASCII.match(value))


def _plain_problem(value, path: str, depth: int) -> str:
    """The first value SafeClick's re-check would refuse ("" when there is none)."""
    if depth > MAX_DEPTH:
        return f"{path}: nested more than {MAX_DEPTH} levels"
    if isinstance(value, str):
        return "" if _text_ok(value) else f"{path}: printable ASCII text of at most {MAX_TEXT} characters"
    if isinstance(value, bool) or value is None or isinstance(value, float):
        return ""
    if isinstance(value, int):
        return "" if -(2**53) <= value <= 2**53 else f"{path}: an integer within +/- 2**53"
    if isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            problem = _plain_problem(item, f"{path}[{index}]", depth + 1)
            if problem:
                return problem
        return ""
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str) or not _text_ok(key):
                return f"{path}: keys are printable ASCII text"
            problem = _plain_problem(item, f"{path}.{key}", depth + 1)
            if problem:
                return problem
        return ""
    return f"{path}: JSON values only"


@dataclass(frozen=True)
class Record:
    """A record a check asks SafeClick to store, for the asset being checked. The kind must be declared."""

    kind: str
    payload: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        if not isinstance(self.kind, str) or not KIND_PATTERN.fullmatch(self.kind):
            raise StorageError("kind: lower snake case, 2-40 characters, starting with a letter")
        if not isinstance(self.payload, Mapping):
            raise StorageError("payload: an object")
        object.__setattr__(self, "payload", MappingProxyType(dict(self.payload)))


def _freeze(value):
    if isinstance(value, Mapping):
        return MappingProxyType({k: _freeze(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(v) for v in value)
    return value


@dataclass(frozen=True)
class StoredRecord:
    """A record as SafeClick stored it. Times are UTC 'YYYY-MM-DDTHH:MM:SSZ'."""

    kind: str
    version: int
    asset_id: str
    observed_at: str  # when this payload was first observed
    payload: Mapping[str, Any]
    last_observed_at: str = ""  # when it was last observed unchanged (= observed_at if only once)
    seen_count: int = 1
    simulated: bool = False

    def __post_init__(self):
        for name in ("observed_at",) + (("last_observed_at",) if self.last_observed_at else ()):
            if not isinstance(getattr(self, name), str) or not _TIMESTAMP.fullmatch(getattr(self, name)):
                raise StorageError(f"{name}: 'YYYY-MM-DDTHH:MM:SSZ'")
        if not self.last_observed_at:
            object.__setattr__(self, "last_observed_at", self.observed_at)
        object.__setattr__(self, "payload", _freeze(self.payload))


class RecordSet:
    """Read-only records, queried in memory. Results are newest first (by `observed_at`)."""

    def __init__(self, records: Iterable[StoredRecord] = ()):
        items = list(records)
        for item in items:
            if not isinstance(item, StoredRecord):
                raise StorageError("a RecordSet holds StoredRecord items only")
        self._records = tuple(sorted(items, key=lambda r: (r.observed_at, r.kind, r.asset_id), reverse=True))

    def __len__(self) -> int:
        return len(self._records)

    def __iter__(self):
        return iter(self._records)

    def kinds(self) -> list[str]:
        return sorted({r.kind for r in self._records})

    def query(self, kind: str | None = None, *, asset_id: str | None = None, since: str | None = None,
              until: str | None = None, limit: int | None = None) -> list[StoredRecord]:
        """Records of `kind` (any kind if None) for `asset_id` (any asset if None) observed in [since, until),
        newest first, at most `limit`."""
        for name, value in (("since", since), ("until", until)):
            if value is not None and (not isinstance(value, str) or not _TIMESTAMP.fullmatch(value)):
                raise StorageError(f"{name}: 'YYYY-MM-DDTHH:MM:SSZ'")
        if limit is not None and (type(limit) is not int or limit < 0):
            raise StorageError("limit: a non-negative integer")
        found = [
            r for r in self._records
            if (kind is None or r.kind == kind)
            and (asset_id is None or r.asset_id == asset_id)
            and (since is None or r.observed_at >= since)
            and (until is None or r.observed_at < until)
        ]
        return found if limit is None else found[:limit]

    def latest(self, kind: str, asset_id: str | None = None) -> StoredRecord | None:
        found = self.query(kind, asset_id=asset_id, limit=1)
        return found[0] if found else None


# ------------------------------------------------------------------------------------------------ change detection


@dataclass(frozen=True)
class Change:
    """One difference between two payloads. `path` is dotted (`records.mx[0]`); `change` is added | removed | changed."""

    path: str
    change: str
    before: Any = None
    after: Any = None


def _thaw(value):
    if isinstance(value, Mapping):
        return {k: _thaw(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_thaw(v) for v in value]
    return value


def diff(before, after, *, path: str = "", max_changes: int = 200) -> list[Change]:
    """What changed from `before` to `after` (JSON-like values). Objects are compared key by key, lists position by
    position; `before=None` means everything was added. At most `max_changes` are returned."""
    out: list[Change] = []

    def walk(old, new, where):
        if len(out) >= max_changes:
            return
        if isinstance(old, dict) and isinstance(new, dict):
            for key in sorted(set(old) | set(new), key=str):
                child = f"{where}.{key}" if where else str(key)
                if key not in new:
                    out.append(Change(child, "removed", before=old[key]))
                elif key not in old:
                    out.append(Change(child, "added", after=new[key]))
                else:
                    walk(old[key], new[key], child)
                if len(out) >= max_changes:
                    return
        elif isinstance(old, list) and isinstance(new, list):
            for index in range(max(len(old), len(new))):
                child = f"{where}[{index}]"
                if index >= len(new):
                    out.append(Change(child, "removed", before=old[index]))
                elif index >= len(old):
                    out.append(Change(child, "added", after=new[index]))
                else:
                    walk(old[index], new[index], child)
                if len(out) >= max_changes:
                    return
        elif old != new or type(old) is not type(new):
            out.append(Change(where or "$", "changed", before=old, after=new))

    old_value, new_value = _thaw(before), _thaw(after)
    if old_value is None and isinstance(new_value, dict):
        return [Change(f"{path}.{k}" if path else str(k), "added", after=v) for k, v in sorted(new_value.items())][:max_changes]
    walk(old_value, new_value, path)
    return out


def changes(records: Iterable[StoredRecord]) -> list[tuple[StoredRecord, list[Change]]]:
    """For records of ONE kind and asset, oldest first: each record with what changed since the one before it (the
    first record's changes are everything it holds). Records of another kind, asset or version are not compared with
    each other: a version change starts a new comparison. Neither are a simulated and a live record (since 1.4.0)."""
    ordered = sorted(records, key=lambda r: r.observed_at)
    result = []
    previous: dict[tuple, StoredRecord] = {}
    for record in ordered:
        key = (record.kind, record.asset_id, record.version, record.simulated)
        before = previous.get(key)
        result.append((record, diff(before.payload if before else None, record.payload)))
        previous[key] = record
    return result


__all__ = [
    "Change", "DEFAULT_MAX_BYTES", "KIND_PATTERN", "MAX_MAX_BYTES", "MAX_RECORDS_PER_RUN", "Record", "RecordSet",
    "StorageError", "StorageKind", "StoredRecord", "changes", "diff", "payload_size", "record_problems",
]
