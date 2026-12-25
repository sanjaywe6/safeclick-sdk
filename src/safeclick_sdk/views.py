"""
View blocks: how an extension's screens are described (standard library only; since SDK 1.2.0).

An extension never ships JavaScript, HTML or CSS. A view provider returns VIEW DATA: a small JSON object made of a
fixed set of blocks, and SafeClick draws it in its own style (light and dark). SafeClick validates every response
with `validate_view` before drawing it; an invalid one is refused, logged and shown as a neutral "This view couldn't
be shown". A new block type, or a new field, is a new SDK version.

    {"schema_version": 1, "blocks": [{"type": "notice", "tone": "info", "text": "Checked daily."}, ...]}

Rules for every block:
  * Text only. Strings are shown as plain text, never as HTML: control characters and anything that looks like an
    HTML tag (`<b>`, `</`, `<!--`) are refused. Every string has a length limit.
  * Links point only to SafeClick's own pages: `{"label": "...", "to": "/dashboard/..."}`, an absolute path below
    `/dashboard` with plain segments (no scheme, host, query, fragment, `..` or `//`).
  * Sizes are capped: at most MAX_BLOCKS blocks and MAX_VIEW_BYTES of compact JSON per view, and per block the counts
    in this module (cards, items, columns, rows, entries, series, points).

Placements (declared per view in the manifest, `views[].placement`):
  * `asset_tab`: a tab on an asset's page (the provider gets that asset);
  * `dashboard_card`: a card on the organisation's dashboard;
  * `extension_page`: a page of its own, under the extension's navigation entry.
"""

from __future__ import annotations

import json
import math
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

from .checks import AssetSnapshot
from .status import AssetInfo, CheckStatus
from .storage import RecordSet

VIEW_SCHEMA_VERSION = 1
PLACEMENTS = frozenset({"asset_tab", "dashboard_card", "extension_page"})
BLOCK_TYPES = (
    "summary_cards", "key_value", "table", "timeline", "checklist", "time_series", "empty_state", "notice",
)
# Status of a card, item, row or entry: drawn as a coloured marker with a text label (never colour alone).
STATUSES = frozenset({"good", "warning", "critical", "info", "neutral", "unknown"})
# Status of a checklist item.
CHECK_STATUSES = frozenset({"pass", "fail", "warning", "unknown", "not_assessed"})
NOTICE_TONES = frozenset({"info", "success", "warning", "critical"})

MAX_VIEW_BYTES = 65536
MAX_BLOCKS = 20
MAX_CARDS = 8
MAX_ITEMS = 50
MAX_COLUMNS = 8
MAX_ROWS = 200
MAX_ENTRIES = 100
MAX_SERIES = 4
MAX_POINTS = 200

SHORT, MEDIUM, LONG = 80, 200, 1000
VALUE = 500  # a table cell or key-value value
CARD_VALUE = 40
UNIT = 20

INTERNAL_ROUTE = re.compile(r"^/dashboard(?:/[A-Za-z0-9_~-][A-Za-z0-9._~-]{0,79}){0,8}/?$")
_COLUMN_KEY = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029]")
_HTML_LIKE = re.compile(r"<\s*[A-Za-z/!?]")


class ViewError(ValueError):
    """A view provider's response is not valid view data. `problems` lists every `path: problem` found."""

    def __init__(self, problems: list[str]):
        super().__init__("; ".join(problems[:5]))
        self.problems = problems


class _Check:
    def __init__(self):
        self.problems: list[str] = []

    def fail(self, path: str, message: str) -> None:
        if len(self.problems) < 50:
            self.problems.append(f"{path}: {message}")

    def keys(self, value, path: str, required: set[str], optional: set[str]) -> bool:
        if not isinstance(value, dict):
            self.fail(path, "an object")
            return False
        ok = True
        for key in sorted(set(value) - required - optional, key=str):
            self.fail(f"{path}.{str(key)[:40]}", "unknown key")
            ok = False
        for key in sorted(required - set(value)):
            self.fail(f"{path}.{key}", "required")
            ok = False
        return ok

    def text(self, value, path: str, limit: int, *, multiline: bool = False) -> None:
        if not isinstance(value, str) or not value.strip():
            self.fail(path, "a non-empty string")
        elif len(value) > limit:
            self.fail(path, f"at most {limit} characters")
        elif _CONTROL.search(value.replace("\n", "") if multiline else value) or (not multiline and "\n" in value):
            self.fail(path, "control characters are not allowed" + ("" if multiline else " (no line breaks)"))
        elif _HTML_LIKE.search(value):
            self.fail(path, "text only: HTML is not allowed")

    def optional_text(self, data: dict, key: str, path: str, limit: int, *, multiline: bool = False) -> None:
        if key in data:
            self.text(data[key], f"{path}.{key}", limit, multiline=multiline)

    def choice(self, value, path: str, allowed: frozenset[str]) -> None:
        if not isinstance(value, str) or value not in allowed:
            self.fail(path, f"one of {sorted(allowed)}")

    def optional_status(self, data: dict, path: str) -> None:
        if "status" in data:
            self.choice(data["status"], f"{path}.status", STATUSES)

    def link(self, data: dict, path: str) -> None:
        if "link" not in data:
            return
        link = data["link"]
        if self.keys(link, f"{path}.link", {"label", "to"}, set()):
            self.text(link["label"], f"{path}.link.label", SHORT)
            to = link["to"]
            if not isinstance(to, str) or not INTERNAL_ROUTE.fullmatch(to) or "//" in to:
                self.fail(f"{path}.link.to", "an internal SafeClick path below /dashboard (no scheme, host, query or ..)")

    def items(self, value, path: str, limit: int, *, allow_empty: bool = False) -> list:
        if not isinstance(value, list):
            self.fail(path, "a list")
            return []
        if not value and not allow_empty:
            self.fail(path, "must not be empty")
        if len(value) > limit:
            self.fail(path, f"at most {limit} entries")
            return []
        return value

    def timestamp(self, value, path: str, *, date_allowed: bool = False) -> None:
        if not isinstance(value, str) or not (_TIMESTAMP.fullmatch(value) or (date_allowed and _DATE.fullmatch(value))):
            what = "a UTC time 'YYYY-MM-DDTHH:MM:SSZ'" + (" or a date 'YYYY-MM-DD'" if date_allowed else "")
            self.fail(path, what)


def _summary_cards(c: _Check, block: dict, path: str) -> None:
    if not c.keys(block, path, {"type", "cards"}, {"title"}):
        return
    c.optional_text(block, "title", path, MEDIUM)
    for i, card in enumerate(c.items(block["cards"], f"{path}.cards", MAX_CARDS)):
        where = f"{path}.cards[{i}]"
        if c.keys(card, where, {"title", "value"}, {"status", "detail", "link"}):
            c.text(card["title"], f"{where}.title", SHORT)
            c.text(card["value"], f"{where}.value", CARD_VALUE)
            c.optional_status(card, where)
            c.optional_text(card, "detail", where, MEDIUM)
            c.link(card, where)


def _key_value(c: _Check, block: dict, path: str) -> None:
    if not c.keys(block, path, {"type", "items"}, {"title"}):
        return
    c.optional_text(block, "title", path, MEDIUM)
    for i, item in enumerate(c.items(block["items"], f"{path}.items", MAX_ITEMS)):
        where = f"{path}.items[{i}]"
        if c.keys(item, where, {"label", "value"}, {"status", "link"}):
            c.text(item["label"], f"{where}.label", SHORT)
            c.text(item["value"], f"{where}.value", VALUE)
            c.optional_status(item, where)
            c.link(item, where)


def _table(c: _Check, block: dict, path: str) -> None:
    if not c.keys(block, path, {"type", "columns", "rows"}, {"title", "status_column"}):
        return
    c.optional_text(block, "title", path, MEDIUM)
    if "status_column" in block and not isinstance(block["status_column"], bool):
        c.fail(f"{path}.status_column", "true or false")
    column_keys: list[str] = []
    for i, column in enumerate(c.items(block["columns"], f"{path}.columns", MAX_COLUMNS)):
        where = f"{path}.columns[{i}]"
        if c.keys(column, where, {"key", "label"}, set()):
            key = column["key"]
            if not isinstance(key, str) or not _COLUMN_KEY.fullmatch(key):
                c.fail(f"{where}.key", "lower snake case, 1-32 characters")
            elif key in column_keys:
                c.fail(f"{where}.key", f"duplicate column {key!r}")
            else:
                column_keys.append(key)
            c.text(column["label"], f"{where}.label", SHORT)
    for i, row in enumerate(c.items(block["rows"], f"{path}.rows", MAX_ROWS, allow_empty=True)):
        where = f"{path}.rows[{i}]"
        if c.keys(row, where, {"cells"}, {"status", "link"}):
            cells = row["cells"]
            if not isinstance(cells, dict):
                c.fail(f"{where}.cells", "an object of column key -> text")
            else:
                for key, value in cells.items():
                    if key not in column_keys:
                        c.fail(f"{where}.cells.{str(key)[:32]}", "not one of the table's columns")
                    else:
                        c.text(value, f"{where}.cells.{key}", VALUE)
            c.optional_status(row, where)
            c.link(row, where)


def _timeline(c: _Check, block: dict, path: str) -> None:
    if not c.keys(block, path, {"type", "entries"}, {"title"}):
        return
    c.optional_text(block, "title", path, MEDIUM)
    for i, entry in enumerate(c.items(block["entries"], f"{path}.entries", MAX_ENTRIES)):
        where = f"{path}.entries[{i}]"
        if c.keys(entry, where, {"at", "title"}, {"detail", "status", "link"}):
            c.timestamp(entry["at"], f"{where}.at")
            c.text(entry["title"], f"{where}.title", MEDIUM)
            c.optional_text(entry, "detail", where, LONG, multiline=True)
            c.optional_status(entry, where)
            c.link(entry, where)


def _checklist(c: _Check, block: dict, path: str) -> None:
    if not c.keys(block, path, {"type", "items"}, {"title"}):
        return
    c.optional_text(block, "title", path, MEDIUM)
    for i, item in enumerate(c.items(block["items"], f"{path}.items", MAX_ITEMS)):
        where = f"{path}.items[{i}]"
        if c.keys(item, where, {"label", "status"}, {"detail", "link"}):
            c.text(item["label"], f"{where}.label", MEDIUM)
            c.choice(item["status"], f"{where}.status", CHECK_STATUSES)
            c.optional_text(item, "detail", where, LONG, multiline=True)
            c.link(item, where)


def _time_series(c: _Check, block: dict, path: str) -> None:
    if not c.keys(block, path, {"type", "series"}, {"title", "unit"}):
        return
    c.optional_text(block, "title", path, MEDIUM)
    c.optional_text(block, "unit", path, UNIT)
    for i, series in enumerate(c.items(block["series"], f"{path}.series", MAX_SERIES)):
        where = f"{path}.series[{i}]"
        if not c.keys(series, where, {"label", "points"}, set()):
            continue
        c.text(series["label"], f"{where}.label", SHORT)
        previous = None
        for j, point in enumerate(c.items(series["points"], f"{where}.points", MAX_POINTS)):
            at = f"{where}.points[{j}]"
            if not c.keys(point, at, {"at", "value"}, set()):
                continue
            c.timestamp(point["at"], f"{at}.at", date_allowed=True)
            value = point["value"]
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or abs(value) > 1e15:
                c.fail(f"{at}.value", "a finite number")
            if isinstance(point["at"], str):
                if previous is not None and point["at"] <= previous:
                    c.fail(f"{at}.at", "points must be in ascending time order")
                previous = point["at"]


def _empty_state(c: _Check, block: dict, path: str) -> None:
    if c.keys(block, path, {"type", "title"}, {"detail"}):
        c.text(block["title"], f"{path}.title", MEDIUM)
        c.optional_text(block, "detail", path, LONG, multiline=True)


def _notice(c: _Check, block: dict, path: str) -> None:
    if c.keys(block, path, {"type", "tone", "text"}, {"title"}):
        c.choice(block["tone"], f"{path}.tone", NOTICE_TONES)
        c.optional_text(block, "title", path, MEDIUM)
        c.text(block["text"], f"{path}.text", LONG, multiline=True)


_BLOCKS = {
    "summary_cards": _summary_cards, "key_value": _key_value, "table": _table, "timeline": _timeline,
    "checklist": _checklist, "time_series": _time_series, "empty_state": _empty_state, "notice": _notice,
}


def view_problems(data: Any) -> list[str]:
    """Every way `data` breaks the view schema, as `path: problem` strings (empty when it is valid)."""
    c = _Check()
    try:
        size = len(json.dumps(data, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8"))
    except (TypeError, ValueError):
        return ["$: JSON values only (no NaN or infinity)"]
    if size > MAX_VIEW_BYTES:
        return [f"$: larger than {MAX_VIEW_BYTES} bytes"]
    if not c.keys(data, "$", {"schema_version", "blocks"}, set()):
        return c.problems
    version = data["schema_version"]
    if type(version) is not int or version != VIEW_SCHEMA_VERSION:
        c.fail("$.schema_version", f"must be {VIEW_SCHEMA_VERSION}")
    for i, block in enumerate(c.items(data["blocks"], "$.blocks", MAX_BLOCKS)):
        where = f"$.blocks[{i}]"
        kind = block.get("type") if isinstance(block, dict) else None
        if kind not in _BLOCKS:
            c.fail(f"{where}.type", f"one of {list(BLOCK_TYPES)}")
            continue
        _BLOCKS[kind](c, block, where)
    return c.problems


def validate_view(data: Any) -> dict:
    """`data` if it is valid view data, else ViewError (with every problem found)."""
    problems = view_problems(data)
    if problems:
        raise ViewError(problems)
    return data


@dataclass(frozen=True)
class ViewContext:
    """What SafeClick hands a view provider: copies only, nothing that grants anything.

    `asset` is set for `asset_tab` views (the organisation's own asset) and None otherwise. `records` holds the stored
    records of the kinds the view declares in `views[].reads` (for that asset, or for every asset of the organisation
    the extension covers), newest first, already loaded: a provider never queries anything itself. `now` is the time
    of the request ('YYYY-MM-DDTHH:MM:SSZ').

    Since 1.4.0: `checks` is the state of the extension's checks on that asset (or on every asset using the extension);
    `assets` lists those assets for an `extension_page` view and is empty otherwise. `records` always includes the
    newest record of every kind and asset before older history; `records_limited` is True when even those didn't all
    fit, so something current is missing and the view should say so. `simulated` is True while what is shown comes
    from simulated runs."""

    organisation_id: str
    extension_id: str
    view_key: str
    placement: str
    now: str
    records: RecordSet
    asset: AssetSnapshot | None = None
    checks: tuple[CheckStatus, ...] = ()
    assets: tuple[AssetInfo, ...] = ()
    records_limited: bool = False
    simulated: bool = True

    def __post_init__(self):
        if self.placement not in PLACEMENTS:
            raise ValueError(f"placement: one of {sorted(PLACEMENTS)}")

    def check_status(self, check_type: str, asset_id: str | None = None) -> CheckStatus | None:
        """The status of one check type (the manifest's key) on `asset_id` (default: the view's own asset), or None."""
        wanted = asset_id if asset_id is not None else (self.asset.id if self.asset else None)
        return next((c for c in self.checks if c.check_type == check_type and c.asset_id == wanted), None)


class ViewProvider(ABC):
    """Implemented by an extension for each view it declares (manifest `views[].provider`)."""

    @abstractmethod
    def render(self, context: ViewContext) -> dict:
        """View data for `context` (see the module documentation). Pure: no I/O, no network, no database."""


__all__ = [
    "BLOCK_TYPES", "CHECK_STATUSES", "INTERNAL_ROUTE", "MAX_BLOCKS", "MAX_VIEW_BYTES", "NOTICE_TONES", "PLACEMENTS",
    "STATUSES", "VIEW_SCHEMA_VERSION", "ViewContext", "ViewError", "ViewProvider", "validate_view", "view_problems",
]
