"""
What a view may know about the checks behind it (standard library only; since SDK 1.4.0).

`ViewContext.checks` holds one `CheckStatus` per asset and check type of the extension, so a view can tell a failed
lookup, a check that never ran and a switched-off module apart, and say when something was last checked.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

SCHEDULES = frozenset({"daily", "weekly", "monthly", "off"})
_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


@dataclass(frozen=True)
class AssetInfo:
    """One of the organisation's own assets that uses the extension."""

    id: str
    name: str
    asset_type: str


@dataclass(frozen=True)
class CheckStatus:
    """The state of one check type on one asset. Times are UTC 'YYYY-MM-DDTHH:MM:SSZ', or "" for never."""

    asset_id: str
    check_type: str  # the manifest's own key, e.g. "MX"
    module_on: bool = True
    schedule: str = "off"  # "daily" | "weekly" | "monthly" | "off"
    last_attempt_at: str = ""
    last_success_at: str = ""
    last_result: str = ""  # the last run's outcome code, e.g. "completed", "operations_failed", "authorisation_denied"
    simulated: bool = True  # whether the last run was simulated
    last_failed: bool | None = None  # whether the last run got nothing; None: judged from the two times above

    def __post_init__(self):
        if self.schedule not in SCHEDULES:
            raise ValueError(f"schedule: one of {sorted(SCHEDULES)}")
        for name in ("last_attempt_at", "last_success_at"):
            value = getattr(self, name)
            if value and (not isinstance(value, str) or not _TIMESTAMP.fullmatch(value)):
                raise ValueError(f"{name}: 'YYYY-MM-DDTHH:MM:SSZ' or empty")

    @property
    def state(self) -> str:
        """One word for a view: "off" (module switched off), "never" (no run yet), "failed" (the last run got nothing;
        what is stored is older), or "ok"."""
        if not self.module_on:
            return "off"
        if not self.last_attempt_at:
            return "never"
        if self.last_failed is not None:  # times are whole seconds: they can't tell two runs in one second apart
            return "failed" if self.last_failed else "ok"
        return "ok" if self.last_success_at and self.last_success_at >= self.last_attempt_at else "failed"


__all__ = ["AssetInfo", "CheckStatus", "SCHEDULES"]
