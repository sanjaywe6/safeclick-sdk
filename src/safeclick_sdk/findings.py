"""
Building proposed findings (standard library only; since SDK 1.2.0).

A finding rule returns `ProposedFinding`s; SafeClick decides whether they become findings. These builders check what
SafeClick would refuse before it does (severity and category from the public vocabulary, sizes, dedupe keys):

    finding("No DMARC record", "Mail sent in this domain's name can be spoofed...", severity="MEDIUM",
            category="DNS", dedupe_key=dedupe_key("dmarc", "missing"), evidence="record:dmarc")
    severity_for_days(12, [(0, "HIGH"), (14, "MEDIUM"), (30, "LOW")])   # "MEDIUM": first threshold the days are under
"""

from __future__ import annotations

import hashlib
import re

from .rules import ProposedFinding
from .vocabulary import FINDING_CATEGORIES, SEVERITIES

_SAFE = re.compile(r"[^A-Za-z0-9_.:-]+")


class FindingBuildError(ValueError):
    """A finding can't be built: a value SafeClick would refuse."""


def dedupe_key(*parts) -> str:
    """A stable dedupe key from parts ("dmarc", "missing" -> "dmarc:missing"). Unsafe characters become '-'; a key
    longer than 64 characters is shortened with a hash, so it stays stable and unique."""
    if not parts:
        raise FindingBuildError("dedupe_key: at least one part")
    key = ":".join(_SAFE.sub("-", str(p)).strip("-") or "x" for p in parts)
    if len(key) <= 64:
        return key
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]
    return f"{key[:47]}:{digest}"


def finding(title: str, description: str, *, severity: str, category: str, dedupe_key: str, evidence: str = "") -> ProposedFinding:
    """A ProposedFinding, refusing an unknown severity or category (SafeClick would drop it)."""
    if severity not in SEVERITIES:
        raise FindingBuildError(f"severity: one of {sorted(SEVERITIES)}")
    if category not in FINDING_CATEGORIES:
        raise FindingBuildError(f"category: one of {sorted(FINDING_CATEGORIES)}")
    try:
        return ProposedFinding(
            title=title, description=description, severity=severity, category=category, dedupe_key=dedupe_key,
            evidence_reference=evidence,
        )
    except ValueError as error:
        raise FindingBuildError(str(error)) from None


def severity_for_days(days: int | None, thresholds, default: str | None = None) -> str | None:
    """The severity for a number of days left: the first `(limit, severity)` (ascending limits) with days < limit.
    None days (unknown) or days past every limit give `default`."""
    previous = None
    for limit, severity in thresholds:
        if severity not in SEVERITIES or (previous is not None and limit <= previous):
            raise FindingBuildError("thresholds: ascending (limit, severity) pairs with known severities")
        previous = limit
    if days is None:
        return default
    for limit, severity in thresholds:
        if days < limit:
            return severity
    return default


__all__ = ["FindingBuildError", "dedupe_key", "finding", "severity_for_days"]
