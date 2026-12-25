"""
Known-flaws reference data for finding rules (standard library only; since SDK 1.4.0).

SafeClick keeps versioned sets of publicly known flaws (product, affected versions, fixed version, severity, link id). A
manifest names the products its rules need in `reference_products`; a rule reads them from `context.reference` and never
sees anything else. There is no network call and no way to ask for another product.

    lookup = context.reference.lookup("jquery", "3.4.1")
    if lookup.status == "affected": ...          # lookup.flaws, worst first
    elif lookup.status == "none_known": ...      # the set covers the product and lists nothing for this version
    else: ...                                    # "not_assessed": lookup.reason says why

`not_assessed` NEVER means "no flaws": there is no set, the set is old, it doesn't cover the product, the manifest didn't
declare it, or the version can't be read. Say so instead of showing a pass. SafeClick follows the same rule: when a rule's
lookup found no set, an old one or an uncovered product, findings that rule raised earlier stay open instead of being
resolved.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Iterable

PRODUCT_PATTERN = re.compile(r"^[a-z][a-z0-9-]{1,39}$")
LINK_ID_PATTERN = re.compile(r"^[A-Z][A-Za-z0-9-]{2,39}$")  # e.g. CVE-2020-11022: an id, never a URL
_VERSION = re.compile(r"^(\d{1,9}(?:\.\d{1,9}){0,3})([a-z]\d{0,3})?$")
STATUSES = frozenset({"current", "old", "missing"})
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL")
MAX_PRODUCTS = 50
MAX_AGE_DAYS = 45  # a set published longer ago than this is "old": nothing is assessed with it


def version_key(value) -> tuple | None:
    """A comparable form of `1.2`, `3.4.1` or `1.1.1k` (at most four numbers and one letter suffix, which sorts after the
    plain version). None for anything else, such as a pre-release: it can't be compared safely."""
    match = _VERSION.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        return None
    numbers = [int(part) for part in match.group(1).split(".")]
    suffix = match.group(2) or ""
    return (*numbers, *([0] * (4 - len(numbers))), suffix[:1], int(suffix[1:] or 0))


@dataclass(frozen=True)
class KnownFlaw:
    product: str
    affected_from: str  # the first affected version; "" = from the beginning
    affected_before: str  # the first version that is NOT affected; "" = every later version
    fixed_version: str  # "" = no fixed version is known
    severity: str
    link_id: str

    def __post_init__(self):
        if not isinstance(self.product, str) or not PRODUCT_PATTERN.fullmatch(self.product):
            raise ValueError("product: lower-case letters, digits and -, 2-40 characters")
        for name in ("affected_from", "affected_before", "fixed_version"):
            value = getattr(self, name)
            if value != "" and version_key(value) is None:
                raise ValueError(f"{name}: a plain version such as 3.4.1, or empty")
        if self.affected_from and self.affected_before and not version_key(self.affected_from) < version_key(self.affected_before):
            raise ValueError("affected_before: later than affected_from")
        if self.severity not in SEVERITIES:
            raise ValueError(f"severity: one of {list(SEVERITIES)}")
        if not isinstance(self.link_id, str) or not LINK_ID_PATTERN.fullmatch(self.link_id):
            raise ValueError("link_id: an identifier such as CVE-2020-11022")

    def affects(self, version: str) -> bool:
        key = version_key(version)
        if key is None:
            return False
        return (not self.affected_from or key >= version_key(self.affected_from)) and (
            not self.affected_before or key < version_key(self.affected_before)
        )


@dataclass(frozen=True)
class FlawLookup:
    status: str  # "affected" | "none_known" | "not_assessed"
    flaws: tuple[KnownFlaw, ...] = ()  # worst first; empty unless affected
    reason: str = ""  # why it wasn't assessed: no_data | old_data | not_declared | not_covered | version_unreadable


@dataclass(frozen=True)
class ReferenceData:
    """What a rule may read. The default (no set) answers `not_assessed` to everything."""

    status: str = "missing"  # "current" | "old" | "missing"
    version: str = ""  # the set's version, for display
    published_at: str = ""  # 'YYYY-MM-DDTHH:MM:SSZ'
    declared: tuple[str, ...] = ()  # the manifest's reference_products
    covered: tuple[str, ...] = ()  # those of them this set covers
    flaws: tuple[KnownFlaw, ...] = ()  # of the covered products only
    _gaps: set = field(default_factory=set, init=False, repr=False, compare=False)

    def __post_init__(self):
        if self.status not in STATUSES:
            raise ValueError(f"status: one of {sorted(STATUSES)}")

    @property
    def incomplete(self) -> bool:
        """Whether a lookup so far couldn't be assessed because of the set itself (SafeClick reads this after a rule ran:
        it then resolves none of that rule's findings)."""
        return bool(self._gaps)

    def lookup(self, product: str, version: str) -> FlawLookup:
        reason = ""
        if product not in self.declared:
            reason = "not_declared"
        elif self.status == "missing":
            reason = "no_data"
        elif self.status == "old":
            reason = "old_data"
        elif product not in self.covered:
            reason = "not_covered"
        elif version_key(version) is None:
            reason = "version_unreadable"
        if reason in ("no_data", "old_data", "not_covered"):
            self._gaps.add(reason)
        if reason:
            return FlawLookup("not_assessed", reason=reason)
        found = sorted((f for f in self.flaws if f.product == product and f.affects(version)),
                       key=lambda f: (SEVERITIES.index(f.severity), f.link_id))
        return FlawLookup("affected", tuple(found)) if found else FlawLookup("none_known")


def reference_for(declared: Iterable[str], *, status: str, version: str = "", published_at: str = "",
                  covered: Iterable[str] = (), flaws: Iterable[KnownFlaw] = ()) -> ReferenceData:
    """The part of a set an extension may read: only the products it declared, and nothing from an old or missing set."""
    declared = tuple(declared)
    if status != "current":
        return ReferenceData(status=status, version=version, published_at=published_at, declared=declared)
    allowed = tuple(p for p in covered if p in declared)
    return ReferenceData(status, version, published_at, declared, allowed, tuple(f for f in flaws if f.product in allowed))


__all__ = ["FlawLookup", "KnownFlaw", "MAX_PRODUCTS", "PRODUCT_PATTERN", "ReferenceData", "reference_for", "version_key"]
