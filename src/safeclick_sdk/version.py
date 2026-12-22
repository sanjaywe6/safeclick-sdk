"""SDK contract version and simple compatibility ranges (standard library only)."""

from __future__ import annotations

import re

SDK_VERSION = "1.3.0"

_SEMVER = re.compile(r"^(0|[1-9]\d{0,3})\.(0|[1-9]\d{0,3})\.(0|[1-9]\d{0,3})$")
_BOUND = re.compile(r"^(>=|<)\s*(\S+)$")


def parse_version(value) -> tuple[int, int, int]:
    """`MAJOR.MINOR.PATCH` (no pre-release or build suffix) as a tuple; ValueError otherwise."""
    match = _SEMVER.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise ValueError(f"not a MAJOR.MINOR.PATCH version: {value!r}")
    return tuple(int(part) for part in match.groups())  # type: ignore[return-value]


def parse_range(range_spec) -> tuple[tuple[int, int, int], tuple[int, int, int]]:
    """`>=X.Y.Z,<A.B.C` (both bounds, in this order, lower < upper) as (lower, upper); ValueError otherwise."""
    if not isinstance(range_spec, str) or len(range_spec) > 40:
        raise ValueError("a range is a string like '>=1.0.0,<2.0.0'")
    parts = [part.strip() for part in range_spec.split(",")]
    if len(parts) != 2:
        raise ValueError("a range has exactly two bounds: '>=X.Y.Z,<A.B.C'")
    bounds = [_BOUND.fullmatch(part) for part in parts]
    if bounds[0] is None or bounds[1] is None or bounds[0].group(1) != ">=" or bounds[1].group(1) != "<":
        raise ValueError("a range is '>=X.Y.Z,<A.B.C'")
    lower, upper = parse_version(bounds[0].group(2)), parse_version(bounds[1].group(2))
    if not lower < upper:
        raise ValueError("the lower bound must be below the upper bound")
    return lower, upper


def is_compatible(range_spec, version: str = SDK_VERSION) -> bool:
    """Whether `version` (default: this SDK) is inside `range_spec`. A malformed range is never compatible."""
    try:
        lower, upper = parse_range(range_spec)
        return lower <= parse_version(version) < upper
    except ValueError:
        return False
