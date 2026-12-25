"""
The check contract (standard library only).

A `Check` turns one asset into operation requests (`plan`) and one validated adapter result into observations
(`parse`). SafeClick calls both in its monitoring worker with a read-only `CheckContext`:
  * `plan` is pure: no I/O, no network, no database. Core runs it under a time and size limit and drops the whole job
    if it misbehaves; every request it returns must use an operation kind the manifest declares for this check type.
  * `parse` receives the adapter result only after Core has validated it against the check type's `result_schema` and
    applied its own sanitising. It returns observations, and since SDK 1.2.0 it may also return
    `safeclick_sdk.storage.Record` items (kinds declared in the manifest's `storage`); SafeClick validates and stores
    both for the organisation. An extension never receives a database handle here.
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Mapping

from .operations import OperationRequest
from .reference import ReferenceData

MODES = frozenset({"simulated", "offline", "live"})
_OBSERVATION_KEY = re.compile(r"^[a-z][a-z0-9_.:-]{0,63}$")
CONFIDENCES = frozenset({"high", "medium", "low"})


@dataclass(frozen=True)
class AssetSnapshot:
    """What a check may know about the asset: a copy, taken by Core, of the organisation's own asset."""

    id: str
    asset_type: str
    identifier: str  # the host name for DOMAIN / SUBDOMAIN assets
    verified: bool


@dataclass(frozen=True)
class CheckLimits:
    max_operations: int = 20
    max_observations: int = 64
    plan_seconds: float = 1.0
    max_result_bytes: int = 65536


@dataclass(frozen=True)
class CheckContext:
    """Read-only facts Core supplies to plan/parse/evaluate. Nothing here grants anything."""

    organisation_id: str
    asset: AssetSnapshot
    mode: str  # "simulated" | "offline" | "live"
    limits: CheckLimits = CheckLimits()
    # Since 1.4.0, for finding rules only ("" and an empty set in plan and parse, which are pure):
    now: str = ""  # the time of the evaluation, 'YYYY-MM-DDTHH:MM:SSZ'
    reference: ReferenceData = ReferenceData()  # known flaws of the manifest's reference_products

    def __post_init__(self):
        if self.mode not in MODES:
            raise ValueError(f"mode: one of {sorted(MODES)}")


@dataclass(frozen=True)
class Observation:
    """One fact a check observed. `key` identifies it within the asset and check type (e.g. `record:mx`)."""

    key: str
    data: Mapping[str, Any] = field(default_factory=dict)
    confidence: str = "high"

    def __post_init__(self):
        if not isinstance(self.key, str) or not _OBSERVATION_KEY.fullmatch(self.key):
            raise ValueError("key: lower-case, 1-64 characters (letters, digits, _ . : -), starting with a letter")
        if not isinstance(self.data, Mapping):
            raise ValueError("data: an object")
        if self.confidence not in CONFIDENCES:
            raise ValueError(f"confidence: one of {sorted(CONFIDENCES)}")
        object.__setattr__(self, "data", MappingProxyType(dict(self.data)))


class Check(ABC):
    """Implemented by an extension for each check type it declares (manifest `check_types[].check`)."""

    @abstractmethod
    def plan(self, target: AssetSnapshot, context: CheckContext) -> list[OperationRequest]:
        """Pure: the operations to perform for `target`. No I/O."""

    @abstractmethod
    def parse(self, request: OperationRequest, validated_result: Mapping[str, Any], context: CheckContext) -> list:
        """Observations (and, since SDK 1.2.0, storage Records) from one operation's validated result. No I/O."""
