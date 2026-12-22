"""
The finding-rule contract (standard library only).

A `FindingRule` reads evidence (the current observations of its check type for one asset) and PROPOSES findings. It
never writes one: Core's findings engine deduplicates, creates, resolves and reopens findings, stamps the owning
extension, respects accepted risks and audits the change. An exception in a rule is logged and skipped; it can't break
Core's evaluation of other rules.
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Sequence

from .checks import CheckContext, Observation

_DEDUPE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")


@dataclass(frozen=True)
class ProposedFinding:
    title: str
    description: str
    severity: str  # one of Core's severities; checked by Core
    category: str  # one of Core's finding categories; checked by Core
    dedupe_key: str  # stable for "the same problem on the same asset"
    evidence_reference: str = ""  # an observation key the finding rests on

    def __post_init__(self):
        for name, limit in (("title", 200), ("description", 2000)):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip() or len(value) > limit:
                raise ValueError(f"{name}: a non-empty string of at most {limit} characters")
        for name in ("severity", "category"):
            if not isinstance(getattr(self, name), str) or not getattr(self, name):
                raise ValueError(f"{name}: required")
        if not isinstance(self.dedupe_key, str) or not _DEDUPE.fullmatch(self.dedupe_key):
            raise ValueError("dedupe_key: 1-64 characters (letters, digits, _ . : -)")
        if not isinstance(self.evidence_reference, str) or len(self.evidence_reference) > 64:
            raise ValueError("evidence_reference: at most 64 characters")


class FindingRule(ABC):
    """Implemented by an extension for each rule it declares (manifest `finding_rules[].rule`)."""

    @abstractmethod
    def evaluate(self, evidence: Sequence[Observation], context: CheckContext) -> list[ProposedFinding]:
        """Findings this evidence supports now (an empty list means: no problem). No I/O."""


