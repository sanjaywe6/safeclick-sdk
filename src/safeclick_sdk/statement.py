"""
Public-audit statement add-ons (standard library only; since SDK 1.2.0).

SafeClick's public audit lets an organisation have a website it doesn't verify checked passively, once an Owner or
Admin confirms a STATEMENT for that exact website. SafeClick's base statement names no check. An extension whose
public-passive checks may run on that basis declares an ADD-ON in its manifest:

    "statement_addon": {
      "version": "2026-12-22a",
      "text": "Reads the domain's public mail records (MX, SPF and DMARC) from public DNS.",
      "checks": [{"check": "MAIL_SETUP", "operation": "DNS_QUERY", "target_scope": "attested_host"}]
    }

  * `version`: `YYYY-MM-DD` plus a lower-case letter. Change it whenever the text or the checks change: every
    confirmation records the version of each add-on it covered, and a changed add-on needs a new confirmation.
  * `text`: plain text, at most 2000 characters, describing what the checks read and from where.
  * `checks`: exactly the public-passive checks the add-on lets run, each with ONE operation kind the check declares
    and its target scope. The only scope is `attested_host`: the exact website address that was confirmed (no other
    names, no subdomains, no paths).

An extension's checks may use the public-audit basis only through its own add-on; a check that isn't listed always
needs a testing authorisation. `compose()` builds the composite statement SafeClick shows and records: the base
statement followed by each add-on (sorted by extension id) with a generated, exact list of its checks.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

ADDON_VERSION = re.compile(r"^\d{4}-\d{2}-\d{2}[a-z]$")
TARGET_SCOPES = frozenset({"attested_host"})
MAX_ADDON_TEXT = 2000
MAX_ADDON_CHECKS = 20
_TARGET_SCOPE_TEXT = {"attested_host": "the confirmed website address only"}


@dataclass(frozen=True)
class AddonCheck:
    check: str  # the extension's own check-type key (un-namespaced)
    operation: str
    target_scope: str = "attested_host"


@dataclass(frozen=True)
class StatementAddon:
    version: str
    text: str
    checks: tuple[AddonCheck, ...]


@dataclass(frozen=True)
class AddonPart:
    """One add-on as it takes part in a composite: whose it is and which version."""

    extension_id: str
    extension_name: str
    addon: StatementAddon


@dataclass(frozen=True)
class CompositeStatement:
    version: str  # "<base version>" or "<base version>+<extension id>@<add-on version>+..."
    text: str
    sha256: str
    base_version: str
    addon_versions: dict  # extension id -> add-on version


def addon_text(part: AddonPart) -> str:
    """The text one add-on contributes to the composite (its own text and a generated list of its checks)."""
    lines = [f"{part.extension_name} ({part.extension_id}), add-on {part.addon.version}:", part.addon.text, "Checks:"]
    for check in part.addon.checks:
        lines.append(f"- {check.check}: operation {check.operation}, target {_TARGET_SCOPE_TEXT[check.target_scope]}")
    return "\n".join(lines)


def compose(base_version: str, base_text: str, parts) -> CompositeStatement:
    """The composite of the base statement and these add-ons (order-independent: sorted by extension id)."""
    ordered = sorted(parts, key=lambda p: p.extension_id)
    ids = [p.extension_id for p in ordered]
    if len(set(ids)) != len(ids):
        raise ValueError("one add-on per extension")
    version = "+".join([base_version] + [f"{p.extension_id}@{p.addon.version}" for p in ordered])
    text = "\n\n".join([base_text] + [addon_text(p) for p in ordered])
    return CompositeStatement(
        version=version, text=text, sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
        base_version=base_version, addon_versions={p.extension_id: p.addon.version for p in ordered},
    )


__all__ = [
    "ADDON_VERSION", "AddonCheck", "AddonPart", "CompositeStatement", "MAX_ADDON_CHECKS", "MAX_ADDON_TEXT",
    "StatementAddon", "TARGET_SCOPES", "addon_text", "compose",
]
