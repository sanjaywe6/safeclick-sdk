"""
SPF (RFC 7208) and DMARC (RFC 7489) records (standard library only).

    spf = find_spf(txt_values_of_the_domain)      # SpfResult: the one record, or a problem
    spf.record.all_qualifier                       # "-" | "~" | "?" | "+" | None
    spf.record.lookup_count                        # mechanisms that cost a DNS lookup (the limit is 10)
    dmarc = find_dmarc(txt_values_of__dmarc_name)
    dmarc.record.policy                            # "none" | "quarantine" | "reject"

Each parsed record carries `problems`: short, stable codes a finding rule can map to findings (for example
`spf_all_permissive`, `dmarc_policy_none`). Nothing here performs a lookup: `include:` and `redirect=` targets are
returned for the extension to plan further DNS queries if it wants to.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

SPF_MECHANISMS = frozenset({"all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"})
SPF_LOOKUP_MECHANISMS = frozenset({"include", "a", "mx", "ptr", "exists"})
SPF_LOOKUP_LIMIT = 10
DMARC_POLICIES = frozenset({"none", "quarantine", "reject"})
_DMARC_TAG = re.compile(r"^[a-z]{1,10}$")


@dataclass(frozen=True)
class SpfTerm:
    qualifier: str  # "+" (default), "-", "~" or "?" for mechanisms; "" for modifiers
    name: str  # mechanism or modifier name, lower-case
    value: str = ""


@dataclass(frozen=True)
class SpfRecord:
    terms: tuple[SpfTerm, ...]
    problems: tuple[str, ...] = ()

    @property
    def mechanisms(self) -> tuple[SpfTerm, ...]:
        return tuple(t for t in self.terms if t.name in SPF_MECHANISMS)

    @property
    def all_qualifier(self) -> str | None:
        found = [t.qualifier for t in self.terms if t.name == "all"]
        return found[0] if found else None

    @property
    def includes(self) -> tuple[str, ...]:
        return tuple(t.value for t in self.terms if t.name == "include")

    @property
    def redirect(self) -> str | None:
        found = [t.value for t in self.terms if t.name == "redirect"]
        return found[0] if found else None

    @property
    def lookup_count(self) -> int:
        """DNS-querying mechanisms and modifiers in THIS record (nested includes are not followed)."""
        return sum(1 for t in self.terms if t.name in SPF_LOOKUP_MECHANISMS or t.name == "redirect")


@dataclass(frozen=True)
class SpfResult:
    record: SpfRecord | None
    problems: tuple[str, ...] = ()  # spf_missing | spf_multiple_records, plus the record's own problems


def is_spf(text: str) -> bool:
    return isinstance(text, str) and (text.strip().lower() == "v=spf1" or text.strip().lower().startswith("v=spf1 "))


def parse_spf(text: str) -> SpfRecord:
    """One SPF record (`v=spf1 ...`). Unreadable terms are reported as `spf_syntax_error`, not raised."""
    if not is_spf(text):
        return SpfRecord((), ("spf_not_spf",))
    problems: list[str] = []
    terms: list[SpfTerm] = []
    for raw in text.split()[1:]:
        token = raw.strip()
        modifier = re.fullmatch(r"([A-Za-z][A-Za-z0-9_.-]*)=(.*)", token)
        if modifier:
            terms.append(SpfTerm("", modifier.group(1).lower(), modifier.group(2)))
            continue
        qualifier = token[0] if token[:1] in "+-~?" and token[:1] else "+"
        body = token[1:] if token[:1] in ("+", "-", "~", "?") else token
        name, _, value = body.partition(":")
        if "/" in name and not value:
            name, _, cidr = name.partition("/")
            value = "/" + cidr
        name = name.lower()
        if name not in SPF_MECHANISMS:
            problems.append("spf_syntax_error")
            continue
        terms.append(SpfTerm(qualifier, name, value))
    record_terms = tuple(terms)
    names = [t.name for t in record_terms]
    if names.count("redirect") > 1 or names.count("exp") > 1:
        problems.append("spf_syntax_error")
    alls = [t for t in record_terms if t.name == "all"]
    if alls and alls[0].qualifier == "+":
        problems.append("spf_all_permissive")
    if alls and alls[0].qualifier == "?":
        problems.append("spf_all_neutral")
    if not alls and "redirect" not in names:
        problems.append("spf_no_all")
    if "ptr" in names:
        problems.append("spf_ptr_used")
    if sum(1 for t in record_terms if t.name in SPF_LOOKUP_MECHANISMS or t.name == "redirect") > SPF_LOOKUP_LIMIT:
        problems.append("spf_too_many_lookups")
    return SpfRecord(record_terms, tuple(dict.fromkeys(problems)))


def find_spf(txt_values) -> SpfResult:
    """The domain's SPF record among its TXT values (already joined, see helpers.dns.join_txt)."""
    records = [v for v in txt_values if is_spf(v)]
    if not records:
        return SpfResult(None, ("spf_missing",))
    if len(records) > 1:
        return SpfResult(None, ("spf_multiple_records",))
    record = parse_spf(records[0])
    return SpfResult(record, record.problems)


@dataclass(frozen=True)
class DmarcRecord:
    tags: dict = field(default_factory=dict)
    problems: tuple[str, ...] = ()

    @property
    def policy(self) -> str | None:
        return self.tags.get("p")

    @property
    def subdomain_policy(self) -> str | None:
        return self.tags.get("sp", self.tags.get("p"))

    @property
    def percent(self) -> int:
        value = self.tags.get("pct", "100")
        return int(value) if value.isdigit() and int(value) <= 100 else 100

    @property
    def aggregate_reports(self) -> tuple[str, ...]:
        return tuple(u.strip() for u in self.tags.get("rua", "").split(",") if u.strip())


@dataclass(frozen=True)
class DmarcResult:
    record: DmarcRecord | None
    problems: tuple[str, ...] = ()


def is_dmarc(text: str) -> bool:
    return isinstance(text, str) and re.match(r"^\s*v\s*=\s*DMARC1\s*(;|$)", text) is not None


def parse_dmarc(text: str) -> DmarcRecord:
    """One DMARC record (`v=DMARC1; p=...`). Problems are reported, not raised."""
    if not is_dmarc(text):
        return DmarcRecord({}, ("dmarc_not_dmarc",))
    tags: dict = {}
    problems: list[str] = []
    for part in text.split(";"):
        if not part.strip():
            continue
        name, sep, value = part.partition("=")
        name = name.strip().lower()
        if not sep or not _DMARC_TAG.fullmatch(name) or name in tags:
            problems.append("dmarc_syntax_error")
            continue
        tags[name] = value.strip()
    policy = tags.get("p", "").lower()
    if "p" in tags:
        tags["p"] = policy
    if "sp" in tags:
        tags["sp"] = tags["sp"].lower()
    if not policy:
        problems.append("dmarc_policy_missing")
    elif policy not in DMARC_POLICIES:
        problems.append("dmarc_policy_invalid")
    elif policy == "none":
        problems.append("dmarc_policy_none")
    if "sp" in tags and tags["sp"] not in DMARC_POLICIES:
        problems.append("dmarc_subdomain_policy_invalid")
    pct = tags.get("pct")
    if pct is not None and not (pct.isdigit() and int(pct) <= 100):
        problems.append("dmarc_pct_invalid")
    elif pct is not None and int(pct) < 100:
        problems.append("dmarc_pct_partial")
    if not tags.get("rua"):
        problems.append("dmarc_no_aggregate_reports")
    for tag in ("adkim", "aspf"):
        if tag in tags and tags[tag].lower() not in ("r", "s"):
            problems.append("dmarc_alignment_invalid")
    return DmarcRecord(tags, tuple(dict.fromkeys(problems)))


def find_dmarc(txt_values) -> DmarcResult:
    """The DMARC record among the TXT values of `_dmarc.<domain>`."""
    records = [v for v in txt_values if is_dmarc(v)]
    if not records:
        return DmarcResult(None, ("dmarc_missing",))
    if len(records) > 1:
        return DmarcResult(None, ("dmarc_multiple_records",))
    record = parse_dmarc(records[0])
    return DmarcResult(record, record.problems)


__all__ = [
    "DMARC_POLICIES", "DmarcRecord", "DmarcResult", "SPF_LOOKUP_LIMIT", "SpfRecord", "SpfResult", "SpfTerm",
    "find_dmarc", "find_spf", "is_dmarc", "is_spf", "parse_dmarc", "parse_spf",
]
