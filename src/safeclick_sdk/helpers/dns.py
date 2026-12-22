"""
DNS names and record values (standard library only).

    normalise_name("WWW.Example.COM.")            -> "www.example.com"
    parse_mx("10 mail.example.com.")              -> MxRecord(preference=10, exchange="mail.example.com")
    join_txt(['"v=spf1 " "include:_spf.example.com ~all"']) -> "v=spf1 include:_spf.example.com ~all"
    normalise_records("MX", ["20 b.example.com.", "10 a.example.com."]) -> ["10 a.example.com", "20 b.example.com"]

Every parser raises `DnsValueError` for a value it can't read; `normalise_records` sorts and de-duplicates so that two
answers with the same content compare equal (useful with `safeclick_sdk.storage.diff`).
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

RECORD_TYPES = frozenset({"A", "AAAA", "CNAME", "NS", "MX", "TXT", "CAA", "SOA"})
_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_CAA_TAG = re.compile(r"^[A-Za-z0-9]{1,15}$")


class DnsValueError(ValueError):
    """A DNS name or record value can't be read."""


def normalise_name(name: str) -> str:
    """Lower-case, without the trailing dot, international names as punycode. `.` alone (the root) stays `.`."""
    if not isinstance(name, str):
        raise DnsValueError("a name is a string")
    value = name.strip()
    if value == ".":
        return "."
    value = value[:-1] if value.endswith(".") else value
    if not value or len(value) > 253:
        raise DnsValueError("a name has 1-253 characters")
    try:
        value = value.encode("idna").decode("ascii") if not value.isascii() else value
    except UnicodeError:
        raise DnsValueError("not a valid international name") from None
    value = value.lower()
    if not all(_LABEL.fullmatch(label) for label in value.split(".")):
        raise DnsValueError("each label: 1-63 letters, digits, hyphens or underscores, not starting or ending with a hyphen")
    return value


def is_subdomain(name: str, parent: str) -> bool:
    """Whether `name` is `parent` or below it (both normalised first)."""
    child, base = normalise_name(name), normalise_name(parent)
    return child == base or child.endswith("." + base)


def parse_address(value: str, record_type: str = "A") -> str:
    """An A or AAAA value in canonical form (IPv6 compressed)."""
    try:
        address = ipaddress.ip_address(value.strip())
    except (ValueError, AttributeError):
        raise DnsValueError(f"not an IP address for {record_type}") from None
    if (record_type == "A") != (address.version == 4):
        raise DnsValueError(f"{record_type} needs an IPv{'4' if record_type == 'A' else '6'} address")
    return str(address)


@dataclass(frozen=True, order=True)
class MxRecord:
    preference: int
    exchange: str  # "." is a null MX (RFC 7505): the domain accepts no mail

    @property
    def is_null(self) -> bool:
        return self.exchange == "."


def parse_mx(value: str) -> MxRecord:
    parts = value.split() if isinstance(value, str) else []
    if len(parts) != 2 or not parts[0].isdigit() or not 0 <= int(parts[0]) <= 65535:
        raise DnsValueError("MX is '<preference 0-65535> <exchange>'")
    return MxRecord(int(parts[0]), normalise_name(parts[1]))


def join_txt(strings) -> str:
    """One TXT record's text: its character-strings joined. Accepts the presentation form ('"a" "b"'), a list of
    such forms or a list of plain strings."""
    if isinstance(strings, str):
        strings = [strings]
    out = []
    for item in strings:
        if not isinstance(item, str):
            raise DnsValueError("TXT strings are text")
        quoted = re.findall(r'"((?:[^"\\]|\\.)*)"', item)
        if quoted and re.fullmatch(r'\s*(?:"(?:[^"\\]|\\.)*"\s*)+', item):
            out.extend(re.sub(r"\\(.)", r"\1", q) for q in quoted)
        else:
            out.append(item)
    return "".join(out)


@dataclass(frozen=True, order=True)
class CaaRecord:
    flags: int
    tag: str  # issue | issuewild | iodef | ...
    value: str

    @property
    def critical(self) -> bool:
        return bool(self.flags & 128)


def parse_caa(value: str) -> CaaRecord:
    match = re.fullmatch(r'\s*(\d{1,3})\s+(\S+)\s+"?(.*?)"?\s*', value) if isinstance(value, str) else None
    if match is None or int(match.group(1)) > 255 or not _CAA_TAG.fullmatch(match.group(2)):
        raise DnsValueError('CAA is \'<flags 0-255> <tag> "<value>"\'')
    return CaaRecord(int(match.group(1)), match.group(2).lower(), match.group(3))


@dataclass(frozen=True)
class SoaRecord:
    primary: str
    responsible: str
    serial: int
    refresh: int
    retry: int
    expire: int
    minimum: int


def parse_soa(value: str) -> SoaRecord:
    parts = value.split() if isinstance(value, str) else []
    if len(parts) != 7 or not all(p.isdigit() for p in parts[2:]):
        raise DnsValueError("SOA is '<primary> <responsible> <serial> <refresh> <retry> <expire> <minimum>'")
    numbers = [int(p) for p in parts[2:]]
    if any(n > 2**32 - 1 for n in numbers):
        raise DnsValueError("SOA numbers are 32-bit")
    return SoaRecord(normalise_name(parts[0]), normalise_name(parts[1]), *numbers)


def normalise_value(record_type: str, value: str) -> str:
    """One record value in a canonical text form, for comparison."""
    if record_type not in RECORD_TYPES:
        raise DnsValueError(f"record type: one of {sorted(RECORD_TYPES)}")
    if record_type in ("A", "AAAA"):
        return parse_address(value, record_type)
    if record_type in ("CNAME", "NS"):
        return normalise_name(value)
    if record_type == "MX":
        mx = parse_mx(value)
        return f"{mx.preference} {mx.exchange}"
    if record_type == "TXT":
        return join_txt(value)
    if record_type == "CAA":
        caa = parse_caa(value)
        return f'{caa.flags} {caa.tag} "{caa.value}"'
    soa = parse_soa(value)
    return f"{soa.primary} {soa.responsible} {soa.serial} {soa.refresh} {soa.retry} {soa.expire} {soa.minimum}"


def normalise_records(record_type: str, values) -> list[str]:
    """Canonical, de-duplicated and sorted values of one record set (MX by preference, then name)."""
    canonical = {normalise_value(record_type, v) for v in values}
    if record_type == "MX":
        return [f"{m.preference} {m.exchange}" for m in sorted(parse_mx(v) for v in canonical)]
    return sorted(canonical)


__all__ = [
    "CaaRecord", "DnsValueError", "MxRecord", "RECORD_TYPES", "SoaRecord", "is_subdomain", "join_txt", "normalise_name",
    "normalise_records", "normalise_value", "parse_address", "parse_caa", "parse_mx", "parse_soa",
]
