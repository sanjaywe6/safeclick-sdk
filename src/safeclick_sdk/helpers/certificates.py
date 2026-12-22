"""
Certificate fields (standard library only; never imports `cryptography`).

SafeClick parses certificates itself, inside its executor, and hands an extension's adapter a small dict of allow-listed
fields (what `TLS_CERTIFICATE_FETCH` returns):

    {"fingerprint_sha256": "...", "serial": "...", "subject": "CN=www.example.com", "subject_cn": "www.example.com",
     "issuer": "CN=Example CA,O=Example", "issuer_cn": "Example CA", "issuer_o": "Example",
     "not_before": "2026-01-01T00:00:00Z", "not_after": "2026-04-01T00:00:00Z",
     "signature_algorithm": "rsa-sha256", "key_type": "rsa", "key_bits": 2048, "key_curve": None,
     "san_status": "ok", "san": [{"type": "dns", "value": "www.example.com"}], "san_count": 1, ...}

These helpers read that dict: expiry, host-name coverage (RFC 6125 wildcard rules), weak algorithms and keys, and a
compact summary for storage or views. Missing or malformed fields give None / False, never an exception, unless the
helper says otherwise.
"""

from __future__ import annotations

import datetime as _dt
import re
from typing import Any, Mapping

WEAK_SIGNATURE_ALGORITHMS = frozenset({"rsa-md5", "rsa-sha1", "ecdsa-sha1", "dsa-sha1"})
MIN_RSA_BITS = 2048
STRONG_CURVES = frozenset({"secp256r1", "secp384r1", "secp521r1"})
_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def parse_time(value) -> _dt.datetime | None:
    """A 'YYYY-MM-DDTHH:MM:SSZ' field as an aware UTC datetime, or None."""
    if not isinstance(value, str) or not _TIMESTAMP.fullmatch(value):
        return None
    try:
        return _dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=_dt.timezone.utc)
    except ValueError:
        return None


def _now(now) -> _dt.datetime:
    if now is None:
        return _dt.datetime.now(_dt.timezone.utc)
    if isinstance(now, str):
        parsed = parse_time(now)
        if parsed is None:
            raise ValueError("now: 'YYYY-MM-DDTHH:MM:SSZ'")
        return parsed
    if now.tzinfo is None:
        raise ValueError("now: an aware datetime")
    return now


def days_until_expiry(fields: Mapping[str, Any], now=None) -> int | None:
    """Whole days from `now` until `not_after` (negative once expired), or None when the field is unreadable."""
    expires = parse_time(fields.get("not_after"))
    if expires is None:
        return None
    return (expires - _now(now)).days


def is_expired(fields: Mapping[str, Any], now=None) -> bool:
    expires = parse_time(fields.get("not_after"))
    return expires is not None and _now(now) >= expires


def is_not_yet_valid(fields: Mapping[str, Any], now=None) -> bool:
    starts = parse_time(fields.get("not_before"))
    return starts is not None and _now(now) < starts


def expires_within(fields: Mapping[str, Any], days: int, now=None) -> bool:
    remaining = days_until_expiry(fields, now)
    return remaining is not None and remaining < days


def dns_names(fields: Mapping[str, Any]) -> list[str]:
    """The DNS names the certificate lists (subject alternative names of type dns), lower-case."""
    san = fields.get("san")
    if not isinstance(san, list):
        return []
    return [str(e["value"]).lower() for e in san if isinstance(e, Mapping) and e.get("type") == "dns" and isinstance(e.get("value"), str)]


def name_matches(pattern: str, host: str) -> bool:
    """RFC 6125: `pattern` (possibly `*.example.com`) covers `host`. A wildcard covers exactly one left-most label, never
    a public suffix like `*.com`, and never a partial label (`w*.example.com` is not supported)."""
    pattern, host = pattern.lower().rstrip("."), host.lower().rstrip(".")
    if not pattern or not host:
        return False
    if pattern.startswith("*."):
        base = pattern[2:]
        if "*" in base or base.count(".") < 1:
            return False
        head, _, rest = host.partition(".")
        return bool(head) and rest == base
    return "*" not in pattern and pattern == host


def covers_host(fields: Mapping[str, Any], host: str) -> bool:
    """Whether the certificate's DNS names cover `host`. The subject CN is used only when there are no DNS names
    (legacy certificates), as RFC 6125 allows."""
    names = dns_names(fields)
    if not names and isinstance(fields.get("subject_cn"), str):
        names = [fields["subject_cn"].lower()]
    return any(name_matches(name, host) for name in names)


def is_self_issued(fields: Mapping[str, Any]) -> bool:
    """Subject and issuer are the same name (self-signed or a private root)."""
    subject, issuer = fields.get("subject"), fields.get("issuer")
    return isinstance(subject, str) and bool(subject) and subject == issuer


def weak_signature(fields: Mapping[str, Any]) -> bool:
    return fields.get("signature_algorithm") in WEAK_SIGNATURE_ALGORITHMS


def weak_key(fields: Mapping[str, Any]) -> bool:
    """RSA/DSA keys under 2048 bits, EC keys on a curve outside P-256/384/521, and unsupported key types."""
    key_type, bits = fields.get("key_type"), fields.get("key_bits")
    if key_type in ("rsa", "rsa-pss", "dsa"):
        return not isinstance(bits, int) or bits < MIN_RSA_BITS
    if key_type == "ec":
        return fields.get("key_curve") not in STRONG_CURVES
    return key_type not in ("ed25519", "ed448")


def summary(fields: Mapping[str, Any], host: str | None = None, now=None) -> dict:
    """A compact, JSON-safe summary for storage or a view."""
    result = {
        "subject_cn": fields.get("subject_cn") if isinstance(fields.get("subject_cn"), str) else None,
        "issuer": fields.get("issuer_o") or fields.get("issuer_cn") or None,
        "not_after": fields.get("not_after") if parse_time(fields.get("not_after")) else None,
        "days_left": days_until_expiry(fields, now),
        "expired": is_expired(fields, now),
        "self_issued": is_self_issued(fields),
        "weak_signature": weak_signature(fields),
        "weak_key": weak_key(fields),
        "names": dns_names(fields)[:20],
    }
    if host is not None:
        result["covers_host"] = covers_host(fields, host)
    return result


__all__ = [
    "MIN_RSA_BITS", "STRONG_CURVES", "WEAK_SIGNATURE_ALGORITHMS", "covers_host", "days_until_expiry", "dns_names",
    "expires_within", "is_expired", "is_not_yet_valid", "is_self_issued", "name_matches", "parse_time", "summary",
    "weak_key", "weak_signature",
]
