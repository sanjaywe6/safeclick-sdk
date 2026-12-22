"""
HTTP response headers and redirects (standard library only; no network: `urllib.parse` only).

    headers = Headers([("Strict-Transport-Security", "max-age=31536000; includeSubDomains")])
    hsts = parse_hsts(headers.get("strict-transport-security"))   # Hsts(max_age=31536000, include_subdomains=True, ...)
    security_headers(headers)                                      # {"hsts": "good", "content_type_options": "missing", ...}
    follow = resolve_redirect("https://example.com/a", "/b")      # "https://example.com/b"
    analyse_redirects([(301, "http://example.com/"), (200, "https://example.com/")])

The redirect helpers only interpret what a `WEB_PAGE_REQUEST` returned; SafeClick itself never follows redirects for
an extension. To look at the next hop, plan another operation for it, if its host is one you may check.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
MIN_HSTS_MAX_AGE = 15552000  # 180 days
_TOKEN = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")


class Headers:
    """Case-insensitive response headers. Repeated headers are kept in order; `get()` joins them with ', '."""

    def __init__(self, items=()):
        if isinstance(items, dict):
            items = items.items()
        self._items: list[tuple[str, str]] = []
        for name, value in items:
            if not isinstance(name, str) or not _TOKEN.fullmatch(name) or not isinstance(value, str):
                continue  # not a header SafeClick would have passed on; ignored
            self._items.append((name.lower(), value.strip()))

    def get(self, name: str, default: str | None = None) -> str | None:
        values = self.get_all(name)
        return ", ".join(values) if values else default

    def get_all(self, name: str) -> list[str]:
        key = name.lower()
        return [v for n, v in self._items if n == key]

    def __contains__(self, name: str) -> bool:
        return bool(self.get_all(name))

    def names(self) -> list[str]:
        return sorted({n for n, _ in self._items})


@dataclass(frozen=True)
class Hsts:
    max_age: int | None
    include_subdomains: bool = False
    preload: bool = False
    valid: bool = True


def parse_hsts(value: str | None) -> Hsts | None:
    """Strict-Transport-Security (RFC 6797). None when the header is absent; `valid=False` when malformed."""
    if value is None:
        return None
    directives: dict[str, str | None] = {}
    for part in value.split(","):  # several headers joined: RFC 6797 says use the first
        for item in part.split(";"):
            name, _, raw = item.strip().partition("=")
            name = name.strip().lower()
            if not name:
                continue
            if name in directives:
                return Hsts(None, valid=False)
            directives[name] = raw.strip().strip('"') if raw else None
        break
    max_age = directives.get("max-age")
    if max_age is None or not max_age.isdigit():
        return Hsts(None, valid=False)
    return Hsts(int(max_age), "includesubdomains" in directives, "preload" in directives)


def csp_directives(value: str | None) -> dict[str, list[str]]:
    """Content-Security-Policy as directive -> sources (the first header's policy)."""
    if not value:
        return {}
    result: dict[str, list[str]] = {}
    for item in value.split(",")[0].split(";"):
        parts = item.split()
        if parts and parts[0].lower() not in result:
            result[parts[0].lower()] = parts[1:]
    return result


def security_headers(headers: Headers) -> dict[str, str]:
    """A status per common security header: good | weak | missing (HTTPS responses; HSTS means nothing over HTTP)."""
    out: dict[str, str] = {}
    hsts = parse_hsts(headers.get("strict-transport-security"))
    out["hsts"] = "missing" if hsts is None else ("good" if hsts.valid and (hsts.max_age or 0) >= MIN_HSTS_MAX_AGE else "weak")
    nosniff = headers.get("x-content-type-options")
    out["content_type_options"] = "missing" if nosniff is None else ("good" if nosniff.lower() == "nosniff" else "weak")
    csp = csp_directives(headers.get("content-security-policy"))
    if not csp:
        out["content_security_policy"] = "missing"
    else:
        scripts = csp.get("script-src", csp.get("default-src", []))
        out["content_security_policy"] = "weak" if "'unsafe-inline'" in scripts or "*" in scripts or not scripts else "good"
    frame = headers.get("x-frame-options")
    if "frame-ancestors" in csp:
        out["framing"] = "good"
    elif frame is None:
        out["framing"] = "missing"
    else:
        out["framing"] = "good" if frame.lower() in ("deny", "sameorigin") else "weak"
    referrer = headers.get("referrer-policy")
    out["referrer_policy"] = "missing" if referrer is None else ("weak" if "unsafe-url" in referrer.lower() else "good")
    return out


def resolve_redirect(base_url: str, location: str) -> str | None:
    """The absolute URL a Location header points to, or None when it isn't an http(s) URL."""
    if not isinstance(location, str) or not location.strip() or any(ord(c) < 0x21 for c in location.strip()):
        return None
    target = urljoin(base_url, location.strip())
    parts = urlsplit(target)
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password:
        return None
    return target


@dataclass(frozen=True)
class RedirectAnalysis:
    final_url: str | None
    hops: int
    https_upgrade: bool  # started on http and ended on https
    downgrade: bool  # an https hop led to http
    loop: bool
    leaves_host: bool  # ended on another host than it started on
    problems: tuple[str, ...]


def analyse_redirects(chain) -> RedirectAnalysis:
    """`chain`: [(status, url), ...] in request order, each URL the one that answered with that status."""
    urls = [url for _, url in chain if isinstance(url, str)]
    problems: list[str] = []
    downgrade = any(
        urlsplit(a).scheme == "https" and urlsplit(b).scheme == "http" for a, b in zip(urls, urls[1:])
    )
    loop = len(set(urls)) != len(urls)
    if downgrade:
        problems.append("redirect_downgrade")
    if loop:
        problems.append("redirect_loop")
    final_status = chain[-1][0] if chain else None
    if final_status in REDIRECT_STATUSES:
        problems.append("redirect_unfinished")
    start, end = (urlsplit(urls[0]) if urls else None), (urlsplit(urls[-1]) if urls else None)
    upgrade = bool(start and end and start.scheme == "http" and end.scheme == "https")
    if start and start.scheme == "http" and not upgrade:
        problems.append("no_https_redirect")
    return RedirectAnalysis(
        final_url=urls[-1] if urls and final_status not in REDIRECT_STATUSES else None,
        hops=max(len(chain) - 1, 0),
        https_upgrade=upgrade,
        downgrade=downgrade,
        loop=loop,
        leaves_host=bool(start and end and (start.hostname or "") != (end.hostname or "")),
        problems=tuple(problems),
    )


__all__ = [
    "Headers", "Hsts", "MIN_HSTS_MAX_AGE", "REDIRECT_STATUSES", "RedirectAnalysis", "analyse_redirects", "csp_directives",
    "parse_hsts", "resolve_redirect", "security_headers",
]
