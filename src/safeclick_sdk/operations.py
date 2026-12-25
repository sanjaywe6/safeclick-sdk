"""
Operation requests: the only way an extension asks for network work (standard library only).

An extension never opens a connection. Its `Check.plan()` returns `OperationRequest`s; SafeClick runs each one through
all of its checks (organisation, asset, authorisation, extension policy, kill switch), then its executor performs it
with SafeClick's safe network layer and the extension's adapter. `kind` must be one of `OPERATION_KINDS`, the network
primitives SafeClick implements; an extension can't add one, and a check may use only the kinds its manifest declares.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Mapping

# The network operations SafeClick's executor serves (SafeClick's own tests keep its list equal to this one).
OPERATION_KINDS = frozenset(
    {
        "DNS_QUERY",
        "TLS_HANDSHAKE",
        "TLS_CERTIFICATE_FETCH",
        "WEB_PAGE_REQUEST",
        "DNS_DISCOVERY_QUERY",
        "RDAP_QUERY",
        "WHOIS_QUERY",
        "IP_RDAP_QUERY",
        "WEB_PAGE_FACTS",  # since 1.4.0
        "WEB_EXPOSURE_CHECK",  # since 1.4.0
    }
)
# The kinds a check type that declares `"live": true` may use (since 1.4.0). Registry lookups and DNS discovery have no
# live form for extensions.
LIVE_KINDS = frozenset(
    {"DNS_QUERY", "TLS_HANDSHAKE", "TLS_CERTIFICATE_FETCH", "WEB_PAGE_REQUEST", "WEB_PAGE_FACTS", "WEB_EXPOSURE_CHECK"}
)
# Of those, the kinds SafeClick doesn't run live yet, whatever a manifest declares: such a check gives simulated results
# until SafeClick's owner approves how these requests introduce themselves to a website.
LIVE_REFUSED_KINDS = frozenset({"WEB_EXPOSURE_CHECK"})
# The testing technique an organisation's authorisation must permit for each kind. One check type's kinds must all need
# the same technique; SafeClick refuses a check type that mixes them.
KIND_TECHNIQUES = MappingProxyType(
    {
        "DNS_QUERY": "PASSIVE_RECONNAISSANCE",
        "DNS_DISCOVERY_QUERY": "PASSIVE_RECONNAISSANCE",
        "RDAP_QUERY": "PASSIVE_RECONNAISSANCE",
        "WHOIS_QUERY": "PASSIVE_RECONNAISSANCE",
        "IP_RDAP_QUERY": "PASSIVE_RECONNAISSANCE",
        "TLS_HANDSHAKE": "TLS_CONFIGURATION_REVIEW",
        "TLS_CERTIFICATE_FETCH": "TLS_CONFIGURATION_REVIEW",
        "WEB_PAGE_REQUEST": "HTTP_SECURITY_HEADER_REVIEW",
        "WEB_PAGE_FACTS": "HTTP_SECURITY_HEADER_REVIEW",
        "WEB_EXPOSURE_CHECK": "WEB_VULNERABILITY_SCAN",
    }
)

# DNS_QUERY `params.name_prefix` (since 1.4.0): the only names below the asset's host a check may ask about. The request
# still names the asset's own host; SafeClick builds the final name.
DNS_NAME_PREFIXES = ("_dmarc", "_mta-sts", "_smtp._tls")
DKIM_SUFFIX = "._domainkey"  # `<selector>._domainkey`, with one selector label
PREFIX_RECORD_TYPES = frozenset({"TXT", "CNAME"})
MAX_NAME_LENGTH = 253

# WEB_EXPOSURE_CHECK `params.item` (since 1.4.0): SafeClick's fixed list. An extension names an item, never a path.
EXPOSURE_ITEMS = ("backup_archive", "database_dump", "directory_listing", "environment_file", "git_repository")

# Caps per run of one check type (SafeClick cancels the job at the first request over a cap).
MAX_EXPOSURE_OPERATIONS = 5
MAX_PAGE_FACTS_OPERATIONS = 5

MAX_PARAMS = 16
MAX_PARAM_TEXT = 255
_HOST = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(?:\.(?!-)[a-z0-9-]{1,63}(?<!-))*$")
_PARAM_KEY = re.compile(r"^[a-z][a-z0-9_]{0,39}$")
_PATH = re.compile(r"^/[A-Za-z0-9._~!$&'()*+,;=:@%/-]{0,254}$")


# WEB_PAGE_FACTS paths: "/" or a few plain segments; a file only with a page extension (a request for any other kind of
# file is an exposure check, which has its own fixed list). No dot segments, encoding, query or parameters.
_PAGE_PATH = re.compile(r"^/(?:[A-Za-z0-9_~-]{1,64}/){0,7}(?:[A-Za-z0-9_~-]{1,64}(?:\.(?:html|htm|php|asp|aspx|jsp))?)?$")
_SELECTOR = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class OperationError(ValueError):
    """An operation request (or its dict form) is malformed."""


def _check_param(key: str, value: Any) -> None:
    if not isinstance(key, str) or not _PARAM_KEY.fullmatch(key):
        raise OperationError(f"params: invalid key {key!r}")
    if isinstance(value, bool) or value is None:
        return
    if isinstance(value, int):
        if not -(2**31) <= value < 2**31:
            raise OperationError(f"params.{key}: integer out of range")
        return
    if isinstance(value, str):
        if len(value) > MAX_PARAM_TEXT:
            raise OperationError(f"params.{key}: longer than {MAX_PARAM_TEXT} characters")
        return
    raise OperationError(f"params.{key}: only strings, integers, booleans and null are allowed")


@dataclass(frozen=True)
class OperationRequest:
    """One network operation an extension's check asks Core to perform. Validated on construction."""

    kind: str
    target_host: str
    port: int | None = None
    path: str | None = None
    params: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        if self.kind not in OPERATION_KINDS:
            raise OperationError(f"kind: unknown operation kind {self.kind!r}")
        if not isinstance(self.target_host, str) or not _HOST.fullmatch(self.target_host):
            raise OperationError("target_host: a lower-case host name")
        if self.port is not None and (isinstance(self.port, bool) or not isinstance(self.port, int) or not 1 <= self.port <= 65535):
            raise OperationError("port: an integer from 1 to 65535, or null")
        if self.path is not None and (not isinstance(self.path, str) or not _PATH.fullmatch(self.path)):
            raise OperationError("path: an absolute path of at most 255 URL characters, or null")
        if not isinstance(self.params, Mapping) or len(self.params) > MAX_PARAMS:
            raise OperationError(f"params: an object with at most {MAX_PARAMS} entries")
        for key, value in self.params.items():
            _check_param(key, value)
        object.__setattr__(self, "params", MappingProxyType(dict(self.params)))

    def to_dict(self) -> dict:
        return {"kind": self.kind, "target_host": self.target_host, "port": self.port, "path": self.path, "params": dict(self.params)}

    @classmethod
    def from_dict(cls, data) -> "OperationRequest":
        keys = {"kind", "target_host", "port", "path", "params"}
        if not isinstance(data, dict) or set(data) != keys:
            raise OperationError(f"an operation request has exactly the keys {sorted(keys)}")
        return cls(**data)


# ----------------------------------------------------------------------------- rules for 1.4.0's kinds and parameters


def name_prefix_valid(value) -> bool:
    """Whether `value` is one of the names SafeClick accepts below the host: `_dmarc`, `_mta-sts`, `_smtp._tls`, or
    `<selector>._domainkey` with exactly one lower-case selector label."""
    if not isinstance(value, str):
        return False
    if value in DNS_NAME_PREFIXES:
        return True
    return value.endswith(DKIM_SUFFIX) and _SELECTOR.fullmatch(value[: -len(DKIM_SUFFIX)]) is not None


def query_name(request) -> str:
    """The name a DNS_QUERY asks about: the host, or the name SafeClick builds from `params.name_prefix`. `request` is
    an OperationRequest or its dict form. Answers carry this name in `data.name`."""
    data = request.to_dict() if isinstance(request, OperationRequest) else request
    prefix = data["params"].get("name_prefix")
    return data["target_host"] if prefix is None else f"{prefix}.{data['target_host']}"


def page_path_valid(value) -> bool:
    return isinstance(value, str) and len(value) <= 255 and _PAGE_PATH.fullmatch(value) is not None


def request_problem(request: OperationRequest) -> str | None:
    """Why SafeClick would refuse this request on its own (None when it wouldn't): the rules of the kinds and the
    parameter 1.4.0 added. A refused request cancels the whole job (`extension_policy_denied`)."""
    params = request.params
    if request.kind == "DNS_QUERY":
        if "name_prefix" not in params or params["name_prefix"] is None:
            return None
        if not name_prefix_valid(params["name_prefix"]):
            return "params.name_prefix: only _dmarc, _mta-sts, _smtp._tls or <selector>._domainkey (one selector label)"
        if params.get("record_type") not in PREFIX_RECORD_TYPES:
            return f"params.record_type: one of {sorted(PREFIX_RECORD_TYPES)} with name_prefix"
        if len(query_name(request)) > MAX_NAME_LENGTH:
            return f"params.name_prefix: the full name is longer than {MAX_NAME_LENGTH} characters"
        return None
    if request.kind == "WEB_PAGE_FACTS":
        if params:
            return "params: WEB_PAGE_FACTS takes none"
        if request.port not in (None, 443):
            return "port: 443 or null"
        if request.path is not None and not page_path_valid(request.path):
            return "path: '/' or a plain page path (no dot segments, encoding, query, or files other than pages)"
        return None
    if request.kind == "WEB_EXPOSURE_CHECK":
        if set(params) != {"item"} or params["item"] not in EXPOSURE_ITEMS:
            return f"params.item: one of {list(EXPOSURE_ITEMS)}, and nothing else"
        if request.path is not None:
            return "path: name an item, never a path"
        if request.port not in (None, 443):
            return "port: 443 or null"
    return None


def requests_problem(requests) -> str | None:
    """Why SafeClick would refuse a whole plan by its caps (None when it wouldn't)."""
    for kind, limit in (("WEB_EXPOSURE_CHECK", MAX_EXPOSURE_OPERATIONS), ("WEB_PAGE_FACTS", MAX_PAGE_FACTS_OPERATIONS)):
        if sum(1 for r in requests if r.kind == kind) > limit:
            return f"more than {limit} {kind} requests in one run"
    return None


def _checked(request: OperationRequest) -> OperationRequest:
    problem = request_problem(request)
    if problem:
        raise OperationError(problem)
    return request


def dns_query(host: str, record_type: str, *, name_prefix: str | None = None) -> OperationRequest:
    """A DNS_QUERY about `host`, or about `<name_prefix>.<host>` (for example `_dmarc`). Raises OperationError."""
    params = {"record_type": record_type}
    if name_prefix is not None:
        params["name_prefix"] = name_prefix
    return _checked(OperationRequest(kind="DNS_QUERY", target_host=host, params=params))


def page_facts(host: str, path: str = "/") -> OperationRequest:
    """A WEB_PAGE_FACTS request for one page of `host`. Raises OperationError."""
    return _checked(OperationRequest(kind="WEB_PAGE_FACTS", target_host=host, port=443, path=path))


def exposure_check(host: str, item: str) -> OperationRequest:
    """A WEB_EXPOSURE_CHECK for one item of SafeClick's list (EXPOSURE_ITEMS). Raises OperationError."""
    return _checked(OperationRequest(kind="WEB_EXPOSURE_CHECK", target_host=host, port=443, params={"item": item}))
