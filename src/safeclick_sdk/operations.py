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
    }
)

MAX_PARAMS = 16
MAX_PARAM_TEXT = 255
_HOST = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(?:\.(?!-)[a-z0-9-]{1,63}(?<!-))*$")
_PARAM_KEY = re.compile(r"^[a-z][a-z0-9_]{0,39}$")
_PATH = re.compile(r"^/[A-Za-z0-9._~!$&'()*+,;=:@%/-]{0,254}$")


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
