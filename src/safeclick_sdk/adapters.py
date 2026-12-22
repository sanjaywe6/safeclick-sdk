"""
The executor adapter contract (standard library only).

An extension's adapter is the code that runs ONE operation inside SafeClick's isolated executor process. It validates
the request, does the network exchange only through the callables SafeClick hands it, and returns a result code and a
small data object:

    def run(request: dict, limits: dict, net=None) -> dict:   # {"result_code": str, "data": dict}

  * `request`: `OperationRequest.to_dict()` of one planned operation (already re-checked by SafeClick).
  * `limits`: `{"deadline_seconds": float, "max_result_bytes": int}`.
  * `net`: in live mode only (not yet enabled for extensions), callables for the request's operation kind that
    SafeClick binds to its safe network layer: the target is resolved once to a pinned public address, no redirects, no
    proxies, strict deadlines. In simulated and offline modes `net` is None and the adapter returns synthetic or local
    results.

Rules (checked by SafeClick where it can, and by review): standard library only; never import `socket`, `ssl`, `http`,
`urllib`, `subprocess` or similar; never read files or the environment; bounded output. The module lives inside the
extension's installed package. SafeClick runs it only from the reviewed, installed files whose hash it recorded at
deployment; any other file, a symlink or a changed file means the executor exits without output.
"""

from __future__ import annotations

import json
import re
from typing import Any, Callable, Mapping, Protocol

_RESULT_CODE = re.compile(r"^[a-z][a-z0-9_]{1,39}$")
MAX_RESULT_BYTES = 65536


class AdapterOutputError(ValueError):
    """An adapter returned something other than {"result_code": str, "data": dict} within the limits."""


class Adapter(Protocol):
    def __call__(self, request: dict, limits: dict, net: Mapping[str, Callable[..., Any]] | None = None) -> dict: ...


def validate_adapter_output(output, *, max_bytes: int = MAX_RESULT_BYTES) -> tuple[str, dict]:
    """(result_code, data) from an adapter's return value, or AdapterOutputError. Core re-validates `data` against the
    check type's result_schema afterwards; this only checks the envelope and size."""
    if not isinstance(output, dict) or set(output) != {"result_code", "data"}:
        raise AdapterOutputError("an adapter returns exactly {'result_code': str, 'data': dict}")
    code, data = output["result_code"], output["data"]
    if not isinstance(code, str) or not _RESULT_CODE.fullmatch(code):
        raise AdapterOutputError("result_code: lower snake case, 2-40 characters")
    if not isinstance(data, dict):
        raise AdapterOutputError("data: an object")
    try:
        size = len(json.dumps(data, separators=(",", ":"), ensure_ascii=True, allow_nan=False))
    except (TypeError, ValueError):
        raise AdapterOutputError("data: JSON values only (no NaN or infinity)") from None
    if size > max_bytes:
        raise AdapterOutputError(f"data: larger than {max_bytes} bytes")
    return code, data
