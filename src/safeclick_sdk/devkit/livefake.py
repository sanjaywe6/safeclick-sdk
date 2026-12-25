"""
The recording fake behind `safeclick-ext check`'s live test (dev kit only; no network).

A check type that declares `"live": true` promises that its adapter answers from `net`. An adapter written for SDK 1.3.0
ignores `net` and makes an answer up; such an answer must never be stored as real. So `check` runs the adapter for every
request the check plans, with a fake `net` that records its calls and answers in the documented shape, and refuses it
unless:

  * it calls the one callable exactly once;
  * its answer isn't the synthetic one it gives without `net`;
  * its answer follows the fake's: two different answers from `net` give two different results, both accepted by the
    check type's `result_schema`;
  * when `net` reports a failure, it doesn't answer `ok` or `no_records`.
"""

from __future__ import annotations

import copy
import json
from typing import Callable

from ..operations import query_name
from ..schema import validate_value
from ..shapes import RESULT_SHAPES, SCRIPT_PATTERNS, net_name

ADDRESSES = {"A": ("192.0.2.77", "198.51.100.78"), "AAAA": ("2001:db8::77", "2001:db8::78")}


class NetMisuse(Exception):
    """The adapter called a callable more often than SafeClick allows."""


class RecordingNet:
    """What SafeClick hands an adapter in live mode, over a prepared answer: one callable, no arguments, one call."""

    def __init__(self, kind: str, answer: dict | Callable[[], dict]):
        self.kind, self.answer, self.calls = kind, answer, 0

    def _call(self) -> dict:
        self.calls += 1
        if self.calls > 1:
            raise NetMisuse(f"net[{net_name(self.kind)!r}] may be called once")
        return copy.deepcopy(self.answer() if callable(self.answer) else self.answer)

    def mapping(self) -> dict:
        return {net_name(self.kind): self._call}


def _dns(request: dict, variant: int) -> dict:
    record_type = str(request["params"].get("record_type", "A"))
    host, tag = request["target_host"], "abc"[variant]
    prefix = request["params"].get("name_prefix") or ""
    if prefix == "_dmarc":
        text = ("v=DMARC1; p=reject; pct=71; ri=7171", "v=DMARC1; p=none; pct=29; ri=2929")[variant]
    elif prefix == "_mta-sts":
        text = ("v=STSv1; id=livefake71", "v=STSv1; id=livefake29")[variant]
    elif prefix == "_smtp._tls":
        text = f"v=TLSRPTv1; rua=https://{tag}.example.net"
    elif prefix:
        text = ("v=DKIM1; k=rsa; t=s; n=livefake71", "v=DKIM1; k=ed25519; t=y; n=livefake29")[variant]
    else:
        text = ("v=spf1 include:a.example.net -all", "v=spf1 ip4:198.51.100.0/24 ~all")[variant]
    records = {
        "A": [ADDRESSES["A"][variant]], "AAAA": [ADDRESSES["AAAA"][variant]], "TXT": [text],
        "MX": [f"{17 + variant * 6} mx-{tag}.example.net"], "NS": [f"ns-{tag}.example.net"], "CNAME": [f"alias-{tag}.example.net"],
        "CAA": [f'0 issue "ca-{tag}.example.net"'],
        "SOA": [f"ns-{tag}.example.net hostmaster.example.net {2026010100 + variant} 7200 3600 1209600 3600"],
    }.get(record_type, [text])
    return {"name": query_name(request), "type": record_type, "status": "present", "records": records}


def _tls(request: dict, variant: int) -> dict:
    return {"host": request["target_host"], "port": request["port"] or 443, "protocol": ("TLSv1.3", "TLSv1.2")[variant],
            "cipher": ("TLS_AES_256_GCM_SHA384", "ECDHE-RSA-AES128-GCM-SHA256")[variant], "verified": not variant,
            "verify_error": ("", "certificate has expired")[variant]}


def _certificate(request: dict, variant: int) -> dict:
    host, digit = request["target_host"], "ab"[variant]
    return {
        "fingerprint_sha256": digit * 64, "serial": digit * 16, "subject": f"CN={host}", "subject_cn": host,
        "issuer": f"CN=Example CA {variant + 1},O=Example Trust {variant + 1}", "issuer_cn": f"Example CA {variant + 1}",
        "issuer_o": f"Example Trust {variant + 1}", "not_before": f"2026-0{variant + 1}-03T00:00:00Z",
        "not_after": f"2027-0{variant + 3}-05T00:00:00Z", "san": [{"type": "dns", "value": host}] * (variant + 1),
        "san_count": variant + 1, "san_status": "present", "signature_algorithm": ("sha256", "sha384")[variant],
        "key_type": ("rsa", "ec")[variant], "key_bits": (3072, 256)[variant],
    }


def _web_page(request: dict, variant: int) -> dict:
    headers = [["content-type", "text/html"], ["server", f"example-{variant + 1}"]]
    if variant == 0:
        headers += [["strict-transport-security", "max-age=31536000"], ["content-security-policy", "default-src 'self'"]]
    return {"url": f"https://{request['target_host']}{request['path'] or '/'}", "status": (200, 503)[variant],
            "headers": headers, "body_bytes": (7301, 911)[variant]}


def _page_facts(request: dict, variant: int) -> dict:
    v = variant
    host = request["target_host"]
    return {
        "schema": 1, "path": request["path"] or "/", "status": 200, "outcome": "page", "content_type": "text/html",
        "body_bytes": (18231, 40417)[v], "complete": not v, "title": ("Example shop", "Example shop (new)")[v], "language": ("en", "de")[v],
        "generator": ("WordPress 6.4.2", "Drupal 10")[v], "server": ("nginx", "Apache")[v],
        "security_headers": ({"x-frame-options": "DENY"}, {"strict-transport-security": "max-age=600"})[v],
        "cookies": {"count": 2 + v, "secure": 1 + v, "http_only": 1, "same_site": v},
        "scripts": [
            {"host": host, "off_site": False, "https": True, "path_digest": "0123456789abcdef", "integrity": False},
            {"host": f"cdn{v + 1}.example.net", "off_site": True, "https": True, "path_digest": ("a" * 16, "b" * 16)[v], "integrity": not v},
        ],
        "scripts_total": 2 + v, "inline_scripts": 1 + v, "inline_script_digests": [("c" * 64, "d" * 64)[v]] * (1 + v),
        "script_patterns": {name: (i + v) % 3 for i, name in enumerate(SCRIPT_PATTERNS)}, "event_handlers": 3 + v,
        "forms": [{"method": "POST", "target": ("off_site", "same_site")[v], "target_host": ("forms.example.net", host)[v],
                   "fields": 4 + v, "password_fields": 1 - v, "card_fields": 2 * v}],
        "forms_total": 1,
        "frames": [{"host": f"frame{v + 1}.example.net", "off_site": True, "hidden": not v, "sandboxed": bool(v)}], "frames_total": 1,
        "hidden_links": {"total": 5 - v, "off_site": 4 - v}, "mixed_content": 1 + v, "meta_refresh": bool(v),
        "technologies": [{"product": "jquery", "version": ("3.4.1", "3.7.1")[v], "source": "script_name"}],
    }


def _exposure(request: dict, variant: int) -> dict:
    exposed = variant == 0
    return {"item": request["params"]["item"], "status": (200, 404)[variant], "content_type": ("text/plain", "text/html")[variant],
            "size": (23, 512)[variant], "signature_matched": exposed, "exposed": exposed}


_ANSWERS = {
    "DNS_QUERY": _dns, "TLS_HANDSHAKE": _tls, "TLS_CERTIFICATE_FETCH": _certificate, "WEB_PAGE_REQUEST": _web_page,
    "WEB_PAGE_FACTS": _page_facts, "WEB_EXPOSURE_CHECK": _exposure,
}


def example_answer(request: dict, variant: int = 0) -> dict:
    """An invented answer in the documented shape for a request (its dict form). `variant` 0 and 1 differ throughout."""
    return {"result_code": "ok", "data": _ANSWERS[request["kind"]](request, variant)}


def adapter_problems(run: Callable, request: dict, limits: dict, result_schema: dict) -> list[str]:
    """Why this adapter may not answer `request` live (empty when it may)."""
    problems: list[str] = []

    def call(net) -> dict | None:
        try:
            output = run(json.loads(json.dumps(request)), dict(limits), net)
        except NetMisuse as error:
            problems.append(str(error))
            return None
        except Exception as error:  # noqa: BLE001 — reported to the developer
            problems.append(f"the adapter raised {type(error).__name__}: {error}" + (" when net was given" if net else ""))
            return None
        if not isinstance(output, dict) or set(output) != {"result_code", "data"}:
            problems.append("the adapter must return exactly {'result_code': str, 'data': dict}")
            return None
        return output

    synthetic = call(None)
    results = []
    for variant in (0, 1):
        net = RecordingNet(request["kind"], example_answer(request, variant))
        output = call(net.mapping())
        if output is None:
            return problems
        if not net.calls:
            return ["the adapter ignores net: it must answer from net in live mode, never with a synthetic result"]
        if synthetic is not None and output == synthetic:
            return ["the adapter gives its synthetic answer when net is given; that must never be stored as real"]
        if output["result_code"] in ("ok", "no_records"):
            bad = validate_value(result_schema, output["data"])
            if bad:
                problems.append("a live answer doesn't match the result_schema: " + "; ".join(bad[:3]))
                return problems
        results.append(output)
    if results[0] == results[1]:
        return ["the adapter's result doesn't depend on what net answered"]
    failed = RecordingNet(request["kind"], {"result_code": "timeout", "data": {}})
    output = call(failed.mapping())
    if output is not None and output["result_code"] in ("ok", "no_records"):
        problems.append("net reported a failure and the adapter still answered " + output["result_code"])
    return problems


assert set(_ANSWERS) == set(RESULT_SHAPES)
