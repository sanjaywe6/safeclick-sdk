"""
What SafeClick's own network code answers, per operation kind (standard library only; since SDK 1.4.0).

In live mode an adapter gets `net`, a mapping with one callable named after the request's kind in lower case. It takes
no arguments and may be called once:

    answer = net["web_page_facts"]()        # {"result_code": str, "data": dict}

`data` has the shape below when the result code is `ok` or `no_records`, and is `{}` otherwise. The shapes are schemas in
the SDK's own subset (`safeclick_sdk.schema`), so a check type can use one as its `result_schema`; `safeclick-ext shape
WEB_PAGE_FACTS` prints it as JSON. A key that isn't in `required` is left out when SafeClick has nothing to say.

SafeClick never returns a page, visible text beyond the title, script code, cookie names or values, form values, full
URLs, or the content of an exposed file.
"""

from __future__ import annotations

import copy

from .operations import EXPOSURE_ITEMS

# Suspicious patterns SafeClick counts in a page's inline scripts. SafeClick owns the list; an extension can't add one.
# A count is a hint, never a verdict: ordinary scripts use some of these too.
SCRIPT_PATTERNS = (
    "code_from_text",  # eval(), new Function(), or a timer given text to run
    "long_encoded_text",  # a very long encoded string
    "text_from_codes",  # text put together from character codes
    "script_injection",  # a script element created or written by a script
    "hidden_frame",  # a frame created invisible
    "input_listener",  # a listener on typing or form submission
    "card_field_words",  # names of payment card fields
    "miner_words",  # names of browser mining libraries
)
# Products SafeClick recognises in a page's own statements (generator, response headers, script file names).
TECHNOLOGY_PRODUCTS = (
    "angularjs", "apache", "bootstrap", "drupal", "iis", "jquery", "jquery-migrate", "jquery-ui", "joomla", "lodash",
    "magento", "moment", "nginx", "openssl", "php", "prestashop", "react", "shopify", "vue", "wix", "woocommerce", "wordpress",
)
TECHNOLOGY_SOURCES = ("generator", "header", "script_name")
SECURITY_HEADERS = (
    "strict-transport-security", "content-security-policy", "content-security-policy-report-only", "x-frame-options",
    "x-content-type-options", "referrer-policy", "permissions-policy", "cross-origin-opener-policy",
    "cross-origin-embedder-policy", "cross-origin-resource-policy", "x-xss-protection",
)

_COUNT = {"type": "integer", "minimum": 0, "maximum": 1000000}
_BOOL = {"type": "boolean"}
_HOST = {"type": "string", "maxLength": 253}


def _text(limit: int, *values: str) -> dict:
    return {"type": "string", "maxLength": limit, "enum": list(values)} if values else {"type": "string", "maxLength": limit}


def _object(properties: dict, *optional: str) -> dict:
    return {"type": "object", "additionalProperties": False, "properties": properties,
            "required": [name for name in properties if name not in optional]}


def _list(items: dict, limit: int) -> dict:
    return {"type": "array", "maxItems": limit, "items": items}


MAX_PAGE_SCRIPTS, MAX_PAGE_DIGESTS, MAX_PAGE_FORMS, MAX_PAGE_FRAMES, MAX_PAGE_TECHNOLOGIES = 60, 30, 20, 20, 20

PAGE_FACTS = _object(
    {
        "schema": {"type": "integer", "minimum": 1, "maximum": 1},
        "path": _text(255),
        "status": {"type": "integer", "minimum": 100, "maximum": 599},
        "outcome": _text(32, "page", "redirect", "not_html", "error_status"),
        "redirect_host": _HOST,  # a redirect is recorded, never followed
        "content_type": _text(100),
        "body_bytes": _COUNT,
        "complete": _BOOL,  # False: a limit was reached, so counts and lists are a lower bound
        "title": _text(200),
        "language": _text(35),
        "generator": _text(100),
        "server": _text(100),
        "powered_by": _text(100),
        "security_headers": _object({name: _text(512) for name in SECURITY_HEADERS}, *SECURITY_HEADERS),
        "cookies": _object({"count": _COUNT, "secure": _COUNT, "http_only": _COUNT, "same_site": _COUNT}),
        # One entry per external script: its host, never its URL. `path_digest` is a short digest that changes when the
        # script's path does.
        "scripts": _list(_object({
            "host": _HOST, "off_site": _BOOL, "https": _BOOL, "path_digest": _text(16), "integrity": _BOOL,
        }), MAX_PAGE_SCRIPTS),
        "scripts_total": _COUNT,
        "inline_scripts": _COUNT,
        "inline_script_digests": _list(_text(64), MAX_PAGE_DIGESTS),  # SHA-256 of each inline script, in page order
        "script_patterns": _object({name: _COUNT for name in SCRIPT_PATTERNS}),
        "event_handlers": _COUNT,
        "forms": _list(_object({
            "method": _text(5, "GET", "POST", "OTHER"),
            "target": _text(9, "same_site", "off_site", "insecure", "script"),
            "target_host": _HOST, "fields": _COUNT, "password_fields": _COUNT, "card_fields": _COUNT,
        }, "target_host"), MAX_PAGE_FORMS),
        "forms_total": _COUNT,
        "frames": _list(_object({"host": _HOST, "off_site": _BOOL, "hidden": _BOOL, "sandboxed": _BOOL}, "host"), MAX_PAGE_FRAMES),
        "frames_total": _COUNT,
        "hidden_links": _object({"total": _COUNT, "off_site": _COUNT}),
        "mixed_content": _COUNT,  # resources of an https page referenced over http
        "meta_refresh": _BOOL,
        "technologies": _list(_object({
            "product": _text(40, *TECHNOLOGY_PRODUCTS), "version": _text(32), "source": _text(16, *TECHNOLOGY_SOURCES),
        }, "version"), MAX_PAGE_TECHNOLOGIES),
    },
    "redirect_host", "content_type", "title", "language", "generator", "server", "powered_by",
)

EXPOSURE = _object(
    {
        "item": _text(32, *EXPOSURE_ITEMS),
        "status": {"type": "integer", "minimum": 100, "maximum": 599},
        "content_type": _text(100),
        "size": {"type": "integer", "minimum": 0, "maximum": 2**53},  # as the server declares it
        "signature_matched": _BOOL,  # the first bytes look like the real thing
        "exposed": _BOOL,  # SafeClick's conclusion: a success status and a matching signature
    },
    "content_type", "size",
)

DNS_ANSWER = _object({
    "name": _HOST,  # the name that was asked, with its prefix
    "type": _text(5, "A", "AAAA", "CNAME", "NS", "MX", "TXT", "CAA", "SOA"),
    "status": _text(10, "present", "no_records", "nxdomain"),
    "records": _list(_text(2048), 50),
})
TLS_HANDSHAKE = _object({
    "host": _HOST, "port": {"type": "integer", "minimum": 1, "maximum": 65535}, "protocol": _text(32), "cipher": _text(64),
    "verified": _BOOL, "verify_error": _text(64),
})
TLS_CERTIFICATE = _object(
    {
        "fingerprint_sha256": _text(64), "serial": _text(64), "subject": _text(1024), "subject_cn": _text(255),
        "issuer": _text(1024), "issuer_cn": _text(255), "issuer_o": _text(255), "not_before": _text(20), "not_after": _text(20),
        "san": _list(_object({"type": _text(3, "dns", "ip"), "value": _HOST}), 100), "san_count": _COUNT,
        "san_status": _text(11, "present", "absent", "unparseable"), "signature_algorithm": _text(80), "key_type": _text(16),
        "key_bits": _COUNT, "key_curve": _text(32),
    },
    "subject", "subject_cn", "issuer", "issuer_cn", "issuer_o", "signature_algorithm", "key_type", "key_bits", "key_curve",
)
WEB_PAGE = _object({
    "url": _text(300), "status": {"type": "integer", "minimum": 100, "maximum": 599},
    "headers": _list(_list(_text(512), 2), 50),  # [name, value]: the security headers, content-type and server only
    "body_bytes": _COUNT,
})

RESULT_SHAPES = {
    "DNS_QUERY": DNS_ANSWER,
    "TLS_HANDSHAKE": TLS_HANDSHAKE,
    "TLS_CERTIFICATE_FETCH": TLS_CERTIFICATE,
    "WEB_PAGE_REQUEST": WEB_PAGE,
    "WEB_PAGE_FACTS": PAGE_FACTS,
    "WEB_EXPOSURE_CHECK": EXPOSURE,
}


def net_name(kind: str) -> str:
    """The name of the callable `net` holds for a request of `kind`."""
    return kind.lower()


def result_shape(kind: str) -> dict:
    """A copy of the documented result shape of `kind` (KeyError for a kind without one)."""
    return copy.deepcopy(RESULT_SHAPES[kind])


__all__ = ["RESULT_SHAPES", "SCRIPT_PATTERNS", "SECURITY_HEADERS", "TECHNOLOGY_PRODUCTS", "net_name", "result_shape"]
