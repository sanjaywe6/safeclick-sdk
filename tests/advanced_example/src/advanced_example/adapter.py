"""
One adapter for the three checks. Live, SafeClick's network code answers through `net`, in the shapes that
`safeclick_sdk.shapes` documents, and the adapter passes the answer on. Simulated, it makes up a harmless answer.
Standard library only; it loads on its own.
"""


def run(request: dict, limits: dict, net=None) -> dict:
    kind = request["kind"]
    if kind not in ("DNS_QUERY", "WEB_PAGE_FACTS", "WEB_EXPOSURE_CHECK"):
        return {"result_code": "executor_rejected", "data": {}}
    if net is not None:
        return net[kind.lower()]()
    return {"DNS_QUERY": _dns, "WEB_PAGE_FACTS": _page, "WEB_EXPOSURE_CHECK": _exposure}[kind](request)


def _dns(request: dict) -> dict:
    host, prefix = request["target_host"], request["params"].get("name_prefix")
    records = {
        None: ["v=spf1 mx -all"],
        "_dmarc": ["v=DMARC1; p=reject"],
        "_mta-sts": ["v=STSv1; id=20260101"],
    }.get(prefix, [])
    return {"result_code": "ok" if records else "no_records", "data": {
        "name": f"{prefix}.{host}" if prefix else host, "type": "TXT", "status": "present" if records else "no_records", "records": records,
    }}


def _page(request: dict) -> dict:
    host = request["target_host"]
    names = ("code_from_text", "long_encoded_text", "text_from_codes", "script_injection", "hidden_frame", "input_listener",
             "card_field_words", "miner_words")
    return {"result_code": "ok", "data": {
        "schema": 1, "path": request["path"] or "/", "status": 200, "outcome": "page", "content_type": "text/html", "body_bytes": 5120,
        "complete": True, "title": "Simulated page", "security_headers": {"strict-transport-security": "max-age=31536000"},
        "cookies": {"count": 0, "secure": 0, "http_only": 0, "same_site": 0},
        "scripts": [{"host": host, "off_site": False, "https": True, "path_digest": "0" * 16, "integrity": False}], "scripts_total": 1,
        "inline_scripts": 0, "inline_script_digests": [], "script_patterns": {name: 0 for name in names}, "event_handlers": 0,
        "forms": [], "forms_total": 0, "frames": [], "frames_total": 0, "hidden_links": {"total": 0, "off_site": 0},
        "mixed_content": 0, "meta_refresh": False, "technologies": [{"product": "jquery", "version": "3.7.1", "source": "script_name"}],
    }}


def _exposure(request: dict) -> dict:
    return {"result_code": "ok", "data": {"item": request["params"]["item"], "status": 404, "signature_matched": False, "exposed": False}}
