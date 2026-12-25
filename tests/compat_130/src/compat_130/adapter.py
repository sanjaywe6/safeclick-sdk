"""Simulated answers, made from the host name alone. Like the 1.3.0 template it ignores `net`."""

import hashlib


def _digest(*parts) -> str:
    return hashlib.sha256("|".join(parts).encode("ascii")).hexdigest()


def run(request: dict, limits: dict, net=None) -> dict:
    host, kind = request["target_host"], request["kind"]
    if kind == "DNS_QUERY":
        record_type = request["params"].get("record_type")
        values = {
            "A": ["192.0.2.10", "192.0.2.11"],
            "TXT": ["v=spf1 mx ~all"],
            "MX": [f"10 mail.{host}", f"20 backup.{host}"],
        }.get(record_type)
        if values is None:
            return {"result_code": "executor_rejected", "data": {}}
        return {"result_code": "ok", "data": {"name": host, "type": record_type, "status": "present", "records": values}}
    if kind == "TLS_CERTIFICATE_FETCH":
        return {"result_code": "ok", "data": {
            "subject": host, "issuer": "Example Test CA", "fingerprint": _digest("cert", host), "key_bits": 2048, "self_issued": False,
        }}
    if kind == "WEB_PAGE_REQUEST":
        return {"result_code": "ok", "data": {
            "status": 200, "title": f"Welcome to {host}", "headers": ["content-security-policy", "x-frame-options"],
            "scripts": [_digest("script", host)],
        }}
    return {"result_code": "executor_rejected", "data": {}}
