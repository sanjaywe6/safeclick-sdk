"""
`safeclick-ext record`: save real responses from YOUR OWN domain as a fixture file. DEVELOPMENT ONLY.

This is the only part of the SDK that talks to the network, and it is never part of an extension: `build` packs only
the extension's package, and SafeClick never imports the dev kit. It runs the extension's planned operations for one
host the developer confirms they own (`--own-domain`), with plain standard-library lookups:

    DNS_QUERY               a DNS query over UDP (TCP if truncated) to the resolver given with --resolver;
                            params.record_type one of A, AAAA, CNAME, NS, MX, TXT, CAA, SOA
    TLS_HANDSHAKE           a TLS connection (port 443 unless the request names one), certificate verified with the
                            system's trust store
    TLS_CERTIFICATE_FETCH   the peer certificate's fields, as far as the standard library can read them
    WEB_PAGE_REQUEST        one HTTPS GET of the request's path (no redirects followed, body not kept)

A DNS_QUERY with `params.name_prefix` asks about that name below the host, as SafeClick does. RDAP, WHOIS, DNS discovery,
WEB_PAGE_FACTS and WEB_EXPOSURE_CHECK operations are not recorded (write those fixtures by hand; `safeclick-ext shape
WEB_PAGE_FACTS --example` prints a starting point). Each address the host
resolves to must be a public one, at most 20 operations run, each with a short timeout.

The data saved uses the dev kit's reference shapes below. SafeClick's executor answers with the same shapes for these
kinds where its documentation says so; otherwise adapt the fixture (or your check's result_schema) — `record` warns
when a response doesn't match the schema.

    DNS_QUERY               {"name": "example.com", "type": "MX", "status": "present" | "no_records" | "nxdomain",
                             "records": ["10 mail.example.com", ...]}             (result_code ok, or no_records)
    TLS_HANDSHAKE           {"host", "port", "protocol": "TLSv1.3", "cipher", "verified": bool, "verify_error": str}
    TLS_CERTIFICATE_FETCH   {"fingerprint_sha256", "serial", "subject", "subject_cn", "issuer", "issuer_cn",
                             "issuer_o", "not_before", "not_after", "san": [{"type": "dns", "value"}], "san_count",
                             "san_status"}  (the fields safeclick_sdk.helpers.certificates reads; key and signature
                             details are not available from the standard library and are left out)
    WEB_PAGE_REQUEST        {"url", "status": int, "headers": [[name, value], ...], "body_bytes": int}
"""

from __future__ import annotations

import hashlib
import ipaddress
import secrets
import socket
import ssl
import struct
from datetime import datetime, timezone

from ..operations import OperationRequest, query_name, request_problem

TIMEOUT = 5.0
MAX_OPERATIONS = 20
MAX_BODY = 65536
MAX_HEADERS = 50
MAX_TEXT = 2048
RECORD_TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257}
SUPPORTED = ("DNS_QUERY", "TLS_HANDSHAKE", "TLS_CERTIFICATE_FETCH", "WEB_PAGE_REQUEST")


class RecordError(Exception):
    pass


def _text(value: str) -> str:
    cleaned = "".join(ch if 0x20 <= ord(ch) <= 0x7E else "?" for ch in value)
    return cleaned[:MAX_TEXT]


# --------------------------------------------------------------------------------------------------------------- DNS


def _encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("idna") if label else b""
        if not raw or len(raw) > 63:
            raise RecordError(f"{name!r} is not a host name")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def _read_name(message: bytes, offset: int, depth: int = 0) -> tuple[str, int]:
    labels = []
    for _ in range(128):
        if offset >= len(message):
            raise RecordError("truncated DNS name")
        length = message[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(message) or depth > 10:
                raise RecordError("bad DNS name pointer")
            pointer = ((length & 0x3F) << 8) | message[offset + 1]
            end = offset + 2
            name, _ = _read_name(message, pointer, depth + 1)
            labels.append(name)
            return ".".join(label for label in labels if label), end
        if length == 0:
            return ".".join(labels), offset + 1
        labels.append(message[offset + 1:offset + 1 + length].decode("ascii", "replace"))
        offset += 1 + length
    raise RecordError("DNS name too long")


def _rdata(message: bytes, rtype: int, start: int, length: int) -> str | None:
    data = message[start:start + length]
    if rtype == 1 and length == 4:
        return str(ipaddress.IPv4Address(data))
    if rtype == 28 and length == 16:
        return str(ipaddress.IPv6Address(data))
    if rtype in (2, 5):
        return _read_name(message, start)[0]
    if rtype == 15:
        preference = struct.unpack("!H", data[:2])[0]
        return f"{preference} {_read_name(message, start + 2)[0]}"
    if rtype == 16:
        parts, i = [], 0
        while i < len(data):
            size = data[i]
            parts.append(data[i + 1:i + 1 + size].decode("utf-8", "replace"))
            i += 1 + size
        return "".join(parts)
    if rtype == 257:
        flags, tag_len = data[0], data[1]
        tag = data[2:2 + tag_len].decode("ascii", "replace")
        value = data[2 + tag_len:].decode("utf-8", "replace")
        return f'{flags} {tag} "{value}"'
    if rtype == 6:
        mname, offset = _read_name(message, start)
        rname, offset = _read_name(message, offset)
        serial, refresh, retry, expire, minimum = struct.unpack("!IIIII", message[offset:offset + 20])
        return f"{mname} {rname} {serial} {refresh} {retry} {expire} {minimum}"
    return None


def dns_query(name: str, record_type: str, resolver: str, *, port: int = 53) -> dict:
    """One DNS question to `resolver`. Returns the DNS_QUERY reference shape."""
    if record_type not in RECORD_TYPES:
        raise RecordError(f"record_type {record_type!r}: one of {sorted(RECORD_TYPES)}")
    try:
        ipaddress.ip_address(resolver)
    except ValueError:
        raise RecordError("--resolver is an IP address") from None
    ident = secrets.randbits(16)
    query = struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0) + _encode_name(name) + struct.pack("!HH", RECORD_TYPES[record_type], 1)
    family = socket.AF_INET6 if ":" in resolver else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as udp:
        udp.settimeout(TIMEOUT)
        udp.sendto(query, (resolver, port))
        for _ in range(5):
            message, _ = udp.recvfrom(4096)
            if len(message) >= 12 and struct.unpack("!H", message[:2])[0] == ident:
                break
        else:
            raise RecordError("no matching DNS answer")
    if struct.unpack("!H", message[2:4])[0] & 0x0200:  # truncated: ask again over TCP
        with socket.create_connection((resolver, port), timeout=TIMEOUT) as tcp:
            tcp.sendall(struct.pack("!H", len(query)) + query)
            size = struct.unpack("!H", _recv_exact(tcp, 2))[0]
            message = _recv_exact(tcp, size)
    _, flags, qd, an, _, _ = struct.unpack("!HHHHHH", message[:12])
    rcode = flags & 0x000F
    offset = 12
    for _ in range(qd):
        offset = _read_name(message, offset)[1] + 4
    records = []
    wanted = RECORD_TYPES[record_type]
    for _ in range(an):
        _, offset = _read_name(message, offset)
        rtype, _, _, length = struct.unpack("!HHIH", message[offset:offset + 10])
        offset += 10
        if rtype == wanted:
            value = _rdata(message, rtype, offset, length)
            if value is not None:
                records.append(_text(value))
        offset += length
    if rcode == 3:
        status = "nxdomain"
    elif rcode != 0:
        raise RecordError(f"the resolver answered with DNS error code {rcode}")
    else:
        status = "present" if records else "no_records"
    return {"name": name, "type": record_type, "status": status, "records": sorted(set(records))}


def _recv_exact(sock, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise RecordError("the DNS connection closed early")
        data += chunk
    return data


# ---------------------------------------------------------------------------------------------------- TLS and HTTPS


def public_addresses(host: str, port: int) -> list[str]:
    """Every address `host` resolves to; RecordError unless all are public (as SafeClick's own policy requires)."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as error:
        raise RecordError(f"{host} doesn't resolve ({error.strerror})") from None
    addresses = sorted({info[4][0] for info in infos})
    for address in addresses:
        if not ipaddress.ip_address(address.split("%")[0]).is_global:
            raise RecordError(f"{host} resolves to a non-public address; record only public hosts you own")
    return addresses


def _name(parts) -> tuple[str, dict]:
    pairs = [(key, value) for rdn in parts or () for key, value in rdn]
    short = {"commonName": "CN", "organizationName": "O", "organizationalUnitName": "OU", "countryName": "C",
             "localityName": "L", "stateOrProvinceName": "ST"}
    text = ",".join(f"{short.get(k, k)}={v}" for k, v in pairs)
    return _text(text), {short.get(k, k): v for k, v in pairs}


def _cert_time(value: str) -> str:
    return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def tls(host: str, port: int) -> tuple[dict, dict]:
    """(TLS_HANDSHAKE data, TLS_CERTIFICATE_FETCH data) from one verified attempt (and an unverified one if needed)."""
    public_addresses(host, port)
    verified, error, details, der, protocol, cipher = True, "", {}, b"", "", ""
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as raw, context.wrap_socket(raw, server_hostname=host) as conn:
            details, der = conn.getpeercert() or {}, conn.getpeercert(binary_form=True) or b""
            protocol, cipher = conn.version() or "", (conn.cipher() or ("",))[0]
    except ssl.SSLCertVerificationError as failure:
        verified, error = False, _text(failure.verify_message or "certificate verification failed")
        loose = ssl.create_default_context()
        loose.check_hostname, loose.verify_mode = False, ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=TIMEOUT) as raw, loose.wrap_socket(raw, server_hostname=host) as conn:
            der = conn.getpeercert(binary_form=True) or b""
            protocol, cipher = conn.version() or "", (conn.cipher() or ("",))[0]
    handshake = {"host": host, "port": port, "protocol": protocol, "cipher": _text(cipher), "verified": verified, "verify_error": error}
    certificate = {"fingerprint_sha256": hashlib.sha256(der).hexdigest() if der else ""}
    if details:
        subject, subject_parts = _name(details.get("subject"))
        issuer, issuer_parts = _name(details.get("issuer"))
        san = [{"type": "dns" if kind == "DNS" else kind.lower(), "value": _text(value)} for kind, value in details.get("subjectAltName", ())][:100]
        certificate.update({
            "serial": details.get("serialNumber", ""), "subject": subject, "subject_cn": subject_parts.get("CN", ""),
            "issuer": issuer, "issuer_cn": issuer_parts.get("CN", ""), "issuer_o": issuer_parts.get("O", ""),
            "not_before": _cert_time(details["notBefore"]) if details.get("notBefore") else "",
            "not_after": _cert_time(details["notAfter"]) if details.get("notAfter") else "",
            "san": san, "san_count": len(san), "san_status": "present" if san else "absent",
        })
    return handshake, certificate


def https_get(host: str, port: int, path: str) -> dict:
    """One HTTPS GET, no redirects followed; the status and headers are kept, the body only counted."""
    import http.client

    public_addresses(host, port)
    conn = http.client.HTTPSConnection(host, port, timeout=TIMEOUT, context=ssl.create_default_context())
    try:
        conn.request("GET", path, headers={"User-Agent": "safeclick-ext-record (development)", "Accept": "*/*"})
        response = conn.getresponse()
        body = response.read(MAX_BODY + 1)
        headers = [[_text(name.lower())[:64], _text(value)] for name, value in response.getheaders()[:MAX_HEADERS]]
        suffix = f":{port}" if port != 443 else ""
        return {"url": _text(f"https://{host}{suffix}{path}"), "status": response.status, "headers": headers,
                "body_bytes": len(body[:MAX_BODY])}
    finally:
        conn.close()


# ------------------------------------------------------------------------------------------------------------- record


def perform(request: dict, *, resolver: str | None) -> tuple[str, dict]:
    """(result_code, data) for one planned operation (a dict as OperationRequest.to_dict())."""
    kind, host = request["kind"], request["target_host"]
    problem = request_problem(OperationRequest.from_dict(request))
    if problem:
        raise RecordError(problem)
    if kind == "DNS_QUERY":
        if not resolver:
            raise RecordError("DNS_QUERY needs --resolver <IP address of a DNS resolver you may use>")
        record_type = str(request["params"].get("record_type", "")).upper()
        data = dns_query(query_name(request), record_type, resolver)
        return ("ok" if data["status"] == "present" else "no_records"), data
    if kind in ("TLS_HANDSHAKE", "TLS_CERTIFICATE_FETCH"):
        handshake, certificate = tls(host, request["port"] or 443)
        return "ok", handshake if kind == "TLS_HANDSHAKE" else certificate
    if kind == "WEB_PAGE_REQUEST":
        return "ok", https_get(host, request["port"] or 443, request["path"] or "/")
    raise RecordError(f"{kind} is not recorded (write this fixture by hand)")
