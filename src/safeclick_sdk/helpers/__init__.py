"""
Shared parsing helpers (standard library only; since SDK 1.2.0).

Network operations stay in SafeClick; parsing what they return is shared here so every extension reads DNS records,
mail policies, certificates and HTTP responses the same way. Every helper is pure: no I/O, no network.

  * `safeclick_sdk.helpers.dns`: DNS names and record values (A, AAAA, CNAME, NS, MX, TXT, CAA, SOA).
  * `safeclick_sdk.helpers.mail`: SPF and DMARC records.
  * `safeclick_sdk.helpers.certificates`: fields of SafeClick's certificate parser output (expiry, names, algorithms).
  * `safeclick_sdk.helpers.web`: HTTP response headers, security headers and redirects.
  * `safeclick_sdk.findings`: building proposed findings.
"""
