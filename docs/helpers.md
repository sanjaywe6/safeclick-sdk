# Helpers reference

`safeclick_sdk.helpers` holds the parsing that many extensions need, so each extension doesn't write its own. The
helpers use the standard library only and perform no lookups and no network work: they read what an operation already
returned. Use them in `parse`, in finding rules and in views.

Shared logic belongs here, not in another extension (extensions never depend on each other). To propose a new helper,
open an issue or a pull request in the SDK's repository.

## `dns`

```python
from safeclick_sdk.helpers.dns import normalise_name, parse_mx, join_txt, normalise_records

normalise_name("WWW.Example.COM.")              # "www.example.com"
parse_mx("10 mail.example.com.")                # MxRecord(preference=10, exchange="mail.example.com")
join_txt(['"v=spf1 " "include:_spf.example.com ~all"'])   # "v=spf1 include:_spf.example.com ~all"
normalise_records("MX", ["20 b.example.com.", "10 a.example.com."])   # ["10 a.example.com", "20 b.example.com"]
```

| Name | What it does |
|---|---|
| `normalise_name(name)` | Lower case, no trailing dot, international names as punycode. `.` (the root) stays `.` |
| `is_subdomain(name, parent)` | Whether `name` is `parent` or below it |
| `parse_address(value, record_type="A")` | An `A` or `AAAA` value in canonical form (IPv6 compressed) |
| `parse_mx(value)` | `MxRecord(preference, exchange)`. `exchange == "."` is a null MX (RFC 7505); `.is_null` says so |
| `join_txt(strings)` | One TXT record's text, with its character-strings joined. Accepts the presentation form (`'"a" "b"'`), a list of such forms or a list of plain strings |
| `parse_caa(value)` | `CaaRecord(flags, tag, value)`; `.critical` is the critical flag |
| `parse_soa(value)` | `SoaRecord(primary, responsible, serial, refresh, retry, expire, minimum)` |
| `normalise_value(record_type, value)` | One record value in a canonical text form, for comparison |
| `normalise_records(record_type, values)` | The canonical, de-duplicated and sorted values of one record set (MX by preference, then name). Two answers with the same content compare equal, which suits [`storage.diff`](storage-modules-addons.md#change-detection) |
| `RECORD_TYPES` | `A`, `AAAA`, `CNAME`, `NS`, `MX`, `TXT`, `CAA`, `SOA` |

Every parser raises `DnsValueError` for a value it can't read. Catch it and skip the value, as the template does.

## `mail`

SPF (RFC 7208) and DMARC (RFC 7489).

```python
from safeclick_sdk.helpers.mail import find_spf, find_dmarc

spf = find_spf(txt_values)           # SpfResult: the one SPF record among a name's TXT values, or a problem
spf.record.all_qualifier             # "-", "~", "?", "+" or None
spf.record.lookup_count              # mechanisms that cost a DNS lookup (the limit is 10)
dmarc = find_dmarc(dmarc_txt_values) # the TXT values of the domain's _dmarc name
dmarc.record.policy                  # "none", "quarantine" or "reject"
```

| Name | What it does |
|---|---|
| `find_spf(txt_values)` | `SpfResult(record, problems)`. `record` is `None` when there is no SPF record (`spf_missing`) or more than one (`spf_multiple_records`) |
| `parse_spf(text)`, `is_spf(text)` | One SPF record, and whether a text is one |
| `SpfRecord` | `terms` (each `SpfTerm(qualifier, name, value)`), `problems`, and `.mechanisms`, `.all_qualifier`, `.includes`, `.redirect`, `.lookup_count` |
| `find_dmarc(txt_values)` | `DmarcResult(record, problems)`, with `dmarc_missing` and `dmarc_multiple_records` as for SPF |
| `parse_dmarc(text)`, `is_dmarc(text)` | One DMARC record, and whether a text is one |
| `DmarcRecord` | `tags`, `problems`, and `.policy`, `.subdomain_policy`, `.percent`, `.aggregate_reports` |

Every parsed record carries `problems`: short, stable codes that a finding rule can map to findings.

| SPF codes | DMARC codes |
|---|---|
| `spf_missing`, `spf_multiple_records`, `spf_not_spf`, `spf_syntax_error`, `spf_all_permissive` (`+all`), `spf_all_neutral` (`?all`), `spf_no_all`, `spf_ptr_used`, `spf_too_many_lookups` | `dmarc_missing`, `dmarc_multiple_records`, `dmarc_not_dmarc`, `dmarc_syntax_error`, `dmarc_policy_missing`, `dmarc_policy_invalid`, `dmarc_policy_none`, `dmarc_subdomain_policy_invalid`, `dmarc_pct_invalid`, `dmarc_pct_partial`, `dmarc_no_aggregate_reports`, `dmarc_alignment_invalid` |

The helpers never follow `include:` or `redirect=`; they return the targets. Today a check can't ask about another name
than the asset's own host (see [operation kinds](checks-and-operations.md#operation-kinds)), so DMARC records and
`include:` targets can be parsed from fixtures but not yet requested.

## `certificates`

These helpers read the certificate fields that SafeClick's executor parses and hands to your adapter (what
`TLS_CERTIFICATE_FETCH` returns), for example:

```json
{"subject_cn": "www.example.com", "issuer_cn": "Example CA", "issuer_o": "Example",
 "not_before": "2026-01-01T00:00:00Z", "not_after": "2026-04-01T00:00:00Z",
 "signature_algorithm": "rsa-sha256", "key_type": "rsa", "key_bits": 2048, "key_curve": null,
 "san": [{"type": "dns", "value": "www.example.com"}], "san_count": 1, "san_status": "ok"}
```

| Name | What it does |
|---|---|
| `parse_time(value)` | A `YYYY-MM-DDTHH:MM:SSZ` field as an aware UTC `datetime`, or `None` |
| `days_until_expiry(fields, now=None)` | Whole days until `not_after` (negative once expired), or `None` |
| `is_expired(fields, now=None)`, `is_not_yet_valid(fields, now=None)` | Validity at `now` |
| `expires_within(fields, days, now=None)` | Whether it expires within `days` |
| `dns_names(fields)` | The DNS names the certificate lists (lower case) |
| `name_matches(pattern, host)` | RFC 6125 matching. A wildcard covers exactly one left-most label, never a public suffix such as `*.com`, and never part of a label |
| `covers_host(fields, host)` | Whether the certificate's names cover `host`. The subject CN counts only when there are no DNS names |
| `is_self_issued(fields)` | Subject and issuer are the same name |
| `weak_signature(fields)` | MD5 or SHA-1 signatures (`WEAK_SIGNATURE_ALGORITHMS`) |
| `weak_key(fields)` | RSA or DSA under 2048 bits, an EC curve other than P-256, P-384 or P-521, or an unknown key type |
| `summary(fields, host=None, now=None)` | A compact, JSON-safe summary for a record or a view: `subject_cn`, `issuer`, `not_after`, `days_left`, `expired`, `self_issued`, `weak_signature`, `weak_key`, `names` (at most 20) and, with `host`, `covers_host` |

Missing or malformed fields give `None` or `False`, never an exception. `now` is a `YYYY-MM-DDTHH:MM:SSZ` string or an
aware `datetime`; without it the helpers use the current time. In a view, pass `context.now`. In `parse`, store
`not_after` rather than the days left, so the stored record changes only when the certificate does.

## `web`

HTTP response headers and redirects, as a `WEB_PAGE_REQUEST` returns them. SafeClick never follows a redirect for an
extension.

```python
from safeclick_sdk.helpers.web import Headers, parse_hsts, security_headers, analyse_redirects

headers = Headers([("Strict-Transport-Security", "max-age=31536000; includeSubDomains")])
parse_hsts(headers.get("strict-transport-security"))   # Hsts(max_age=31536000, include_subdomains=True, ...)
security_headers(headers)       # {"hsts": "good", "content_type_options": "missing", ...}
analyse_redirects([(301, "http://example.com/"), (200, "https://example.com/")])
```

| Name | What it does |
|---|---|
| `Headers(items)` | Case-insensitive headers from pairs or a dict. `.get(name)` joins repeated headers with `, `; `.get_all(name)`, `.names()`, `name in headers`. Invalid header names are ignored |
| `parse_hsts(value)` | `Hsts(max_age, include_subdomains, preload, valid)`, or `None` when the header is absent. `valid=False` when it is malformed |
| `csp_directives(value)` | Content-Security-Policy as directive to sources |
| `security_headers(headers)` | `good`, `weak` or `missing` for `hsts` (180 days or more is good), `content_type_options`, `content_security_policy`, `framing` and `referrer_policy` |
| `resolve_redirect(base_url, location)` | The absolute URL a `Location` header points to, or `None` when it isn't an `http(s)` URL |
| `analyse_redirects(chain)` | From `[(status, url), ...]` in request order: `RedirectAnalysis(final_url, hops, https_upgrade, downgrade, loop, leaves_host, problems)`. Problem codes are `redirect_downgrade`, `redirect_loop`, `redirect_unfinished` and `no_https_redirect` |

## Findings helpers

`safeclick_sdk.findings` (`finding`, `dedupe_key`, `severity_for_days`) is described with
[finding rules](checks-and-operations.md#building-findings).
