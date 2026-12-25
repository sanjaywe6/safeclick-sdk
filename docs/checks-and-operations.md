# Checks, operations and finding rules

A check type is three pieces that work together:

```
plan(asset) ──► OperationRequest ──► SafeClick checks it ──► your adapter in SafeClick's executor
                                                                  │
parse(request, result) ◄── result validated against result_schema ◄┘
      │
      ├──► Observation ──► finding rules ──► proposed findings ──► SafeClick's findings
      └──► Record      ──► stored for the asset ──► views
```

Each piece is declared in the manifest's `check_types` (see the [manifest reference](manifest.md#check_types)).

## The `Check` contract

```python
from safeclick_sdk import Check, Observation, OperationRequest


class MailServersCheck(Check):
    def plan(self, target, context):
        return [OperationRequest(kind="DNS_QUERY", target_host=target.identifier, params={"record_type": "MX"})]

    def parse(self, request, validated_result, context):
        return [Observation(key="mail:mx", data={"status": validated_result["status"]})]
```

### `plan(target, context) -> list[OperationRequest]`

`plan` lists the operations to perform for one asset. It is **pure**: no I/O, no network, no files, no clock and no
randomness. SafeClick runs it in its monitoring worker under limits, and drops the whole job if it fails:

| Limit | Value | When it is exceeded |
|---|---|---|
| Time | 1 second | `extension_plan_rejected` |
| Requests | at most 20 (`context.limits.max_operations`) | `extension_plan_rejected` |
| Size of one request | 2048 bytes as compact JSON | `extension_plan_rejected` |
| An exception, or something other than a list of `OperationRequest` | | `extension_plan_rejected` |

SafeClick then checks every request before it is performed. A request whose kind isn't declared in the check type's
`operations`, or whose `target_host` isn't the asset's own host, **cancels the job** (`extension_policy_denied`).
Nothing further runs, not even the requests that were fine. An empty list is allowed: nothing runs.

`target` is an `AssetSnapshot`, a copy of the organisation's asset:

| Field | Value |
|---|---|
| `id` | The asset's id (an opaque string) |
| `asset_type` | One of your manifest's `asset_types` |
| `identifier` | The asset's host name in lower case, without a trailing dot. For `URL` and `WEB_APPLICATION` assets it is the URL's host |
| `verified` | Whether the organisation verified its ownership. It can be `false`: SafeClick's operator may let your extension run [on a customer's confirmation](storage-modules-addons.md#who-decides-about-ownership-verification) |

`context` is a `CheckContext` with `organisation_id`, `asset` (the same snapshot), `mode` (`simulated`, `offline` or
`live`; today always `simulated` for extensions) and `limits` (`CheckLimits`: `max_operations`, `max_observations`,
`plan_seconds`, `max_result_bytes`). Nothing in it grants anything.

### `parse(request, validated_result, context) -> list`

`parse` turns one operation's result into **observations** and, optionally, **records** (see
[storage](storage-modules-addons.md#storage)). SafeClick calls it once per successful operation (result code `ok` or
`no_records`), only after the result has passed the check type's `result_schema` and SafeClick's own re-check of the
values. `parse` is also pure, with the same 1-second limit.

| Rule | Value |
|---|---|
| Observations per call | at most 64, with unique keys |
| Size of one observation | 8192 bytes as compact JSON |
| Records per call | at most 32, of kinds declared in `storage` |
| Values | plain JSON: printable ASCII text up to 2048 characters, keys of letters, digits and `_ . : -` (1-64), at most 8 levels, integers within ±2^53 |
| An exception, or an invalid item | the whole result is refused and the operation counts as failed (`invalid_response`) |

An `Observation` is one fact: `Observation(key, data={}, confidence="high")`.

- `key` is 1-64 characters, lower case, of letters, digits and `_ . : -`, starting with a letter (for example
  `mail:mx` or `record:spf`). It identifies the fact within the asset and check type.
- `data` is an object.
- `confidence` is `high`, `medium` or `low`.

SafeClick stores observations the way it stores records: an unchanged observation only moves its "last seen" time,
and a changed one starts a new entry. Finding rules read the **current** observations of their check type.

## Operation kinds

An extension never opens a connection. It asks for operations, and SafeClick performs each one with its own safe
network layer after checking the organisation, the asset, its authorisation, the extension's policy and its kill
switch. These are the kinds SafeClick's executor serves. An extension can't add one; a new kind is a new SDK version.

| Kind | What it is for | `port` | `path` |
|---|---|---|---|
| `DNS_QUERY` | One DNS question about the host. Put the record type in `params.record_type` (`A`, `AAAA`, `CNAME`, `NS`, `MX`, `TXT`, `CAA`, `SOA`) | `null` | `null` |
| `TLS_HANDSHAKE` | A TLS connection to the host: protocol, cipher, whether the certificate verified | usually 443 | `null` |
| `TLS_CERTIFICATE_FETCH` | The certificate the host presents | usually 443 | `null` |
| `WEB_PAGE_REQUEST` | One HTTPS GET of a path on the host (no redirects followed) | usually 443 | the path, for example `/` |
| `WEB_PAGE_FACTS` *(1.4.0)* | One HTTPS GET of a page on the host, read inside SafeClick's executor: you get [facts](#page-facts), never the page | 443 or `null` | `/` or a plain page path |
| `WEB_EXPOSURE_CHECK` *(1.4.0)* | Whether one item of [SafeClick's list](#exposed-files) is public. Name it in `params.item` | 443 or `null` | `null` |
| `DNS_DISCOVERY_QUERY` | DNS questions that discover names below the host | `null` | `null` |
| `RDAP_QUERY` | The domain's registration data over RDAP | `null` | `null` |
| `WHOIS_QUERY` | The domain's registration data over WHOIS | `null` | `null` |
| `IP_RDAP_QUERY` | Registration data of an address the host resolves to | `null` | `null` |

An `OperationRequest(kind, target_host, port=None, path=None, params={})` is checked when it is created
(`OperationError` otherwise):

| Field | Rule |
|---|---|
| `kind` | One of the kinds above, and one your check type declares |
| `target_host` | A lower-case host name (letters, digits, `-` and dots, at most 253 characters). It must be the asset's own host |
| `port` | 1-65535 or `null` |
| `path` | An absolute path of at most 255 URL characters, or `null` |
| `params` | At most 16 entries. Keys are lower snake case (1-40 characters). Values are strings of at most 255 characters, 32-bit integers, booleans or `null` |

**A request always names the asset's own host.** `target_host` can't be another domain (such as an SPF `include:`
target), a parent domain or a name below the host.

**Names below the host** (since 1.4.0). A `DNS_QUERY` may carry `params.name_prefix`: `_dmarc`, `_mta-sts`, `_smtp._tls`,
or `<selector>._domainkey` with one selector (lower-case letters, digits and `-`, at most 63 characters). The record
type is then `TXT` or `CNAME`. `target_host` stays the asset's host and SafeClick builds the final name, which the
answer repeats in `data.name`. Any other prefix cancels the job (`extension_policy_denied`).

```python
dns_query(target.identifier, "TXT", name_prefix="_dmarc")
```

### Page facts

`page_facts(host, path="/")` asks for one page. A path other than `/` has at most 8 plain segments, no dot segments,
encoding or query, and a file name only with a page extension (`.html`, `.htm`, `.php`, `.asp`, `.aspx`, `.jsp`). The
organisation's testing authorisation must permit the path. At most 5 pages per run. Redirects are recorded
(`outcome: "redirect"`), never followed.

`safeclick-ext shape WEB_PAGE_FACTS` prints everything you get: status, title, generator, security headers, cookie
counts, scripts (host, short path digest, whether they have an integrity attribute), digests of inline scripts, counts
of suspicious script patterns, forms and their targets, frames, hidden links, mixed content and stated software. The
list of detectors is SafeClick's; you can't send a pattern or a selector. You never get the page, text beyond the
title, script code, cookie names or values, form values, or URLs with paths. Values come from the page, so treat them as
hostile text, and treat a pattern count as a hint, not a verdict. `complete: false` means a limit was reached.

### Exposed files

`exposure_check(host, item)` asks for one item of SafeClick's list. At most 5 per run, and SafeClick spaces them out.
SafeClick doesn't run this kind live yet (`LIVE_REFUSED_KINDS`): results stay simulated, and `run --live` skips such a check.
You can declare `"live": true` already; `check` tests the adapter for it.

| Item | What it looks for |
|---|---|
| `git_repository` | A public `.git` folder |
| `environment_file` | A public `.env` file, which often holds passwords |
| `backup_archive` | A common backup archive in the web folder |
| `database_dump` | A database dump in the web folder |
| `directory_listing` | A web server listing a folder's files |

The answer is `item`, `status`, `content_type`, `size`, `signature_matched` and `exposed`. `exposed` is true only for
a success status with the item's own signature, so a "page not found" that answers 200 doesn't count. The file's
content is never returned, stored or logged.

`request.to_dict()` gives the exact JSON form that your adapter and your fixtures use:
`{"kind", "target_host", "port", "path", "params"}`.

The result your check receives is the `data` your adapter returns, in the shape you declare in `result_schema`. The
dev kit's `record` command saves these reference shapes, and the template uses the first one:

| Kind | Reference `data` |
|---|---|
| `DNS_QUERY` | `{"name": "example.com", "type": "MX", "status": "present" \| "no_records" \| "nxdomain", "records": ["10 mail.example.com"]}` |
| `TLS_HANDSHAKE` | `{"host", "port", "protocol": "TLSv1.3", "cipher", "verified": true, "verify_error": ""}` |
| `TLS_CERTIFICATE_FETCH` | `{"fingerprint_sha256", "serial", "subject", "subject_cn", "issuer", "issuer_cn", "issuer_o", "not_before", "not_after", "san": [{"type": "dns", "value": "example.com"}], "san_count", "san_status", "signature_algorithm", "key_type", "key_bits", "key_curve"}`: the certificate fields SafeClick's executor parses and [`helpers.certificates`](helpers.md#certificates) reads (`record` can't read the last four with the standard library and leaves them out) |
| `WEB_PAGE_REQUEST` | `{"url", "status": 200, "headers": [["name", "value"]], "body_bytes": 1234}` |

## Adapters

The adapter is the code that answers one operation inside SafeClick's isolated executor. It is one module file in your
package, named by `check_types[].adapter`, with one function:

```python
def run(request: dict, limits: dict, net=None) -> dict:
    return {"result_code": "ok", "data": {...}}
```

- `request` is `OperationRequest.to_dict()` of one planned operation, already checked again by SafeClick.
- `limits` is `{"deadline_seconds": float, "max_result_bytes": int}`.
- `net` is `None` in **simulated** mode, where your adapter returns a deterministic, synthetic answer for the planned
  operation. In [live mode](#live-mode) it holds one callable.

It returns exactly `{"result_code": str, "data": dict}`:

| Result code | Meaning | `data` |
|---|---|---|
| `ok` | The operation succeeded | Matches `result_schema` |
| `no_records` | The operation succeeded and found nothing | Matches `result_schema` |
| `timeout` | The operation timed out | `{}` |
| `executor_rejected` | The adapter refuses this request (for example, a kind or parameter it doesn't handle) | `{}` |

Any other code, data that doesn't match the schema, or data that fails SafeClick's re-check makes the operation fail
with `invalid_response`. `data` is at most 65536 bytes as compact JSON (`safeclick_sdk.adapters.validate_adapter_output`
checks the envelope and size).

### Live mode

Since 1.4.0 a check type may declare `"live": true`. SafeClick runs such a check live only when its operator has enabled
live extension checks and approved this check for this asset; until then its results are simulated. A check type
without it never runs live.

`net` is then a mapping with **one** callable, named after the request's kind in lower case (`net["dns_query"]`,
`net["web_page_facts"]`). It takes no arguments and may be called once. SafeClick has already bound it to this request:
the target resolved once to a pinned public address, no redirects, no proxies, strict deadlines and sizes. It returns
`{"result_code", "data"}` in the shape `safeclick_sdk.shapes` documents, so an adapter can simply return it:

```python
def run(request, limits, net=None):
    if net is not None:
        return net["dns_query"]()
    return {"result_code": "ok", "data": ...}    # simulated
```

An adapter that gets `net` must answer from it. A made-up answer would be stored as real, so `safeclick-ext check` runs
every live adapter with a recording fake and refuses one that doesn't call `net` exactly once, whose answer doesn't
follow what `net` said, or that answers `ok` when `net` failed.

SafeClick never compares a live record with a simulated one. Once an asset has live results for a kind, views and rules
see only those.

**Rules for adapters.** SafeClick checks these where it can, and its reviewers check the rest:

- Use the standard library only. Never import `socket`, `ssl`, `http`, `urllib`, `subprocess` or anything similar.
  Network work goes through `net`.
- Never read files or the environment.
- The module must load **on its own**. SafeClick's executor loads the adapter file without your package (no package
  `__init__`, no imports of your other modules, no SDK). `safeclick-ext run --adapter` loads it the same way.
- Keep the output small and bounded.

SafeClick runs the adapter only from the reviewed, installed files whose hashes it recorded when it deployed the
release. Any other file, a link or a changed file makes the executor stop without output.

## Result schemas

`result_schema` declares the shape of your adapter's `data`, in a deliberately small subset of JSON Schema. Storage
kinds use the same subset for their payloads. It is closed by default, so a manifest can't declare a shape SafeClick
doesn't check.

| Type | Allowed keys |
|---|---|
| `object` | `type`, `properties` (name to schema; names of at most 64 characters), `required` (names in `properties`), `additionalProperties` (only `false`, the default: unknown keys are refused) |
| `array` | `type`, `items` (one schema, required), `maxItems` (at most 500; default 100) |
| `string` | `type`, `maxLength` (at most 4096; default 255), `enum` (at most 50 strings) |
| `integer`, `number` | `type`, `minimum`, `maximum` |
| `boolean`, `null` | `type` |

- `type` is required on every node, and the root is an `object`.
- A schema is at most 8 levels deep and has at most 200 nodes.
- Any other key is an error (`$ref`, `oneOf`, `pattern`, `format` and so on).
- A value that may be absent is left out of `required`. There are no union types, so model "string or null" as an
  optional property.

`safeclick_sdk.schema.validate_schema(schema)` checks a schema, and `validate_value(schema, value)` lists every way a
value breaks it.

## Finding rules

A finding rule reads the current observations of its check type for one asset and **proposes** findings. It never
writes one. SafeClick's findings engine deduplicates, creates, resolves and reopens findings, records which extension
proposed them, respects accepted risks and audits every change.

```python
from safeclick_sdk import FindingRule
from safeclick_sdk.findings import finding


class NoMailServersRule(FindingRule):
    def evaluate(self, evidence, context):
        mx = next((o for o in evidence if o.key == "mail:mx"), None)
        if mx is None or mx.data.get("servers"):
            return []
        return [finding("The domain has no mail servers", "No MX records were found ...",
                        severity="LOW", category="DNS", dedupe_key="no-mx", evidence="mail:mx")]
```

- `evaluate(evidence, context)` gets the observations (a sequence of `Observation`) and a `CheckContext`. It returns
  the findings the evidence supports now. An empty list means "no problem".
- It is pure.
- Each proposal uses a severity SafeClick knows and the **category the rule declares** in the manifest. A rule returns
  at most 20 proposals.
- If a rule raises an exception or proposes something invalid, SafeClick logs it and skips that rule. Other rules
  still run.

The **dedupe key** says "the same problem on the same asset". A finding is identified as
`<extension id>.<RULE KEY>#<dedupe_key>` on the asset:

- while the rule keeps proposing it, the finding stays open, and its title, description and severity follow the latest
  proposal;
- when the rule stops proposing it, SafeClick resolves the finding;
- when the rule proposes it again later, SafeClick reopens it.

Keep dedupe keys stable: don't put times or counts in them.

A `ProposedFinding` has `title` (at most 200 characters), `description` (at most 2000), `severity`, `category`,
`dedupe_key` (1-64 characters of letters, digits and `_ . : -`) and `evidence_reference` (an observation key, at most
64 characters).

### Known-flaws data

Since 1.4.0 a rule can compare a version with SafeClick's set of publicly known flaws. The manifest names the products
(`"reference_products": ["jquery"]`), and `context.reference` answers for those only:

```python
lookup = context.reference.lookup("jquery", "3.4.1")
```

| `lookup.status` | Meaning |
|---|---|
| `affected` | `lookup.flaws`, worst first: `affected_from`, `affected_before`, `fixed_version`, `severity`, `link_id` |
| `none_known` | The set covers the product and lists nothing for this version |
| `not_assessed` | SafeClick can't tell. `lookup.reason`: `no_data`, `old_data` (older than 45 days), `not_covered`, `not_declared` or `version_unreadable` |

`not_assessed` is never "no flaws". When a lookup found no set, an old one or an uncovered product, SafeClick keeps the
findings that rule raised earlier. `context.now` is the time of the evaluation (`YYYY-MM-DDTHH:MM:SSZ`).

### Building findings

`safeclick_sdk.findings` checks what SafeClick would refuse before SafeClick sees it:

| Helper | What it does |
|---|---|
| `finding(title, description, *, severity, category, dedupe_key, evidence="")` | A `ProposedFinding`. It raises `FindingBuildError` for an unknown severity or category, or a value that is too long |
| `dedupe_key(*parts)` | A stable key from parts: `dedupe_key("dmarc", "missing")` gives `"dmarc:missing"`. Unsafe characters become `-`, and a key longer than 64 characters is shortened with a hash, so it stays stable and unique |
| `severity_for_days(days, thresholds, default=None)` | The first severity whose limit the days are under: `severity_for_days(12, [(0, "HIGH"), (14, "MEDIUM"), (30, "LOW")])` gives `"MEDIUM"`. `None` days, or days past every limit, give `default` |

Write findings for the people who read them:

- say what is wrong and why it matters;
- say what to do about it;
- don't claim more than the evidence shows.

Severities are `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` and `INFORMATIONAL`. Categories are listed in the
[manifest reference](manifest.md#finding_rules).
