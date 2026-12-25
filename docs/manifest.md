# Manifest reference (`safeclick.json`)

The manifest sits in your package folder next to `entry.py`. `safeclick_sdk.load_manifest(path)` validates it exactly
as SafeClick does and raises `ManifestError` with the path of the problem (for example `check_types[0].operations[1]`).
Validation is strict: unknown keys, wrong types, values out of range and repeated JSON keys are errors. A manifest is
at most 64 KiB.

The allowed values (asset types, categories, severities, icons) are public constants in `safeclick_sdk.vocabulary`;
SafeClick keeps its own lists equal to them.

## Top level

| Key | Required | Value |
|---|---|---|
| `id` | yes | Lower-case letters, digits and `_`, 3-41 characters, starting with a letter. Also your package name. Never changes |
| `name` | yes | Display name, at most 80 characters |
| `version` | yes | `MAJOR.MINOR.PATCH`. Equal to `pyproject.toml`'s version; each release must be newer than the installed one |
| `sdk` | yes | The SDK versions you support: `">=X.Y.Z,<A.B.C"` (both bounds, at most 40 characters). SafeClick installs the extension only when its SDK version is inside |
| `summary` | no | One line for the catalogue, at most 200 characters |
| `description` | yes | At most 2000 characters |
| `publisher` | yes | Who publishes it, at most 80 characters |
| `category` | yes | `DOMAIN_SECURITY`, `WEBSITE_SECURITY`, `EMAIL_SECURITY` or `THREAT_INTELLIGENCE` |
| `icon` | yes | `activity`, `globe`, `mail`, `radar` or `shield` |
| `asset_types` | yes | 1-20 of `DOMAIN`, `SUBDOMAIN`, `IP_ADDRESS`, `URL`, `WEB_APPLICATION`, `CLOUD_RESOURCE`, `NETWORK_DEVICE`, `ENDPOINT`, `SERVER`, `OTHER` |
| `tier` | yes | `free` (every plan) or `premium` (paid plans) |
| `verification` | yes | `NONE` or `VERIFIED`: what you ask for. It is a hint: [SafeClick's operator decides](storage-modules-addons.md#who-decides-about-ownership-verification) whether your extension needs verified assets. A `VERIFIED_NON_INTRUSIVE` check type needs a verified asset either way |
| `authorisation` | yes | `["TESTING_AUTHORISATION"]`, optionally with `"PUBLIC_AUDIT"`. Every extension must accept a testing authorisation. `"PUBLIC_AUDIT"` says you expect to run on a customer's confirmation; it grants nothing, and leaving it out prevents nothing |
| `check_types` | no | Up to 20 [check types](#check_types) |
| `run_order` | with checks | Every check type key exactly once, in the order SafeClick runs them |
| `finding_rules` | no | Up to 50 [finding rules](#finding_rules) |
| `storage` | no | Up to 20 [record kinds](#storage) |
| `views` | no | Up to 20 [views](#views) |
| `modules` | no | Up to 10 [modules](#modules) |
| `reference_products` | no | Since 1.4.0: up to 50 product ids (lower-case letters, digits and `-`) your rules look up in SafeClick's [known-flaws data](checks-and-operations.md#known-flaws-data) |
| `statement_addon` | no | [Extra text](#statement_addon) shown to customers below SafeClick's confirmation statement |

Keys that would make one extension depend on another (`depends_on`, `dependencies`, `requires`, `extensions`,
`peer_dependencies`) are refused with their own message: extensions never depend on each other.

`uses_core_checks`, `scheduled_jobs`, `ui` and `signature` exist for older, internal extensions. An SDK-based
extension leaves them out (`check` refuses scheduled jobs, which need code SafeClick doesn't run for SDK-based
extensions; SafeClick has no core checks to list).

## `check_types`

```json
{
  "key": "MX",
  "name": "Mail servers",
  "assessment_class": "PUBLIC_PASSIVE",
  "operations": ["DNS_QUERY"],
  "adapter": "mail_servers.adapter",
  "check": "mail_servers.checks:MailServersCheck",
  "result_schema": {"type": "object", "properties": {"...": {"type": "string"}}}
}
```

| Key | Value |
|---|---|
| `key` | `UPPER_SNAKE_CASE`, 2-40 characters, unique. SafeClick shows it as `<id>.<KEY>` |
| `name` | At most 80 characters |
| `assessment_class` | `PUBLIC_PASSIVE` (reads only what anyone can read, such as public DNS) or `VERIFIED_NON_INTRUSIVE` |
| `operations` | 1-8 [operation kinds](checks-and-operations.md#operation-kinds) this check may request. A request of any other kind cancels the run |
| `adapter` | The module (inside your package) that answers operations: `package.module` |
| `check` | Your `Check` subclass: `package.module:ClassName` |
| `result_schema` | The shape of the adapter's `data`, in the [result-schema subset](checks-and-operations.md#result-schemas) |
| `live` | Optional (1.4.0), default `false`: this check may run live once SafeClick's operator approved it. Its adapter must answer from `net` ([how](checks-and-operations.md#live-mode)). Not for `RDAP_QUERY`, `WHOIS_QUERY`, `IP_RDAP_QUERY` or `DNS_DISCOVERY_QUERY` |

All the kinds of one check type must need the same testing technique (`safeclick_sdk.operations.KIND_TECHNIQUES`): use
a check type each for DNS, TLS, page and exposure operations. A check type using `WEB_EXPOSURE_CHECK` is
`VERIFIED_NON_INTRUSIVE`.

## `finding_rules`

```json
{"key": "NO_MAIL_SERVERS", "check_type": "MX", "category": "DNS", "default_severity": "LOW",
 "rule": "mail_servers.rules:NoMailServersRule"}
```

| Key | Value |
|---|---|
| `key` | `UPPER_SNAKE_CASE`, unique. Findings show as `<id>.<KEY>` |
| `check_type` | One of your check type keys: the rule sees that check's observations |
| `category` | `TLS_CERTIFICATE`, `DNS`, `CONFIGURATION`, `EXPOSURE`, `AUTHENTICATION`, `ACCESS_CONTROL`, `INJECTION`, `CRYPTOGRAPHY`, `SOFTWARE_VULNERABILITY` or `OTHER` |
| `default_severity` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` or `INFORMATIONAL` |
| `rule` | Your `FindingRule` subclass: `package.module:ClassName` |

## `storage`

```json
{"kind": "mail_servers", "version": 1, "max_bytes": 8192, "schema": {"type": "object", "...": "..."}}
```

| Key | Value |
|---|---|
| `kind` | Lower snake case, 2-40 characters, unique |
| `version` | 1-1000. Raise it when the payload's shape changes (old records keep their version) |
| `schema` | The payload's shape, in the result-schema subset |
| `max_bytes` | Optional, at most 65536 (default 16384): the payload's size as compact UTF-8 JSON |

See [Storage](storage-modules-addons.md#storage).

## `views`

```json
{"key": "MAIL_SERVERS", "title": "Mail servers", "placement": "asset_tab",
 "provider": "mail_servers.views:MailServersView", "reads": ["mail_servers"]}
```

| Key | Value |
|---|---|
| `key` | `UPPER_SNAKE_CASE`, unique |
| `title` | At most 80 characters |
| `placement` | `asset_tab` (a tab on an asset's page), `dashboard_card` (a card on the dashboard) or `extension_page` (a page of its own) |
| `provider` | Your `ViewProvider` subclass: `package.module:ClassName` |
| `reads` | Optional: the record kinds the view reads (declared in `storage`) |
| `asset_types` | Optional, `asset_tab` only: the asset types the tab appears for (some of the extension's) |
| `order` | Optional, `extension_page` only (1.4.0): 0-999, its place in the extension's navigation. Pages without one come after, in the manifest's order |
| `icon` | Optional, `extension_page` only (1.4.0): `activity`, `alert`, `bug`, `chart`, `code`, `file`, `globe`, `history`, `link`, `list`, `lock`, `mail`, `radar`, `shield` or `store` |

See [View blocks](view-blocks.md).

## `modules`

```json
{"key": "MAIL_SERVERS", "name": "Mail servers", "description": "Looks up the domain's mail servers.",
 "default": true, "checks": ["MX"], "views": ["MAIL_SERVERS"]}
```

| Key | Value |
|---|---|
| `key` | `UPPER_SNAKE_CASE`, unique |
| `name`, `description` | At most 80 and 300 characters |
| `default` | `true` or `false`: whether the module is on when an organisation installs the extension |
| `checks`, `views` | Your check types and views in this module (at least one in total). Each belongs to at most one module |

See [Modules](storage-modules-addons.md#modules).

## `statement_addon`

```json
{"version": "2026-12-22a",
 "text": "Reads the domain's public mail records (MX) from public DNS.",
 "checks": [{"check": "MX", "operation": "DNS_QUERY", "target_scope": "attested_host"}]}
```

Needs `"PUBLIC_AUDIT"` in `authorisation`. `version` is `YYYY-MM-DD` plus a lower-case letter; `text` is plain text
of at most 2000 characters; `checks` (1-20) lists public-passive check types with one of their operation kinds each,
scope `attested_host`. SafeClick shows `text` below its own statement as extra detail. An add-on grants nothing, isn't
needed to run on a customer's confirmation, and never makes a customer confirm again. See
[Statement add-ons](storage-modules-addons.md#statement-add-ons).
