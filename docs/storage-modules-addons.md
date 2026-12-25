# Storage, modules and statement add-ons

## Storage

An extension keeps its data in SafeClick, not in tables of its own: no models, no migrations, no API endpoints, no
database handle. It declares the **kinds** of record it keeps in the manifest's `storage` (see the
[manifest reference](manifest.md#storage)). Each kind has a version, a payload schema and a size cap:

```json
"storage": [{"kind": "mail_servers", "version": 1, "max_bytes": 8192, "schema": {"type": "object", "...": "..."}}]
```

### Writing records

A check's `parse()` may return `Record(kind, payload)` items next to its observations:

```python
from safeclick_sdk import Observation, Record

return [
    Observation(key="mail:mx", data={"status": status, "servers": servers}),
    Record(kind="mail_servers", payload={"status": status, "servers": servers}),
]
```

SafeClick checks each record against its kind: the kind must be declared, the payload must match the schema and fit
in `max_bytes`, and the values must be plain JSON (see below). It then stores the record for the organisation, the
installation and the asset being checked, stamped with the time SafeClick observed it. If one item of a `parse()`
result is invalid, SafeClick refuses all of them (the operation ends `invalid_response`). One `parse()` call returns at
most 32 records.

**One record per kind, asset and run.** If one run returns two records of the same kind, SafeClick keeps the first and
drops the other; `safeclick-ext run` warns about it. Put everything one run finds in one record, or give each question its
own kind.

**Live and simulated records are never compared.** The first live record starts a new history.

**History grows only on a change.** If a payload equals the newest stored record of the same kind and asset,
SafeClick doesn't add a record. It only moves that record's `last_observed_at` and raises its `seen_count`.

**Plain JSON.** Payload values are checked again the way observations are:

- strings and keys are printable ASCII (space to `~`), at most 2048 characters. Write international domain names as
  punycode (`xn--...`);
- nesting is at most 8 levels deep;
- integers stay within ±2^53; numbers are finite.

`safeclick_sdk.storage.record_problems(kind, payload)` returns every reason SafeClick would refuse a payload, and
`payload_size(payload)` returns the size it counts (compact UTF-8 JSON).

### Reading records in a view

A view lists the kinds it reads in `views[].reads`. SafeClick loads those records before calling `render` and hands
them over as `context.records`, a read-only `RecordSet` (newest first, at most 500; the newest record of every kind and asset is always among them, unless those alone pass the
limit, which `context.records_limited` tells you):

| Call | Returns |
|---|---|
| `records.query(kind=None, *, asset_id=None, since=None, until=None, limit=None)` | Records of `kind` (any kind if `None`) for `asset_id` (any if `None`) observed in `[since, until)`, newest first. Times are `YYYY-MM-DDTHH:MM:SSZ` |
| `records.latest(kind, asset_id=None)` | The newest record, or `None` |
| `records.kinds()` | The kinds present |
| `len(records)`, `iter(records)` | All records |

A `StoredRecord` has `kind`, `version`, `asset_id`, `observed_at` (when this payload was first seen),
`last_observed_at`, `seen_count`, `simulated` (`True` when it came from a simulated run) and `payload` (read-only).

On an `asset_tab` the set holds that asset's records. On a `dashboard_card` or an `extension_page` it holds the records
of every asset the extension covers in the organisation. Use `asset_id` to group them.

### Change detection

```python
from safeclick_sdk.storage import changes, diff

for record, what in changes(context.records.query("mail_servers")):
    ...   # oldest first; `what` is the list of Change items since the record before it
```

- `diff(before, after, max_changes=200)` lists what changed between two payloads as `Change(path, change, before,
  after)`. `path` is dotted (`servers[0].host`), and `change` is `added`, `removed` or `changed`. Objects are compared
  key by key and lists position by position. `before=None` means everything was added.
- `changes(records)` takes records of one kind and asset and returns them oldest first, each with what changed since
  the one before it. Records of another kind, asset or version aren't compared with each other.

Sort lists inside payloads (as the template sorts its servers) so that a change of order isn't reported as a change.

### Versions, retention and uninstalling

- **Changing a payload's shape:** raise the kind's `version` and change its schema. Records written under an earlier
  version are kept as they were. Read `StoredRecord.version` and convert old payloads in your view.
- **Retention:** SafeClick removes records older than its retention period. Don't rely on keeping history forever.
- **Uninstalling** an extension keeps its records. Reinstalling it shows them again.

## Modules

A module is a part of the extension that an organisation can switch on or off: a set of check types and views (see the
[manifest reference](manifest.md#modules)).

- In SafeClick, the organisation's Owners and Admins switch modules on or off. `default` decides whether a module is
  on when the extension is installed.
- A check type in a module that is switched off doesn't run. A view in a module that is switched off isn't shown.
- Check types and views that belong to no module are always on.
- Each check type and view belongs to at most one module, and a module has at least one of either.
- Switching a module off keeps its stored records and findings.

In development, `safeclick-ext run` uses each module's `default`. `--enable KEY` switches on a module that is off by
default:

```
safeclick-ext run --enable HISTORY
```

## Statement add-ons

SafeClick's public audit lets an organisation have a website it doesn't verify checked passively, once an Owner or
Admin confirms a statement for that exact website. SafeClick's base statement covers no extension check. An
extension whose public-passive checks should run on that basis declares an **add-on** in `statement_addon` (see the
[manifest reference](manifest.md#statement_addon)):

```json
"statement_addon": {
  "version": "2026-12-22a",
  "text": "Reads the domain's public mail records (MX) from public DNS.",
  "checks": [{"check": "MX", "operation": "DNS_QUERY", "target_scope": "attested_host"}]
}
```

- `version` is `YYYY-MM-DD` plus a lower-case letter. Change it whenever the text or the checks change. Every
  confirmation records the version of each add-on it covered, so a changed add-on needs a new confirmation.
- `text` is plain text, at most 2000 characters, describing what the checks read and from where.
- `checks` lists exactly the public-passive check types the add-on covers, each with one operation kind the check
  declares. The only scope is `attested_host`: the exact website address that was confirmed (no other names, no
  subdomains, no paths).
- The extension needs `"PUBLIC_AUDIT"` in `authorisation`.
- `safeclick_sdk.statement.compose()` builds the text SafeClick would show: its base statement, then each add-on with a
  generated list of its checks.

**SafeClick doesn't run extension checks on a public-audit basis today.** The format is accepted and checked, so you
can declare an add-on. However, SafeClick still refuses a public-audit basis for every extension check, and runs them
only under a testing authorisation of a verified asset. This will change only after SafeClick's own security review,
in a later SafeClick release. Your manifest won't need to change.
