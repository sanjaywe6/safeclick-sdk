# Testing with fixtures

You test an extension without SafeClick, a database or the network. The dev kit's `run` is a pretend SafeClick: it
runs your checks, rules, storage and views the way SafeClick does, with SafeClick's limits, against **fixtures**, which
are files of operation results.

## Fixtures

A fixture is one asset and the answers SafeClick's executor would give for the operations your checks plan. Fixtures
live in `fixtures/*.json`:

```json
{
  "format": "safeclick-fixtures/1",
  "description": "A domain with two mail servers.",
  "asset": {"asset_type": "DOMAIN", "identifier": "example.com", "verified": true},
  "responses": [
    {
      "operation": {"kind": "DNS_QUERY", "target_host": "example.com", "port": null, "path": null,
                    "params": {"record_type": "MX"}},
      "result_code": "ok",
      "data": {"name": "example.com", "type": "MX", "status": "present",
               "records": ["10 mx1.example.com", "20 mx2.example.com"]}
    }
  ]
}
```

| Key | Value |
|---|---|
| `format` | `safeclick-fixtures/1` |
| `description` | Optional: what the fixture shows |
| `asset` | `asset_type`, `identifier` and `verified` (default `true`). `run` runs checks on host-named assets: `DOMAIN`, `SUBDOMAIN`, `URL` and `WEB_APPLICATION` |
| `responses` | At most 500. Each one is `operation` (exactly `OperationRequest.to_dict()`), `result_code` and `data` |
| `schedule` | Optional (1.4.0): `daily` (default), `weekly`, `monthly` or `off`, what views see in `context.checks` |
| `reference` | Optional (1.4.0): the [known-flaws set](checks-and-operations.md#known-flaws-data) rules see, `{"version", "age_days", "products": [...], "flaws": [{"product", "affected_from", "affected_before", "fixed_version", "severity", "link_id"}]}`. Without it, lookups answer `not_assessed` |

- A response answers a planned operation only when **everything** matches: kind, host, port, path and parameters. A
  planned operation without a response is reported as a problem.
- `data` is what your adapter would return. It goes through the same checks as a real result: the result code, the
  `result_schema` and SafeClick's re-check of the values.
- Use the example domains (`example.com`, `example.net`, `example.org` and names below them) and documentation
  addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`) in fixtures you publish.
- Write one fixture per situation you want to show (healthy, a problem, a lookup that timed out, a domain that doesn't
  exist).

## `safeclick-ext run`

```
safeclick-ext run                      # every fixture, in name order
safeclick-ext run healthy no_mail      # these fixtures, in this order
safeclick-ext run --adapter            # answer with your simulated adapter instead of the fixture responses
safeclick-ext run --enable HISTORY     # switch on a module that is off by default
safeclick-ext run --disable HISTORY    # switch off a module that is on by default
safeclick-ext run --live               # live check types only; the adapter's `net` answers from the fixtures
safeclick-ext run --json               # machine-readable report
safeclick-ext run --now 2026-12-22T09:00:00Z   # the time of the last fixture (default: now)
```

Fixtures run in order as **successive runs** of the same organisation, one hour apart. You can see findings open, stay
open, resolve and reopen, and records gain history. For each fixture, `run` mirrors SafeClick's steps:

1. Only check types of modules that are on, and only for an asset type the manifest covers. Checks run on a
   testing-authorisation basis, so a fixture with `"verified": false` ends `blocked` (`asset_not_verified`). SafeClick's operator may
   allow more ([who decides](storage-modules-addons.md#who-decides-about-ownership-verification)); `run` doesn't.
2. `plan` with SafeClick's limits.
3. Each request is checked against the manifest and the asset's host.
4. The answer comes from the fixture, or from your adapter loaded on its own as SafeClick's executor loads it
   (`--adapter`).
5. `parse` with SafeClick's limits; observations and records are stored as SafeClick stores them.
6. Finding rules evaluate the current observations; findings open, stay, resolve and reopen by dedupe key.
7. Views render with the stored records and must be valid view data.

The report lists every run, operation, finding change, record and view, then every problem with its reason. SafeClick
doesn't tell its customers why it refused something; `run` tells you. `run` exits with 0 when there are no problems
and 1 otherwise.

A **warning** is worth fixing, but SafeClick accepts the run: today, a second record of the same kind in one run, which
SafeClick would drop.

Where SafeClick's behaviour depends on its server state, `run` does the simplest thing:

- one organisation;
- each fixture is one run;
- no retries, accepted risks or retention;
- all records from the pretend runs are marked `simulated` (with `--live`, live).

## `safeclick-ext preview`

```
safeclick-ext preview                  # http://127.0.0.1:8765/
safeclick-ext preview --port 8800 healthy
```

`preview` draws your views with SafeClick's look, in light and dark themes, from the same pretend run (it takes the
same fixture, `--adapter` and `--enable` arguments). `/gallery` shows every block type, which is where the pictures in
the [view blocks reference](view-blocks.md) come from. `preview` listens on `127.0.0.1` only, serves no scripts and
stops with Ctrl+C. It uses your system's font rather than SafeClick's.

## `safeclick-ext record` (development only)

```
safeclick-ext record --domain example.com --own-domain --resolver 192.0.2.53
```

`record` saves real answers from **a domain you own** as a fixture (`fixtures/recorded-<domain>.json`), so your
fixtures look like the real thing. It is the only part of the SDK that uses the network, and it never ships in an
extension.

- `--own-domain` confirms that you own the domain. Don't record domains you don't own.
- `--resolver` is the address of the DNS resolver to ask (needed for `DNS_QUERY`).
- It runs your check's planned operations with plain standard-library lookups (at most 20, each with a short timeout).
  It refuses private and local addresses and never follows redirects.
- It records `DNS_QUERY`, `TLS_HANDSHAKE`, `TLS_CERTIFICATE_FETCH` and `WEB_PAGE_REQUEST` in the
  [reference shapes](checks-and-operations.md#operation-kinds), and warns when an answer doesn't match your
  `result_schema`. Write fixtures for the other kinds by hand.
- `--out` names the file, `--force` replaces an existing one, and `--asset-type` is `DOMAIN` (default) or `SUBDOMAIN`.

Check a recorded fixture before you commit it: it holds your domain's real names and addresses.

## Unit tests

The template's `tests/test_extension.py` runs fixtures through the same pretend SafeClick and checks the report:

```python
from safeclick_sdk.devkit.pretend import run_project
from safeclick_sdk.devkit.project import find_project, load_fixture

project = find_project(ROOT)
report = run_project(project, [load_fixture(ROOT / "fixtures" / "healthy.json")])
assert report.problems == []
assert [f.status for f in report.findings] == []
assert report.views[0].data["blocks"][0]["cards"][0]["value"] == "2"
```

`run_project(project, fixtures, *, enable=(), use_adapter=False, now=None)` returns a report with:

| Field | Value |
|---|---|
| `problems` | Every problem found, with its reason (empty when all is well) |
| `scenarios` | One per fixture: its checks, each with its status, outcome and operations |
| `findings` | Each with `id` (`<extension>.<RULE>#<dedupe_key>`), `status` (`open` or `resolved`), `severity` and `title` |
| `records` | The stored records |
| `views` | Each view's rendered `data`, or `None` when it couldn't be shown |

Run the tests with `python -m unittest discover -s tests`. The template's `check.yml` workflow runs `check`, `run` and
the tests on every push and pull request.

You can also test pieces on their own, since they are plain Python:

- call `plan` and `parse` with an `AssetSnapshot` and a `CheckContext`;
- call a rule's `evaluate` with observations;
- call a view's `render` with a `ViewContext` holding a `RecordSet` of `StoredRecord` items, then check the result
  with `safeclick_sdk.view_problems`.

`safeclick-ext check` runs every fixture twice, once with its responses and once with your simulated adapter, so keep
your adapter's synthetic answers valid too.
