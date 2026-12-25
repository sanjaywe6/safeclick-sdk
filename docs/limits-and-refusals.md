# Rules, limits and refusals

SafeClick stores security-sensitive data for many organisations. Everything an extension sends it (requests,
results, observations, records, findings, views and releases) is treated as untrusted and checked before it is used.
This page lists what SafeClick checks, what it refuses, and why. The dev kit (`safeclick-ext run`, `preview` and
`check`) applies the same rules and tells you the reason, which SafeClick doesn't show to its customers.

## Why the rules exist

| Rule | Why |
|---|---|
| Extensions never open network connections; SafeClick performs every operation | So one place decides what may be contacted. It checks the organisation, the asset, its authorisation, the extension's policy and its kill switch, then contacts only public addresses through its safe network layer |
| A request names only the asset's own host and a kind the check declares | An extension can't reach anything the organisation hasn't authorised, and its manifest says exactly what it can do |
| `plan`, `parse`, rules and views are pure and time-limited | They run inside SafeClick's processes, so they must not slow it down, keep state or leak data between organisations |
| Adapters use the standard library only and load on their own | The executor runs with nothing but the reviewed adapter file and SafeClick's network callables |
| No front-end code; views are fixed blocks of plain text | Extension code never runs in a customer's browser, so it can't attack a session or show a fake login |
| No dependencies on other extensions or third-party packages | Each release is reviewed as one unit, and nothing outside the review is installed with it |
| No database, models or migrations | Data stays in SafeClick's storage, scoped to one organisation, size-capped and kept when an extension is uninstalled |
| Signed releases from your default branch, reviewed and published by SafeClick's staff | What runs is what you released and SafeClick reviewed |

## Limits

| What | Limit |
|---|---|
| Manifest | 64 KiB. Up to 20 check types, 50 finding rules, 20 storage kinds, 20 views, 10 modules and 20 asset types |
| Operation kinds per check type | 1-8 |
| `plan` | 1 second; at most 20 requests; each request at most 2048 bytes as compact JSON |
| `WEB_PAGE_FACTS`, `WEB_EXPOSURE_CHECK` | At most 5 requests of each per run. `WEB_EXPOSURE_CHECK` isn't run live yet |
| Request `params` | 16 entries; strings of at most 255 characters, 32-bit integers, booleans and `null` |
| Adapter result | 65536 bytes as compact JSON; result code `ok`, `no_records`, `timeout` or `executor_rejected` |
| Result schema | 8 levels, 200 nodes; strings of at most 4096 characters; arrays of at most 500 items; enums of at most 50 values |
| Extension data (results, observations, records) | Printable ASCII text up to 2048 characters; keys of letters, digits and `_ . : -` (1-64 characters, records excepted); 8 levels; integers within ±2^53 |
| `parse` | 1 second; at most 64 observations (8192 bytes each) and 32 records |
| Record payload | `max_bytes` of its kind (default 16384, at most 65536) |
| Finding rule | At most 20 proposals; title 200 and description 2000 characters; dedupe key 64 characters |
| View | 1 second; 65536 bytes; 20 blocks; per-block caps in the [view blocks reference](view-blocks.md) |
| Records loaded for a view | 500: the newest of every kind and asset first, then older history |
| Known-flaws data | 50 products per manifest; a set older than 45 days isn't used |
| Release wheel | 2000 entries, 200 MiB unpacked |
| Fixture file (dev kit only) | 2 MiB, 500 responses |

## When a run goes wrong

A run is one check type on one asset. These are the outcomes you may see in SafeClick's run history, and in
`safeclick-ext run`:

| Outcome | What happened | What to do |
|---|---|---|
| `extension_plan_rejected` | `plan` raised an exception, took longer than 1 second, or returned something other than a list of at most 20 `OperationRequest` | Fix `plan`. The whole job is dropped |
| `extension_policy_denied` | A request used a kind the check type doesn't declare, a host other than the asset's own, a `name_prefix`, path or item SafeClick doesn't accept, or went over a cap | Declare the kind or fix the request. The job is cancelled at once and nothing further runs |
| `invalid_response` | The result had an unknown result code, or its data didn't match `result_schema` or SafeClick's re-check, or `parse` raised, timed out or returned an invalid item | Fix the adapter, the schema or `parse`. The operation counts as failed |
| `executor_rejected` | Your adapter refused the request, or SafeClick's executor refused to run it (for example, a changed adapter file) | Check the request your adapter receives |
| `timeout` | The operation took too long | Nothing; it runs again on the next schedule |
| `asset_not_verified` | The asset's ownership isn't verified and this check needs it: SafeClick's operator set the extension to Required, or the check uses a kind that [always needs a verified asset](storage-modules-addons.md#who-decides-about-ownership-verification) | The organisation verifies the asset |
| `path_not_public` | On a customer's confirmation, the request was for a page other than `/` or a port other than 443. Only that request is left out | Expected: the customer verifies the website to unlock it |
| `public_budget_not_assessed` | On a customer's confirmation, the plan had more than 5 requests. The rest are shown as not assessed | Put the most important requests first, or split the check |
| `extension_module_off` | The check type's module is switched off for the organisation (shown as `module_off` by `run`) | Expected. The check runs again once the module is on |
| `extension_check_not_live` *(`run --live` only)* | The check type doesn't declare `"live": true` | Expected, or [opt in](checks-and-operations.md#live-mode) |
| `live_kind_refused` *(`run --live` only)* | SafeClick doesn't run this kind live yet (`LIVE_REFUSED_KINDS`) | Expected: test the adapter with `check`, and the check without `--live` |
| `asset_type_not_covered` *(`run` only)* | The fixture's asset type isn't in your manifest's `asset_types`. SafeClick doesn't schedule the check for such an asset at all | Expected; the check doesn't apply |

A job is `completed` when no operation failed, `partially_completed` when some did and `failed` when all did. Records
and observations from the operations that succeeded are kept.

A finding rule that raises an exception or proposes something invalid is skipped and logged; other rules still run. A
view that is invalid or raises an exception is replaced by "This view couldn't be shown".

## What the installer refuses

SafeClick's installer downloads `release.json`, `release.json.sig` and the wheel from your GitHub release and checks
them in this order. `safeclick-ext check --release dist` makes the same checks with the same codes, apart from those
marked *server only*.

| Code | Refused when | Why |
|---|---|---|
| `not_signed` | The release lacks `release.json`, `release.json.sig` or the wheel | SafeClick installs signed releases only |
| `wrong_channel` *(server only)* | The GitHub release is marked as a pre-release | SafeClick follows stable releases |
| `bad_release_file` | `release.json` is too large, not JSON, not `safeclick-release/1`, missing a key, or has a malformed commit or digest; or the wheel it names isn't attached | The signed file must describe exactly one release |
| `key_revoked` *(server only)* | The key that signed it was revoked | A revoked key may have leaked |
| `bad_signature` | The Ed25519 signature over the exact bytes of `release.json` doesn't verify with the public key SafeClick trusts for your repository | Only you can release your extension |
| `wheel_hash_mismatch` | The wheel's SHA-256 differs from the signed `wheel_sha256` | The wheel is the one you signed |
| `tag_mismatch` | The signed tag is neither the version nor `v` plus the version | A release can't be moved to another version |
| `wrong_branch` | The release was built from a branch other than the one SafeClick follows for your repository | Releases come from your default branch |
| `commit_mismatch` *(server only)* | The tag on GitHub doesn't point at the signed commit | The tag and the signature agree |
| `not_on_branch` *(server only; `build` checks it locally)* | The signed commit isn't on the followed branch | Releases come from reviewed history |
| `bad_wheel` | Not a valid pure-Python `py3-none-any` wheel; too large; a file twice; a path outside the package, `..`, `:` or a link; scripts or data outside the package; not exactly one distribution, one package and one `safeclick.extensions` entry point inside the wheel; a version other than the release's | The wheel installs one package and nothing else |
| `bad_manifest` | No `<package>/safeclick.json`, too large, not JSON, a repeated key, invalid, an id or version other than the release's, or no testing authorisation | The manifest is the contract SafeClick enforces |
| `migrations_not_allowed` | The wheel contains a `migrations` package | Extension data belongs in SafeClick's storage |
| `extension_dependency` | The manifest declares a dependency on another extension | Extensions are independent |
| `sdk_incompatible` | SafeClick's SDK version is outside your `sdk` range | The extension would run against a contract it wasn't written for |
| `name_clash` *(server only)* | Another repository already provides the extension id, or a package name is already used on the server | One name, one source |
| `not_newer` *(server only)* | The version isn't newer than the installed one | Versions only move forward |

After these checks, SafeClick stages the build and its staff review it. Only staff publish it to the catalogue.

## What `check` refuses before a release

On top of the installer's checks, `safeclick-ext check` refuses what SafeClick's runtime or its reviewers would refuse:

- **a private key file** anywhere in the project folder (`private_key_file`). The release key belongs only in the
  GitHub secret;
- **layout:** more than one top-level package, no `safeclick.json` or `entry.py`, an `apps.py` (a Django app), a
  `migrations/` package, links or compiled files;
- **manifest:** scheduled jobs (SafeClick doesn't run them for SDK-based extensions), and an `sdk` range that doesn't
  include the SDK you are using;
- **code:** a module the manifest names that isn't a file inside the package, or a class that doesn't subclass the
  SDK's; an `entry.py` that doesn't define an `ExtensionEntry` pointing at the package's own `safeclick.json`;
- **imports:** Django, `cryptography`, network or process modules (`socket`, `ssl`, `http`, `urllib`, `subprocess`,
  `asyncio` and similar), file and system modules (`os`, `pathlib`, `shutil`, `sys`, `importlib` and similar;
  `entry.py` may use `os` and `pathlib`), threads, `pickle`, the dev kit, and anything outside the standard library, the
  SDK and your package. Calls to `eval`, `exec`, `compile`, `__import__`, `open`, `input`, `globals` and `vars` are
  refused too. An adapter may import the standard library only, with no relative imports;
- **live adapters:** the adapter of a check type with `"live": true` must answer from `net`
  ([how it is tested](checks-and-operations.md#live-mode));
- **fixtures:** every fixture runs twice, once with its responses and once with your simulated adapter, and must pass
  every rule on this page.
