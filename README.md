# safeclick-sdk

The versioned contract for building SafeClick extensions. An extension is a Python package that declares what it does
in a manifest (`safeclick.json`) and implements a few small, pure interfaces; SafeClick runs it. You need nothing from
SafeClick itself to build one: this package (standard library only, no dependencies) is the whole contract.

```
pip install safeclick-sdk
```

## What is in it

| Module | Contents |
|---|---|
| `safeclick_sdk.manifest` | `load_manifest(path)`: strict validation of `safeclick.json`, with the exact path of every problem (for example `check_types[0].operations[1]`) |
| `safeclick_sdk.vocabulary` | The values a manifest may use: asset types, finding categories, severities, marketplace categories, icons |
| `safeclick_sdk.checks` | `Check.plan()` and `Check.parse()`, `AssetSnapshot`, `CheckContext`, `CheckLimits`, `Observation` |
| `safeclick_sdk.rules` | `FindingRule.evaluate()` and `ProposedFinding` |
| `safeclick_sdk.operations` | `OPERATION_KINDS` (the network operations SafeClick performs for you) and `OperationRequest` |
| `safeclick_sdk.adapters` | The executor adapter contract and `validate_adapter_output` |
| `safeclick_sdk.schema` | The result-schema subset a check type declares, and its validator |
| `safeclick_sdk.version` | `SDK_VERSION` and `is_compatible(">=X.Y.Z,<A.B.C")` |
| `safeclick_sdk.entry` | `ExtensionEntry`, what an extension exposes under the `safeclick.extensions` entry point |
| `safeclick_sdk.views` | View blocks (1.2.0): `validate_view`, `ViewProvider`, `ViewContext`; SafeClick draws your screens from this data, you ship no HTML, JS or CSS |
| `safeclick_sdk.gallery` | Example view data for every block, and examples that must be refused (shared with SafeClick's own tests) |
| `safeclick_sdk.storage` | Records your checks keep (1.2.0): `Record`, `StoredRecord`, `RecordSet`, `record_problems`, change detection with `diff` and `changes` |
| `safeclick_sdk.statement` | Public-audit statement add-ons (1.2.0): `StatementAddon`, `compose` |
| `safeclick_sdk.findings` | Finding builders for rules (1.2.0) |
| `safeclick_sdk.helpers` | Shared parsing (1.2.0): `dns`, `mail` (SPF, DMARC), `certificates`, `web` (headers, redirects); no network access |

```python
from safeclick_sdk import load_manifest

manifest = load_manifest("my_ext/safeclick.json")   # raises ManifestError with the path of the problem
print(manifest.id, manifest.version)
```

The rules every extension follows: checks and rules are pure (no I/O); network work is requested as operations and
performed by SafeClick; an extension never depends on another extension; shared parsing belongs in this SDK.

## Versions

`SDK_VERSION` is the contract version. An extension declares the range it supports in its manifest
(`"sdk": ">=1.1.0,<2.0.0"`), and SafeClick installs it only when its own SDK version is inside that range. See
`CHANGELOG.md`.

## Development

```
python -m pip install -e .          # editable install (pip fetches the flit_core build backend)
python -m unittest discover -s tests -t .
```

The package has no runtime dependencies and must stay that way: SafeClick imports it in its own processes.

## Origin

Moved out of the SafeClick application on 2026-12-22 (source commit `4479b7c` of the private SafeClick backend, SDK
contract 1.0.0), without its earlier history.

## Licence

Apache License 2.0 (`LICENSE`, SPDX `Apache-2.0`).
