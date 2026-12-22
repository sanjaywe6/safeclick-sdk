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

Proposed: Apache-2.0, to be confirmed (see `LICENSE`).
