# safeclick-sdk

The versioned contract for building SafeClick extensions. An extension is a Python package that declares what it does
in a manifest (`safeclick.json`) and implements a few small, pure interfaces; SafeClick runs it. You need nothing from
SafeClick itself to build one: this package (standard library only, no dependencies) is the whole contract.

```
pip install "safeclick-sdk @ git+https://github.com/sanjaywe6/safeclick-sdk@v1.4.0"
```

The SDK is installed from its GitHub tags; it isn't published on PyPI.

**Developer guide:** [`docs/`](docs/README.md) covers everything from a quick start to signed releases: the manifest,
checks and operations, view blocks (with pictures), storage, modules, testing with fixtures, helpers, limits and
refusals, and versions.

## What is in it

| Module | Contents |
|---|---|
| `safeclick_sdk.manifest` | `load_manifest(path)`: strict validation of `safeclick.json`, with the exact path of every problem (for example `check_types[0].operations[1]`) |
| `safeclick_sdk.vocabulary` | The values a manifest may use: asset types, finding categories, severities, marketplace categories, icons |
| `safeclick_sdk.checks` | `Check.plan()` and `Check.parse()`, `AssetSnapshot`, `CheckContext`, `CheckLimits`, `Observation` |
| `safeclick_sdk.rules` | `FindingRule.evaluate()` and `ProposedFinding` |
| `safeclick_sdk.operations` | `OPERATION_KINDS` (the network operations SafeClick performs for you) and `OperationRequest` |
| `safeclick_sdk.adapters` | The executor adapter contract and `validate_adapter_output` |
| `safeclick_sdk.shapes` | What SafeClick's network code answers per operation kind (1.4.0) |
| `safeclick_sdk.reference` | Known-flaws data for finding rules (1.4.0): `ReferenceData.lookup`, `KnownFlaw` |
| `safeclick_sdk.status` | What a view knows about its checks and assets (1.4.0): `CheckStatus`, `AssetInfo` |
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

## The dev kit: `safeclick-ext` (1.3.0)

A command-line tool for building an extension without a SafeClick server, a database or the network. It is for
development only: SafeClick never imports it (`safeclick_sdk.devkit`), and nothing from it ships in an extension.

```
pip install "safeclick-sdk[dev] @ git+https://github.com/sanjaywe6/safeclick-sdk@v1.4.0"   # [dev] adds `cryptography`, needed only by sign and keygen
```

| Command | What it does |
|---|---|
| `safeclick-ext new <name>` | Creates a working extension from the template inside the SDK: manifest, check, rule, storage kind, view, module, adapter, fixtures, tests and two GitHub workflows (`check.yml` on every push and pull request; `release.yml` builds, signs and publishes on a version tag) |
| `safeclick-ext run` | A pretend SafeClick: runs your checks against the **fixture responses** in `fixtures/*.json` (DNS, TLS, certificates, HTTP), with SafeClick's limits (the operation kinds your manifest declares, operations on the asset's own host only, at most 20 operations, 1 s for `plan`, `parse` and a view, result and record sizes), then stores records, runs the rules and renders the views as SafeClick does. Fixtures run in name order as successive runs, so you see findings open, stay open and resolve. `--adapter` answers from your simulated adapter instead; `--live` gives your adapter a `net` that answers from the fixtures (no network) |
| `safeclick-ext record` | **Development only.** Saves real answers from **a domain you own** as a fixture (`--own-domain` confirms it, `--resolver` names the DNS resolver). Plain standard-library lookups; private and local addresses are refused; nothing follows redirects |
| `safeclick-ext preview` | Draws your views with SafeClick's look (light and dark) on `http://127.0.0.1:8765/`, from the same pretend run; `/gallery` shows every block. Localhost only, standard-library `http.server`, no scripts |
| `safeclick-ext check` | The compatibility check: package layout, manifest, SDK range, operation kinds, no dependency on another extension, module declarations, statement add-on format, imports (checks, rules and views must be pure; the adapter uses the standard library only), fixtures and the wheel the console installer would receive. What passes here passes the console installer's checks. `--release dist` checks a built release instead |
| `safeclick-ext shape <KIND>` | Prints what SafeClick's network code answers for an operation kind, as a result schema (`--example` for an invented answer) |
| `safeclick-ext build` | Builds the release in the console's format: the wheel (reproducible), `safeclick.json`, `release.json` (version, tag, branch, commit, wheel name and SHA-256) and `SHA256SUMS`. Runs `check` first and needs a clean, committed tree |
| `safeclick-ext sign` | Signs `release.json` with Ed25519 (`release.json.sig`), from `--key-file` or, in CI, `--key-env` |
| `safeclick-ext keygen --out <file>` | Makes a signing key pair: prints only the public key (paste it into SafeClick's console as a trusted key), writes the private key to a new file. Put that file's contents into the repository secret `SAFECLICK_RELEASE_SIGNING_KEY`, then delete the file |

A fixture file:

```json
{
  "format": "safeclick-fixtures/1",
  "description": "Two mail servers",
  "asset": {"asset_type": "DOMAIN", "identifier": "example.com", "verified": true},
  "responses": [
    {"operation": {"kind": "DNS_QUERY", "target_host": "example.com", "port": null, "path": null,
                   "params": {"record_type": "MX"}},
     "result_code": "ok", "data": {"...": "what the adapter returns"}}
  ]
}
```

A response matches a planned operation exactly (kind, host, port, path and parameters).

### Keep the key in the secret, delete the local copy

Run `safeclick-ext keygen` once, outside the extension's folder. Give the public key it prints to SafeClick's console,
copy the private key file into the repository secret `SAFECLICK_RELEASE_SIGNING_KEY`, then delete the file. Releases
are signed only by the template's `.github/workflows/release.yml`: it runs only for `v<version>` tags of commits on the
default branch, and only its Sign step receives the secret, which nothing prints. The template's `.gitignore` ignores
`*.pem`, `*.key` and `safeclick-release-key.pem`, and `check` and `build` refuse to run while a private key file is
anywhere in the folder (by name, or by a PEM private-key block in any file; `check --release` also looks inside the
wheel).

What the dev kit can't reproduce: anything that depends on the server (a name already in use there, a version older
than the installed one, the catalogue, staff verification), real executor isolation, and the Inter font (the preview
uses the system font).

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
The dev kit's optional `cryptography` (the `dev` extra) is imported only inside `safeclick_sdk.devkit.signing`.

## Origin

Moved out of the SafeClick application on 2026-12-22 (source commit `4479b7c` of the private SafeClick backend, SDK
contract 1.0.0), without its earlier history.

## Licence

Apache License 2.0 (`LICENSE`, SPDX `Apache-2.0`).
