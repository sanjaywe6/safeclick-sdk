# Building SafeClick extensions

This guide is everything you need to build, test and release a SafeClick extension with this SDK. You don't need
SafeClick's code, a SafeClick server, a database or network access: the SDK is the whole contract, and its dev kit
(`safeclick-ext`) runs your extension the way SafeClick does.

| Guide | What it covers |
|---|---|
| [Quick start](#quick-start) and [the lifecycle](#the-extension-lifecycle) | From an empty folder to a published release |
| [Manifest reference](manifest.md) | Every field of `safeclick.json` |
| [Checks, operations and rules](checks-and-operations.md) | `Check.plan`/`parse`, the operation kinds, adapters, result schemas, finding rules |
| [View blocks reference](view-blocks.md) | The eight blocks SafeClick draws your screens from, with pictures |
| [Storage, modules and statement add-ons](storage-modules-addons.md) | Keeping data in SafeClick, parts an organisation can switch off, who decides about ownership verification, statement add-ons |
| [Testing with fixtures](testing.md) | `run`, fixtures, `preview`, `record`, unit tests |
| [Helpers reference](helpers.md) | Shared parsing for DNS, mail (SPF, DMARC), certificates, HTTP; finding builders |
| [Rules, limits and refusals](limits-and-refusals.md) | What SafeClick enforces, what it refuses, and why |
| [Upgrading to 1.4](upgrading-to-1.4.md) | Before-and-after examples of everything new in 1.4.0 |
| [Releases, versions and compatibility](releases-and-versions.md) | Build, sign, publish, review; SDK versions; requesting a new block type |

## What an extension is

An extension is a small Python package that adds checks to SafeClick. It declares what it does in a manifest
(`safeclick.json`) and implements a few small, pure interfaces:

- a **check** turns an asset (for example a domain) into network **operations** it wants performed, and turns each
  operation's result into **observations** and stored **records**;
- an **adapter** answers one operation inside SafeClick's isolated executor;
- a **finding rule** proposes findings from the observations;
- a **view provider** describes screens as **view data**, which SafeClick draws in its own style.

Three things are never in an extension:

- **Network code.** An extension never opens a connection. It asks for operations; SafeClick checks every one of them
  (the organisation, the asset, its authorisation, your manifest) and performs it with its own safe network layer.
- **Front-end code.** No JavaScript, HTML or CSS. Screens are view data made of fixed blocks.
- **Dependencies.** No other extension and no third-party package. A release is installed without dependencies; shared
  logic belongs in this SDK.

## Quick start

You need Python 3.11 or later and git.

```
python -m pip install "safeclick-sdk[dev] @ git+https://github.com/sanjaywe6/safeclick-sdk@v1.4.0"
safeclick-ext new mail-servers --publisher "Example Ltd"
cd mail-servers
safeclick-ext run          # the checks, rules, storage and views against fixtures/, as SafeClick runs them
safeclick-ext preview      # the screens with SafeClick's look: http://127.0.0.1:8765/
safeclick-ext check        # everything SafeClick's installer will check
python -m unittest discover -s tests
```

The SDK is installed from its GitHub tags (it isn't on PyPI). The `[dev]` extra adds the signing tools' one
dependency; the SDK itself has none. `new` creates a working extension:
one check (the domain's MX records), one finding rule (no mail servers), one stored record kind, one screen, one
module, a simulated adapter, two fixtures, tests, a README and two GitHub workflows. Change it into your own.

```
mail-servers/
  src/mail_servers/
    safeclick.json     the manifest
    entry.py           the entry point SafeClick loads
    checks.py          plan() and parse()
    adapter.py         answers one operation in SafeClick's executor
    rules.py           finding rules
    views.py           view providers
  fixtures/            operation results for `run`, `preview` and the tests
  tests/               unit tests (they run the fixtures through the dev kit)
  .github/workflows/   check on every push; signed release on a version tag
  pyproject.toml       name, version and licence of the release wheel
```

## The extension lifecycle

1. **Develop.** Edit the package, add fixtures, run `safeclick-ext run` and `preview`, write tests.
2. **Check.** `safeclick-ext check` runs the checks SafeClick's installer runs (layout, manifest, code and imports,
   fixtures, and a test build of the release wheel). What passes here passes the installer's checks; only facts held
   by the server can still differ (see [Releases](releases-and-versions.md#what-only-the-server-knows)).
3. **Tag.** Raise the version in `safeclick.json` and `pyproject.toml`, commit to your default branch and push a tag
   `v<version>`.
4. **Signed release.** The template's release workflow checks, builds and signs the release with your Ed25519 key
   (kept only in the repository secret `SAFECLICK_RELEASE_SIGNING_KEY`) and publishes a GitHub release with the wheel,
   `safeclick.json`, `release.json`, `release.json.sig` and `SHA256SUMS`.
5. **SafeClick review.** SafeClick's staff connect your repository once and trust your public key. For every release
   SafeClick downloads the files, verifies the signature, the digest, the tag and the branch, runs its checks and
   stages the build. Staff review it.
6. **Publish.** Only SafeClick's staff publish a release to the catalogue. Organisations then install it, choose the
   assets it covers and switch its modules on or off. Uninstalling keeps the extension's data.

Today SafeClick runs extension checks with your adapter's simulated answers: live checks are switched off. A run
needs a testing authorisation of a verified asset, unless SafeClick's operator set the extension to "Not required" and
the customer confirmed the website ([who decides](storage-modules-addons.md#who-decides-about-ownership-verification)). To be ready for live checks, a check declares `"live": true` and its adapter
returns what `net` hands it when `net` is given ([Upgrading to 1.4.0](upgrading-to-1.4.md)). A check without `live` keeps
working and always gives simulated results.
