# Changelog

All notable changes to `safeclick-sdk`. Versions follow semantic versioning: a new minor version adds to the contract
without breaking extensions built for an earlier minor version of the same major version.

## Unreleased

Documentation and wording only; the contract is unchanged.

- SafeClick's operator now decides per extension whether ownership verification is needed. The manifest's `verification`,
  `authorisation` and `statement_addon` are hints or extra detail and grant nothing. The guides explain the rule and the
  limits on a customer's confirmation ("Who decides about ownership verification").
- `check` words its note about `statement_addon` accordingly.

## 1.4.0 (2026-12-25)

Only additions: an extension built for 1.3.0 works unchanged (`tests/compat_130` proves it). See
[`docs/upgrading-to-1.4.md`](docs/upgrading-to-1.4.md).

- **Live opt-in.** `check_types[].live` (default false). In live mode the adapter gets `net`, one callable for the
  request's own kind; `safeclick_sdk.shapes` documents every answer. SafeClick keeps live extension checks switched off
  until its operator enables and approves them.
- **Names below the host.** `DNS_QUERY` takes `params.name_prefix`: `_dmarc`, `_mta-sts`, `_smtp._tls` or
  `<selector>._domainkey`. Helper `dns_query`.
- **`WEB_PAGE_FACTS`**: bounded facts about one page of the asset, never the page. Helper `page_facts`.
- **`WEB_EXPOSURE_CHECK`**: one item of SafeClick's fixed list, never a path or the file's content. Helper
  `exposure_check`, list `EXPOSURE_ITEMS`. Not run live yet (`LIVE_REFUSED_KINDS`).
- **Known-flaws data.** Manifest `reference_products`; `CheckContext.reference` (`safeclick_sdk.reference`). A missing
  or old set answers `not_assessed`.
- **Check status.** `ViewContext.checks`, `check_status()`, `assets`, `simulated`; `CheckContext.now` for rules.
- **Records.** The newest record of every kind and asset is always loaded first; `ViewContext.records_limited` says when
  even those didn't fit. `changes()` never compares a simulated record with a live one.
- **Page navigation.** `views[].order` and `views[].icon` (`PAGE_ICONS`); `Manifest.pages`.
- Dev kit: `run --live`, `--disable`, warnings for a second record of the same kind in one run; `check` tests live
  adapters with a recording fake; `shape` prints an answer's schema; fixtures may hold `schedule` and `reference`;
  `preview` shows pages in order with navigation; `record` asks about names below the host. `record` now writes the
  documented `san_status` values (`present`, `absent`).
- The template's check opts in to live mode and answers from `net`.

## 1.3.0 (2026-12-22)

- The dev kit, `safeclick_sdk.devkit`, and its command `safeclick-ext` (also `python -m safeclick_sdk.devkit`).
  Development only: SafeClick never imports it and the rest of the SDK doesn't either.
  - `new`: a working extension project from the template kept in the SDK.
  - `run`: a pretend SafeClick. It runs checks, rules, storage and views against fixture files, with SafeClick's
    limits and refusal outcomes. No database, server or network.
  - `record` (dev only): saves real DNS, TLS and HTTPS answers from the developer's own domain as a fixture, using
    standard-library lookups.
  - `preview`: draws the views with SafeClick's look (light and dark, static CSS) on a page served on 127.0.0.1.
  - `check`: the compatibility check. It runs SafeClick's installer checks on a wheel built in memory, with the same
    refusal codes, plus layout, code and import rules.
  - `build`: the wheel, `safeclick.json`, `release.json` (safeclick-release/1) and `SHA256SUMS`.
  - `sign` and `keygen`: Ed25519 release signing.
  - The private key stays out of the extension: `check` and `build` (even with `--skip-check`) refuse while a private
    key file is anywhere in the project folder, and `check --release` also looks in the release folder and the wheel.
  - The template has a `.gitignore` covering `*.pem`, `*.key` and `keygen`'s file, and two GitHub workflows: `check`
    on every push and pull request (no secrets), and `release` on `v<version>` tags of commits on the default branch,
    whose Sign step alone reads the secret `SAFECLICK_RELEASE_SIGNING_KEY`. Actions are pinned to commit SHAs.
- The public-repository test now scans every file of every commit in the history, and access tokens.
- New `dev` extra: `cryptography`, used only by `safeclick-ext sign` and `keygen`. The runtime SDK still has no
  dependencies.
- The developer guide in `docs/`: quick start, lifecycle, manifest, checks and operations, view blocks with pictures
  from `preview`, storage, modules and statement add-ons, testing with fixtures, helpers, limits and refusals,
  releases and versions.
- The SDK is installed from its GitHub tags (`safeclick-sdk @ git+https://github.com/sanjaywe6/safeclick-sdk@v1.3.0`);
  it isn't on PyPI. The template's README and workflows install it that way, at the version the project was created
  with. The release workflow runs `safeclick-ext check` as a step of its own before building.
- The contract (manifest, checks, rules, adapters, views, storage) is unchanged from 1.2.0.

## 1.2.0 (2026-12-22, not released separately; part of 1.3.0)

- View blocks (`safeclick_sdk.views`): view data made of eight block types (summary cards, key-value list, table,
  timeline, status checklist, time-series chart, empty state, text notice), text only, internal links only, capped
  sizes; `validate_view`, `ViewProvider`, `ViewContext`. Manifest `views` with placements `asset_tab`,
  `dashboard_card` and `extension_page`.
- The block gallery (`safeclick_sdk.gallery`): example view data for every block and examples that must be refused.
- Storage (`safeclick_sdk.storage`): manifest `storage` kinds (version, schema, size cap); `Check.parse()` may return
  `Record`s; views read `StoredRecord`s through a `RecordSet`; change detection with `diff` and `changes`. A record's
  payload is plain JSON (objects, lists, strings, whole numbers within ±2^53, booleans, null), at most 8 levels deep,
  with printable ASCII keys and strings of at most 2,048 characters.
- Modules: manifest `modules`, parts of an extension an organisation can switch off.
- Public-audit statement add-ons: manifest `statement_addon`; `compose` builds the composite statement.
- `ExtensionEntry.app_config` is optional: an extension built on this SDK is not a Django app.
- Helpers: `safeclick_sdk.helpers.dns`, `.mail` (SPF, DMARC), `.certificates`, `.web` (headers, redirects) and
  finding builders in `safeclick_sdk.findings`.

## 1.1.0 (2026-12-22, not released separately; part of 1.3.0)

- First release as a standalone package (`pip install safeclick-sdk`). Until now the contract shipped inside SafeClick
  as version 1.0.0; the modules and their rules are unchanged.
- New: `safeclick_sdk.vocabulary`, the values a manifest may use (asset types, finding categories, severities,
  marketplace categories, icons) as public constants, and `CORE_VOCABULARY`. `load_manifest(path)` uses it by default,
  so a manifest validates here exactly as it does when SafeClick installs the extension.
- `safeclick_sdk.__version__` equals `SDK_VERSION`.
