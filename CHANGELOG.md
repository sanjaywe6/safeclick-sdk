# Changelog

All notable changes to `safeclick-sdk`. Versions follow semantic versioning: a new minor version adds to the contract
without breaking extensions built for an earlier minor version of the same major version.

## 1.2.0 (unreleased)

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

## 1.1.0 (unreleased)

- First release as a standalone package (`pip install safeclick-sdk`). Until now the contract shipped inside SafeClick
  as version 1.0.0; the modules and their rules are unchanged.
- New: `safeclick_sdk.vocabulary`, the values a manifest may use (asset types, finding categories, severities,
  marketplace categories, icons) as public constants, and `CORE_VOCABULARY`. `load_manifest(path)` uses it by default,
  so a manifest validates here exactly as it does when SafeClick installs the extension.
- `safeclick_sdk.__version__` equals `SDK_VERSION`.
