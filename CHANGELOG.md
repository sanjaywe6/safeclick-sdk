# Changelog

All notable changes to `safeclick-sdk`. Versions follow semantic versioning: a new minor version adds to the contract
without breaking extensions built for an earlier minor version of the same major version.

## 1.1.0 (unreleased)

- First release as a standalone package (`pip install safeclick-sdk`). Until now the contract shipped inside SafeClick
  as version 1.0.0; the modules and their rules are unchanged.
- New: `safeclick_sdk.vocabulary`, the values a manifest may use (asset types, finding categories, severities,
  marketplace categories, icons) as public constants, and `CORE_VOCABULARY`. `load_manifest(path)` uses it by default,
  so a manifest validates here exactly as it does when SafeClick installs the extension.
- `safeclick_sdk.__version__` equals `SDK_VERSION`.
