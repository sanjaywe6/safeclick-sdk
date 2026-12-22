"""
safeclick_sdk.devkit: the extension developer's kit, the `safeclick-ext` command (since SDK 1.3.0).

DEVELOPMENT ONLY. SafeClick never imports anything under `safeclick_sdk.devkit`, and nothing in the rest of the SDK
imports it (SafeClick's own static tests prove both). It is a separate part of the SDK so that:
  * the runtime contract (`safeclick_sdk` without `devkit`) stays standard-library only and free of network code;
  * the few tools that need more stay here: `record` (standard-library DNS, TLS and HTTP lookups against the
    developer's OWN domains), `preview` (a localhost-only page served with `http.server`), `build` (reads `git`) and
    `sign`/`keygen` (Ed25519 through `cryptography`, from the `dev` extra: `pip install "safeclick-sdk[dev]"`).

Commands (see `safeclick-ext --help` and the developer guide in the SDK repository's `docs/`):

    safeclick-ext new <name>      a working extension from the template
    safeclick-ext run             a pretend SafeClick: checks, rules, storage and views against fixture files
    safeclick-ext record          save real responses from your own domain as fixtures (dev only)
    safeclick-ext preview         draw your views with SafeClick's look on http://127.0.0.1
    safeclick-ext check           everything SafeClick's installer and loader will check, before you release
    safeclick-ext build           the wheel, manifest, release file and checksums the console installer expects
    safeclick-ext sign            sign the release file with your Ed25519 key
    safeclick-ext keygen          make a release-signing key pair
"""
