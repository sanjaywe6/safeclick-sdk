"""What an extension package exposes under the `safeclick.extensions` entry-point group (standard library only)."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ExtensionEntry:
    """
    `manifest_path`: absolute path of the package's `safeclick.json`, which must sit in the extension's top-level
    package directory (the package's name is that directory's name).

    `app_config`: omit it (the default since SDK 1.2.0). An extension built on this SDK keeps its data through the
    storage API, so it is not a Django app, ships no models, migrations or API endpoints, and its code never imports
    Django; SafeClick refuses a release of such an extension that contains a `migrations` package. Only SafeClick's own
    internal test extension still names a Django AppConfig here (its label equals the manifest id).

    Loading the entry point must not import Django or anything that does.
    """

    manifest_path: str
    app_config: str | None = None

    def __post_init__(self):
        if not isinstance(self.manifest_path, str) or not self.manifest_path:
            raise ValueError("manifest_path: the absolute path of safeclick.json")
        if self.app_config is not None and (not isinstance(self.app_config, str) or not self.app_config):
            raise ValueError("app_config: a dotted path, or omitted")
