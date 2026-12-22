"""What an extension package exposes under the `safeclick.extensions` entry-point group (standard library only)."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ExtensionEntry:
    """`manifest_path`: absolute path of the package's `safeclick.json`; `app_config`: dotted path of its Django
    AppConfig (whose label equals the manifest id). Loading the entry point must not import Django models."""

    manifest_path: str
    app_config: str
