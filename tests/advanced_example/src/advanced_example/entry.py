from pathlib import Path

from safeclick_sdk import ExtensionEntry

SAFECLICK_EXTENSION = ExtensionEntry(manifest_path=str(Path(__file__).resolve().with_name("safeclick.json")))
