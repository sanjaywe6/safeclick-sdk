"""
safeclick_sdk: the versioned contract between SafeClick and its extensions.

Standard library only. An extension implements this contract (manifest, checks, finding rules, adapters) and SafeClick
runs it; neither side needs the other's code. The developer guide is in the SDK repository (`docs/`).
"""

from .adapters import Adapter, AdapterOutputError, validate_adapter_output
from .checks import AssetSnapshot, Check, CheckContext, CheckLimits, Observation
from .entry import ExtensionEntry
from .manifest import (
    CheckTypeSpec,
    CoreVocabulary,
    FindingRuleSpec,
    Manifest,
    ManifestError,
    NavSpec,
    ScheduledJob,
    Signature,
    UiSpec,
    load_manifest,
)
from .operations import OPERATION_KINDS, OperationError, OperationRequest
from .rules import FindingRule, ProposedFinding
from .schema import SchemaError, validate_schema, validate_value
from .version import SDK_VERSION, is_compatible, parse_range, parse_version
from .vocabulary import (
    ASSET_TYPES,
    CATEGORIES,
    CORE_CHECK_TYPES,
    CORE_VOCABULARY,
    FINDING_CATEGORIES,
    ICONS,
    SEVERITIES,
)

__version__ = SDK_VERSION

__all__ = [
    "ASSET_TYPES", "CATEGORIES", "CORE_CHECK_TYPES", "CORE_VOCABULARY", "FINDING_CATEGORIES", "ICONS", "SEVERITIES",
    "OPERATION_KINDS", "SDK_VERSION", "Adapter", "AdapterOutputError", "AssetSnapshot", "Check", "CheckContext",
    "CheckLimits", "CheckTypeSpec", "CoreVocabulary", "ExtensionEntry", "FindingRule", "FindingRuleSpec", "Manifest",
    "ManifestError", "NavSpec", "Observation", "OperationError", "OperationRequest", "ProposedFinding", "ScheduledJob",
    "SchemaError", "Signature", "UiSpec", "is_compatible", "load_manifest", "parse_range", "parse_version",
    "validate_adapter_output", "validate_schema", "validate_value",
]
