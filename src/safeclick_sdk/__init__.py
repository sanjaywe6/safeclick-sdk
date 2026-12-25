"""
safeclick_sdk: the versioned contract between SafeClick and its extensions.

Standard library only. An extension implements this contract (manifest, checks, finding rules, adapters, view
providers) and SafeClick runs it; neither side needs the other's code. Shared parsing helpers are in
`safeclick_sdk.helpers` and finding builders in `safeclick_sdk.findings`. The developer guide is in the SDK repository (`docs/`).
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
    ModuleSpec,
    NavSpec,
    ScheduledJob,
    Signature,
    UiSpec,
    ViewSpec,
    load_manifest,
)
from .operations import (
    EXPOSURE_ITEMS,
    LIVE_KINDS,
    LIVE_REFUSED_KINDS,
    OPERATION_KINDS,
    OperationError,
    OperationRequest,
    dns_query,
    exposure_check,
    page_facts,
)
from .reference import FlawLookup, KnownFlaw, ReferenceData
from .rules import FindingRule, ProposedFinding
from .schema import SchemaError, validate_schema, validate_value
from .shapes import RESULT_SHAPES, result_shape
from .statement import AddonCheck, AddonPart, CompositeStatement, StatementAddon, compose
from .status import AssetInfo, CheckStatus
from .storage import Change, Record, RecordSet, StorageError, StorageKind, StoredRecord, changes, diff, record_problems
from .version import SDK_VERSION, is_compatible, parse_range, parse_version
from .views import PLACEMENTS, VIEW_SCHEMA_VERSION, ViewContext, ViewError, ViewProvider, validate_view, view_problems
from .vocabulary import (
    ASSET_TYPES,
    CATEGORIES,
    CORE_CHECK_TYPES,
    CORE_VOCABULARY,
    FINDING_CATEGORIES,
    ICONS,
    PAGE_ICONS,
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
    # 1.2.0
    "PLACEMENTS", "VIEW_SCHEMA_VERSION", "AddonCheck", "AddonPart", "Change", "CompositeStatement", "ModuleSpec",
    "Record", "RecordSet", "StatementAddon", "StorageError", "StorageKind", "StoredRecord", "ViewContext", "ViewError",
    "ViewProvider", "ViewSpec", "changes", "compose", "diff", "record_problems", "validate_view", "view_problems",
    # 1.4.0
    "EXPOSURE_ITEMS", "LIVE_KINDS", "LIVE_REFUSED_KINDS", "PAGE_ICONS", "RESULT_SHAPES", "AssetInfo", "CheckStatus", "FlawLookup", "KnownFlaw",
    "ReferenceData", "dns_query", "exposure_check", "page_facts", "result_shape",
]
