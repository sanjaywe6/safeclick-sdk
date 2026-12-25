"""
The values a manifest may use (standard library only): part of the public contract since SDK 1.1.0.

SafeClick keeps its own lists equal to these (its tests fail if they drift), so a manifest that validates against
`CORE_VOCABULARY` here validates the same way when SafeClick installs the extension. A new value is a new SDK version.
"""

from __future__ import annotations

from .manifest import CoreVocabulary

# Asset types an extension may declare in `asset_types`.
ASSET_TYPES = frozenset({
    "DOMAIN", "SUBDOMAIN", "IP_ADDRESS", "URL", "WEB_APPLICATION", "CLOUD_RESOURCE", "NETWORK_DEVICE", "ENDPOINT",
    "SERVER", "OTHER",
})
# Categories a finding rule may declare (`finding_rules[].category`).
FINDING_CATEGORIES = frozenset({
    "TLS_CERTIFICATE", "DNS", "CONFIGURATION", "EXPOSURE", "AUTHENTICATION", "ACCESS_CONTROL", "INJECTION",
    "CRYPTOGRAPHY", "SOFTWARE_VULNERABILITY", "OTHER",
})
# Finding severities (`finding_rules[].default_severity`, `ProposedFinding.severity`).
SEVERITIES = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"})
# Marketplace categories (`category`).
CATEGORIES = frozenset({"DOMAIN_SECURITY", "WEBSITE_SECURITY", "EMAIL_SECURITY", "THREAT_INTELLIGENCE"})
# Icons (`icon`, `ui.nav.icon`).
ICONS = frozenset({"activity", "globe", "mail", "radar", "shield"})
# Icons of an extension's own pages in SafeClick's navigation (`views[].icon`, since 1.4.0).
PAGE_ICONS = frozenset({
    "activity", "alert", "bug", "chart", "code", "file", "globe", "history", "link", "list", "lock", "mail", "radar",
    "shield", "store",
})
# Built-in SafeClick checks an extension may list in `uses_core_checks`: none (SafeClick has no checks of its own).
CORE_CHECK_TYPES: frozenset[str] = frozenset()

CORE_VOCABULARY = CoreVocabulary(
    asset_types=ASSET_TYPES,
    core_check_types=CORE_CHECK_TYPES,
    finding_categories=FINDING_CATEGORIES,
    severities=SEVERITIES,
    categories=CATEGORIES,
    icons=ICONS,
)
