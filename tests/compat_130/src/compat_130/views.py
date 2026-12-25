from safeclick_sdk import ViewProvider
from safeclick_sdk.storage import changes


def view(*blocks):
    return {"schema_version": 1, "blocks": list(blocks)}


def empty():
    return view({"type": "empty_state", "title": "Nothing recorded yet"})


def history(records, title):
    entries = [
        {"at": record.observed_at, "title": f"{title}: {len(found)} difference(s)", "detail": f"Seen {record.seen_count} time(s)"}
        for record, found in changes(records)
    ]
    return entries[::-1][:50]


class DnsTab(ViewProvider):
    def render(self, context):
        latest = context.records.latest("dns_state")
        if latest is None:
            return empty()
        addresses = list(latest.payload["addresses"])
        return view(
            {"type": "summary_cards", "cards": [{"title": "Addresses", "value": str(len(addresses)), "status": "good" if addresses else "warning"}]},
            {"type": "table", "columns": [{"key": "address", "label": "Address"}], "rows": [{"cells": {"address": a}} for a in addresses]},
        )


class TlsTab(ViewProvider):
    def render(self, context):
        latest = context.records.latest("tls_state")
        if latest is None:
            return empty()
        return view({"type": "key_value", "title": "Certificate", "items": [
            {"label": "Subject", "value": latest.payload["subject"]},
            {"label": "Issuer", "value": latest.payload["issuer"]},
            {"label": "Key", "value": f"{latest.payload['key_bits']} bits", "status": "good"},
        ]})


class EmailTab(ViewProvider):
    def render(self, context):
        servers, policy = context.records.latest("mail_servers"), context.records.latest("mail_policy")
        if servers is None and policy is None:
            return empty()
        return view({"type": "checklist", "items": [
            {"label": "Mail servers", "status": "pass" if servers and servers.payload["servers"] else "fail"},
            {"label": "SPF record", "status": "not_assessed" if policy is None else "pass" if policy.payload["spf"] else "fail"},
        ]})


class DomainsCard(ViewProvider):
    def render(self, context):
        assets = {r.asset_id for r in context.records}
        return view({"type": "summary_cards", "cards": [{"title": "Domains checked", "value": str(len(assets))}]})


class PagesCard(ViewProvider):
    def render(self, context):
        titles = {r.payload["title"] for r in context.records.query("page_state")}
        return view({"type": "summary_cards", "cards": [{"title": "Page titles seen", "value": str(len(titles))}]})


class OverviewPage(ViewProvider):
    def render(self, context):
        rows = [
            {"cells": {"kind": kind, "records": str(len(context.records.query(kind)))}} for kind in context.records.kinds()
        ]
        return view(
            {"type": "notice", "tone": "info", "text": "Everything this extension has recorded."},
            {"type": "table", "columns": [{"key": "kind", "label": "Kind"}, {"key": "records", "label": "Records"}], "rows": rows},
        )


class HistoryPage(ViewProvider):
    def render(self, context):
        entries = history(context.records.query("page_state"), "Page") + history(context.records.query("page_scripts"), "Scripts")
        return view({"type": "timeline", "entries": entries}) if entries else empty()


class ReportPage(ViewProvider):
    """In a module of its own that has no check."""

    def render(self, context):
        points = {}
        for record in context.records.query("dns_state"):
            points[record.observed_at] = len(record.payload["addresses"])
        if not points:
            return empty()
        return view({"type": "time_series", "unit": "addresses", "series": [
            {"label": "Addresses", "points": [{"at": at, "value": points[at]} for at in sorted(points)]},
        ]})
