"""Three pages, an asset tab and a dashboard card. Each says honestly what is known: the state of the check comes from
`context.checks`, and a missing answer is never shown as a pass."""

from safeclick_sdk import EXPOSURE_ITEMS, ViewProvider

EMAIL_KINDS = {"email_spf": "SPF", "email_dmarc": "DMARC", "email_mta_sts": "MTA-STS", "email_tls_rpt": "TLS reports"}
STATE = {
    "off": ("Switched off", "neutral"), "never": ("Not checked yet", "unknown"), "failed": ("Last check failed", "warning"),
    "ok": ("Checked", "good"),
}
CHECK_NAMES = {"PAGE": "Website", "EXPOSURE": "Exposed files", "EMAIL": "Email"}


def view(context, *blocks):
    notes = []
    if context.simulated:
        notes.append({"type": "notice", "tone": "info", "text": "These results are simulated: no website was contacted."})
    if context.records_limited:
        notes.append({"type": "notice", "tone": "warning", "text": "There are more results than fit on this page."})
    return {"schema_version": 1, "blocks": [*notes, *(b for b in blocks if b)]}


def names(context):
    if context.asset:
        return {context.asset.id: context.asset.identifier}
    return {a.id: a.name for a in context.assets}


def newest(context, kind):
    """{asset id: newest record} (records come newest first)."""
    out = {}
    for record in context.records.query(kind):
        out.setdefault(record.asset_id, record)
    return out


def status_table(context, check_types):
    known = names(context)
    rows = []
    for status in context.checks:
        if status.check_type not in check_types or status.asset_id not in known:
            continue
        text, tone = STATE[status.state]
        rows.append({"cells": {"asset": known[status.asset_id], "check": CHECK_NAMES[status.check_type], "state": text,
                               "last": status.last_success_at or "Never", "schedule": status.schedule}, "status": tone})
    if not rows:
        return {"type": "empty_state", "title": "No assets yet", "detail": "Add this extension to an asset to see results."}
    return {"type": "table", "title": "Last checked", "status_column": True, "rows": rows[:200], "columns": [
        {"key": "asset", "label": "Asset"}, {"key": "check", "label": "Check"}, {"key": "state", "label": "State"},
        {"key": "last", "label": "Last success"}, {"key": "schedule", "label": "Schedule"}]}


class OverviewPage(ViewProvider):
    def render(self, context):
        answers = [r for item in EXPOSURE_ITEMS for r in newest(context, f"exposed_{item}").values()]
        exposed = sum(1 for r in answers if r.payload["exposed"])
        return view(
            context,
            {"type": "summary_cards", "cards": [
                {"title": "Assets", "value": str(len(context.assets))},
                {"title": "Exposed files", "value": str(exposed) if answers else "Not assessed",
                 "status": "critical" if exposed else "neutral" if answers else "unknown"},
            ]},
            status_table(context, set(CHECK_NAMES)),
        )


def technology_rows(record):
    return [{"label": t["product"], "value": t["version"] or "Version not stated"} for t in record.payload["technologies"]]


class WebsitePage(ViewProvider):
    def render(self, context):
        known = names(context)
        rows = []
        for asset_id, record in newest(context, "page").items():
            summary = record.payload["summary"]
            rows.append({"cells": {
                "asset": known.get(asset_id, "Asset"), "scripts": ", ".join(summary["script_hosts"])[:500] or "None",
                "patterns": str(summary["patterns"]), "software": ", ".join(
                    f"{t['product']} {t['version']}".strip() for t in record.payload["technologies"])[:500] or "Not stated"}})
        table = {"type": "table", "title": "Home pages", "rows": rows[:200], "columns": [
            {"key": "asset", "label": "Asset"}, {"key": "scripts", "label": "Scripts from other sites"},
            {"key": "patterns", "label": "Script patterns to review"}, {"key": "software", "label": "Software"}]}
        return view(context, table if rows else None, status_table(context, {"PAGE", "EXPOSURE"}))


class EmailPage(ViewProvider):
    def render(self, context):
        known, items = names(context), []
        for kind, label in EMAIL_KINDS.items():
            for asset_id, record in newest(context, kind).items():
                text = "Found" if record.payload["present"] else "Not found"
                if record.payload["policy"]:
                    text += f" (policy: {record.payload['policy']})"
                items.append({"label": f"{known.get(asset_id, 'Asset')}: {label}", "value": text,
                              "status": "good" if record.payload["present"] else "warning"})
        return view(context, {"type": "key_value", "title": "Email policies", "items": items[:50]} if items else None,
                    status_table(context, {"EMAIL"}))


class AssetTab(ViewProvider):
    def render(self, context):
        page = context.records.latest("page")
        items = [{"label": label, "status": "not_assessed" if record is None else "fail" if record.payload["exposed"] else "pass"}
                 for label, record in ((item.replace("_", " ").capitalize(), context.records.latest(f"exposed_{item}")) for item in EXPOSURE_ITEMS)]
        software = technology_rows(page) if page else []
        return view(context, {"type": "checklist", "title": "Exposed files", "items": items},
                    {"type": "key_value", "title": "Software on the home page", "items": software[:50]} if software else None,
                    status_table(context, set(CHECK_NAMES)))


class SummaryCard(ViewProvider):
    def render(self, context):
        failed = sum(1 for c in context.checks if c.state == "failed")
        checked = sum(1 for c in context.checks if c.state == "ok")
        return view(context, {"type": "summary_cards", "cards": [
            {"title": "Checks with results", "value": str(checked)},
            {"title": "Checks that failed", "value": str(failed), "status": "warning" if failed else "neutral"}]})
