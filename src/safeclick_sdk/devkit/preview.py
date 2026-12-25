"""
`safeclick-ext preview`: the extension's views drawn with SafeClick's look, on a page served by the standard library's
`http.server` on 127.0.0.1 only (dev kit only).

Every request re-runs the pretend Core over the fixtures, so an edit shows on reload. The page is plain HTML built on
the server: every value from the view data is escaped, there is no script, and links in the view data (SafeClick's
internal /dashboard routes) are shown but go nowhere here. The server answers only GET and HEAD, only for a Host
header naming 127.0.0.1 or localhost on its own port, with a strict Content-Security-Policy.

Pages: `/` (every view, per scenario asset), `/gallery` (the SDK's block gallery, the reference SafeClick's renderer is
tested against), `?theme=dark` on any page.
"""

from __future__ import annotations

import html
import math
from decimal import ROUND_HALF_UP, Decimal
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from urllib.parse import parse_qs, urlsplit

from ..views import view_problems

HOST = "127.0.0.1"
DEFAULT_PORT = 8765
VIEW_UNAVAILABLE = "This view can't be shown right now."
CSP = ("default-src 'none'; style-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; "
       "frame-ancestors 'none'")
DASH = '<span class="dash">—</span>'
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def e(value) -> str:
    return html.escape(str(value), quote=True)


# ------------------------------------------------------------------------------------------------------------ icons

_CIRCLE = '<circle cx="12" cy="12" r="10"/>'
ICONS = {
    "check": _CIRCLE + '<path d="m9 12 2 2 4-4"/>',
    "alert": '<path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z"/><path d="M12 9v4M12 17h.01"/>',
    "x": _CIRCLE + '<path d="m15 9-6 6M9 9l6 6"/>',
    "info": _CIRCLE + '<path d="M12 16v-4M12 8h.01"/>',
    "help": _CIRCLE + '<path d="M9.1 9a3 3 0 0 1 5.8 1c0 2-3 3-3 3M12 17h.01"/>',
    "minus": _CIRCLE + '<path d="M8 12h8"/>',
    "alert_circle": _CIRCLE + '<path d="M12 8v4M12 16h.01"/>',
    "inbox": '<path d="M22 12h-6l-2 3h-4l-2-3H2"/><path d="M5.5 5.1 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.5-6.9A2 2 0 0 0 16.8 4H7.2a2 2 0 0 0-1.7 1.1Z"/>',
}


def icon(name: str, cls: str = "") -> str:
    return (f'<svg class="{cls}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" '
            f'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{ICONS[name]}</svg>')


STATUS = {
    "good": ("success", "Good", "check"),
    "warning": ("warning", "Warning", "alert"),
    "critical": ("danger", "Critical", "x"),
    "info": ("info", "Info", "info"),
    "unknown": ("neutral", "Unknown", "help"),
    "neutral": None,
}
CHECK = {
    "pass": ("success", "Passed", "check", "text-healthy"),
    "fail": ("danger", "Failed", "x", "text-critical"),
    "warning": ("warning", "Warning", "alert", "text-high"),
    "unknown": ("neutral", "Unknown", "help", "text-subtle"),
    "not_assessed": ("neutral", "Not assessed", "minus", "text-subtle"),
}
NOTICE = {"info": ("info", "info"), "success": ("success", "check"), "warning": ("warning", "alert"), "critical": ("danger", "alert_circle")}


def status_badge(status) -> str:
    meta = STATUS.get(status) if status else None
    if not meta:
        return ""
    tone, label, glyph = meta
    return f'<span class="badge tone-{tone}">{icon(glyph)}{e(label)}</span>'


def badge(tone: str, label: str) -> str:
    return f'<span class="badge tone-{tone}">{e(label)}</span>'


def block_link(link, extra: str = "") -> str:
    if not link:
        return ""
    return f'<a class="link {extra}" title="SafeClick link: {e(link["to"])}">{e(link["label"])}</a>'


def block_title(title) -> str:
    return f'<h3 class="block-title">{e(title)}</h3>' if title else ""


def format_at(value: str) -> str:
    """As SafeClick shows it (en-US), in UTC here: "Dec 20, 2026" for a day, "Dec 02, 2026, 14:05" for a time."""
    if len(value) == 10:
        day = datetime.strptime(value, "%Y-%m-%d")
        return f"{MONTHS[day.month - 1]} {day.day}, {day.year}"
    moment = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    return f"{MONTHS[moment.month - 1]} {moment.day:02d}, {moment.year}, {moment.hour:02d}:{moment.minute:02d}"


def format_number(value) -> str:
    """Like SafeClick's Intl.NumberFormat (en-US, at most 2 decimals, half away from zero on the exact double)."""
    rounded = Decimal(float(value)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    text = f"{rounded:,.2f}".rstrip("0").rstrip(".")
    return "0" if text in ("-0", "") else text


def _epoch(value: str) -> float:
    if len(value) == 10:
        value += "T00:00:00Z"
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()


# ----------------------------------------------------------------------------------------------------------- blocks


def summary_cards(block) -> str:
    cards = []
    for card in block["cards"]:
        parts = [f'<p class="card-title">{e(card["title"])}</p>', f'<p class="card-value">{e(card["value"])}</p>']
        if card.get("status") and STATUS.get(card["status"]):
            parts.append(f"<div>{status_badge(card['status'])}</div>")
        if card.get("detail"):
            parts.append(f'<p class="card-detail pre-line">{e(card["detail"])}</p>')
        if card.get("link"):
            parts.append(block_link(card["link"], "small"))
        cards.append(f'<div class="card">{"".join(parts)}</div>')
    return (f'<section aria-label="{e(block.get("title") or "Summary")}">{block_title(block.get("title"))}'
            f'<div class="cards">{"".join(cards)}</div></section>')


def key_value(block) -> str:
    rows = "".join(
        f'<div><dt>{e(item["label"])}</dt><dd><span class="pre-line">{e(item["value"])}</span>'
        f'{status_badge(item.get("status"))}{block_link(item.get("link"))}</dd></div>'
        for item in block["items"]
    )
    return (f'<section aria-label="{e(block.get("title") or "Details")}">{block_title(block.get("title"))}'
            f'<div class="card"><dl class="kv">{rows}</dl></div></section>')


def table(block) -> str:
    caption = block.get("title") or "Table"
    if not block["rows"]:
        inner = '<p class="table-empty">Nothing to show yet.</p>'
    else:
        has_links = any(row.get("link") for row in block["rows"])
        head = ("<th>Status</th>" if block.get("status_column") else "") + "".join(f"<th>{e(c['label'])}</th>" for c in block["columns"])
        head += '<th><span class="sr-only">Link</span></th>' if has_links else ""
        body = []
        for row in block["rows"]:
            cells = ""
            if block.get("status_column"):
                badge_html = status_badge(row.get("status"))
                cells += f"<td>{badge_html or DASH}</td>"
            for column in block["columns"]:
                value = row["cells"].get(column["key"])
                cells += f'<td class="cell">{e(value) if value is not None else DASH}</td>'
            if has_links:
                cells += f"<td>{block_link(row.get('link'))}</td>"
            body.append(f"<tr>{cells}</tr>")
        inner = (f'<div class="table-wrap"><table class="table"><caption class="sr-only">{e(caption)}</caption>'
                 f'<thead><tr>{head}</tr></thead><tbody>{"".join(body)}</tbody></table></div>')
    return f'<section aria-label="{e(caption)}">{block_title(block.get("title"))}<div class="card">{inner}</div></section>'


def timeline(block) -> str:
    if not block["entries"]:
        inner = '<p class="muted-p">Nothing has happened yet.</p>'
    else:
        items = []
        for entry in block["entries"]:
            detail = f'<p class="entry-detail pre-line">{e(entry["detail"])}</p>' if entry.get("detail") else ""
            items.append(
                f'<li><span aria-hidden="true" class="dot"></span><div class="row-wrap"><p class="entry-title">{e(entry["title"])}</p>'
                f'{status_badge(entry.get("status"))}</div><p class="entry-at"><time datetime="{e(entry["at"])}">{e(format_at(entry["at"]))}</time></p>'
                f'{detail}{block_link(entry.get("link"), "block-gap")}</li>'
            )
        inner = f'<ol class="timeline">{"".join(items)}</ol>'
    return (f'<section aria-label="{e(block.get("title") or "Timeline")}">{block_title(block.get("title"))}'
            f'<div class="card padded">{inner}</div></section>')


def checklist(block) -> str:
    items = []
    for item in block["items"]:
        tone, label, glyph, icon_class = CHECK[item["status"]]
        detail = f'<p class="check-detail pre-line">{e(item["detail"])}</p>' if item.get("detail") else ""
        items.append(
            f'<li>{icon(glyph, "icon " + icon_class)}<div class="body"><div class="row-wrap"><p class="check-label">{e(item["label"])}</p>'
            f'{badge(tone, label)}</div>{detail}{block_link(item.get("link"), "block-gap")}</div></li>'
        )
    return (f'<section aria-label="{e(block.get("title") or "Checklist")}">{block_title(block.get("title"))}'
            f'<div class="card"><ul class="checklist">{"".join(items)}</ul></div></section>')


W, H, LEFT, RIGHT, TOP, BOTTOM = 600, 200, 48, 592, 16, 168
DASHES = (None, "6 4", "2 3", "10 3 2 3")


def _axis(low: float, high: float):
    if low == high:
        pad = abs(low) * 0.1 if abs(low) > 0 else 1
        low, high = low - pad, high + pad
    raw = (high - low) / 3
    power = 10 ** math.floor(math.log10(raw))
    step = next((m * power for m in (1, 2, 2.5, 5, 10) if m * power >= raw), 10 * power)
    bottom, top = math.floor(low / step) * step, math.ceil(high / step) * step
    ticks, tick = [], bottom
    while tick <= top + step / 2:
        ticks.append(float(f"{tick:.12g}"))
        tick += step
    return bottom, top, ticks


def time_series(block) -> str:
    title = block.get("title") or "Trend"
    unit = f" {block['unit']}" if block.get("unit") else ""
    times = sorted({p["at"] for s in block["series"] for p in s["points"]}, key=_epoch)
    values = [p["value"] for s in block["series"] for p in s["points"]]
    if len(times) < 2 or not values:
        return (f'<section aria-label="{e(title)}">{block_title(block.get("title"))}<div class="card padded">'
                '<p class="muted-p">Not enough history to draw a trend yet.</p></div></section>')
    t0, t1 = _epoch(times[0]), _epoch(times[-1])
    low, high, ticks = _axis(min(values), max(values))

    def x(at):
        return LEFT + (RIGHT - LEFT) * (_epoch(at) - t0) / (t1 - t0)

    def y(value):
        return BOTTOM - (BOTTOM - TOP) * (value - low) / (high - low)

    summary = "; ".join(
        f"{s['label']} from {format_number(s['points'][0]['value'])} to {format_number(s['points'][-1]['value'])}{unit}"
        if s["points"] else f"{s['label']} has no points" for s in block["series"]
    )
    grid = "".join(f'<path d="M{LEFT} {y(t):g}H{W}"/>' for t in ticks)
    labels = "".join(f'<text x="{LEFT - 8}" y="{y(t) + 4:g}" text-anchor="end">{e(format_number(t))}</text>' for t in ticks)
    labels += f'<text x="{LEFT}" y="{H - 6}">{e(format_at(times[0]))}</text><text x="{W}" y="{H - 6}" text-anchor="end">{e(format_at(times[-1]))}</text>'
    lines = []
    for index, series in enumerate(block["series"]):
        d = " ".join(f"{'L' if i else 'M'}{x(p['at']):.1f} {y(p['value']):.1f}" for i, p in enumerate(series["points"]))
        dash = f' stroke-dasharray="{DASHES[index]}"' if DASHES[index] else ""
        last = series["points"][-1] if series["points"] else None
        dot = (f'<circle cx="{x(last["at"]):g}" cy="{y(last["value"]):g}" r="4" class="f{index + 1} ring" stroke-width="2"/>'
               if last else "")
        lines.append(f'<g><path d="{d}" fill="none" class="s{index + 1}" stroke-width="2"{dash} stroke-linejoin="round" '
                     f'stroke-linecap="round"/>{dot}</g>')
    svg = (f'<svg viewBox="0 0 {W} {H}" role="img" aria-label="{e(title)}: {e(summary)}." class="chart">'
           f'<g class="grid" stroke-width="1">{grid}</g><g class="labels" font-size="11" font-family="Inter, sans-serif">{labels}</g>'
           f'{"".join(lines)}</svg>')
    legend = ""
    if len(block["series"]) > 1:
        legend = '<ul class="legend" aria-label="Legend">' + "".join(
            f'<li><span aria-hidden="true" class="swatch sw{i + 1}"></span>{e(s["label"])}</li>' for i, s in enumerate(block["series"])
        ) + "</ul>"
    head = "<th>Date</th>" + "".join(f"<th>{e(s['label'])}{e(' (' + block['unit'] + ')') if block.get('unit') else ''}</th>" for s in block["series"])
    rows = []
    for at in times:
        cells = "".join(
            f"<td>{e(format_number(next(p['value'] for p in s['points'] if p['at'] == at))) if any(p['at'] == at for p in s['points']) else '—'}</td>"
            for s in block["series"]
        )
        rows.append(f'<tr><th scope="row" class="row-head">{e(format_at(at))}</th>{cells}</tr>')
    numbers = (f'<details class="numbers"><summary>Show the numbers</summary><div><div class="table-wrap"><table class="table">'
               f'<caption class="sr-only">{e(title)}</caption><thead><tr>{head}</tr></thead><tbody>{"".join(rows)}</tbody></table></div></div></details>')
    return (f'<section aria-label="{e(title)}">{block_title(block.get("title"))}<div class="card padded">'
            f'<div>{svg}</div>{legend}{numbers}</div></section>')


def empty_state(block) -> str:
    detail = f'<div class="empty-detail"><span class="pre-line">{e(block["detail"])}</span></div>' if block.get("detail") else ""
    return f'<div class="card empty"><span class="tile">{icon("inbox")}</span><p class="empty-title">{e(block["title"])}</p>{detail}</div>'


def notice(block) -> str:
    tone, glyph = NOTICE[block["tone"]]
    title = f'<p class="alert-title">{e(block["title"])}</p>' if block.get("title") else ""
    return (f'<div class="alert alert-{tone}">{icon(glyph, "icon")}<div class="body">{title}'
            f'<div><span class="pre-line">{e(block["text"])}</span></div></div></div>')


BLOCKS = {
    "summary_cards": summary_cards, "key_value": key_value, "table": table, "timeline": timeline,
    "checklist": checklist, "time_series": time_series, "empty_state": empty_state, "notice": notice,
}


def render_view(data) -> str:
    """HTML for view data, or SafeClick's neutral 'unavailable' box when the data has problems (never partial)."""
    if view_problems(data):
        return f'<p role="status" class="unavailable">{e(VIEW_UNAVAILABLE)}</p>'
    return '<div class="view-blocks">' + "".join(
        f'<div data-block="{e(block["type"])}">{BLOCKS[block["type"]](block)}</div>' for block in data["blocks"]
    ) + "</div>"


# ------------------------------------------------------------------------------------------------------------- pages


def section_card(title: str, description: str, body: str) -> str:
    head_class = "section-card-head" if description else "section-card-head plain"
    desc = f"<p>{e(description)}</p>" if description else ""
    return f'<section class="section-card"><div class="{head_class}"><div><h2>{e(title)}</h2>{desc}</div></div>{body}</section>'


def page(title: str, body: str, *, theme: str, path: str) -> str:
    other = "light" if theme == "dark" else "dark"
    nav = (f'<nav aria-label="Preview"><a class="link" href="/?theme={theme}">Views</a>'
           f'<a class="link" href="/gallery?theme={theme}">Block gallery</a>'
           f'<a class="link" href="{e(path)}?theme={other}">{"Light" if other == "light" else "Dark"} theme</a></nav>')
    return (
        f'<!DOCTYPE html><html lang="en" data-theme="{theme}"><head><meta charset="utf-8">'
        f'<meta name="viewport" content="width=device-width, initial-scale=1"><title>{e(title)}</title>'
        f'<link rel="stylesheet" href="/static/preview.css"></head><body>'
        f'<header class="pv-top"><strong>{e(title)}</strong><span class="pv-dev">Development preview</span>{nav}</header>'
        f'<main class="pv-main">{body}</main></body></html>'
    )


def views_page(report, manifest, *, theme: str) -> str:
    parts = []
    if report.problems:
        parts.append('<div class="pv-problems" role="status"><p><strong>The pretend SafeClick found problems:</strong></p><ul>'
                     + "".join(f"<li>{e(p)}</li>" for p in report.problems[:50]) + "</ul></div>")
    assets = {s.asset.id: s.asset for s in report.scenarios if s.asset}
    if report.warnings:
        parts.append('<div class="pv-problems" role="status"><p><strong>Warnings:</strong></p><ul>'
                     + "".join(f"<li>{e(w)}</li>" for w in report.warnings[:50]) + "</ul></div>")
    titles = {v.key: v.title for v in manifest.views}
    order = {v.key: index for index, v in enumerate(manifest.pages)}
    shown = {r.view for r in report.views}
    pages = [v for v in manifest.pages if v.key in shown]
    if not report.views:
        parts.append('<p class="pv-meta">No views to show (none declared, or their modules are off).</p>')
    cards = []
    # The extension's pages come first, in the order SafeClick's navigation gives them.
    for render in sorted(report.views, key=lambda r: (r.placement != "extension_page", order.get(r.view, 0))):
        body = render_view(render.data) if render.data is not None else f'<p role="status" class="unavailable">{e(VIEW_UNAVAILABLE)}</p>'
        if render.placement == "asset_tab":
            asset = assets.get(render.asset_id)
            label = f"{titles[render.view]} · From {manifest.name}"
            parts.append(section_card("Extensions", "What your installed extensions found for this asset.",
                                      f'<p class="from">{e(label)}</p>{body}'))
            parts.append(f'<p class="pv-meta">Asset tab on {e(asset.identifier if asset else "?")} ({e(render.view)})</p>')
        elif render.placement == "dashboard_card":
            cards.append(section_card(titles[render.view], f"From {manifest.name}", body))
        else:
            nav = ""
            if len(pages) > 1:
                nav = f'<nav class="pv-pages" aria-label="{e(manifest.name)} pages">' + "".join(
                    f'<a href="#page-{e(v.key)}"' + (' aria-current="page"' if v.key == render.view else "") + f">{e(v.title)}</a>"
                    for v in pages) + "</nav>"
            parts.append(f'<div id="page-{e(render.view)}"><p class="pv-meta">Extension page {e(render.view)}</p>{nav}'
                         + section_card(titles[render.view], "", body) + "</div>")
    if cards:
        parts.append('<p class="pv-meta">Dashboard cards</p><div class="pv-grid two">' + "".join(cards) + "</div>")
    return page(f"{manifest.name} — preview", "".join(parts), theme=theme, path="/")


def gallery_page(*, theme: str) -> str:
    from ..gallery import valid

    parts = ['<p class="pv-meta">The SDK block gallery: SafeClick\'s renderer is tested against the same file.</p>']
    for name, data in valid().items():
        parts.append(f'<p class="pv-meta">{e(name)}</p>' + section_card("Gallery", f"Block gallery: {name}", render_view(data)))
    return page("Block gallery — preview", "".join(parts), theme=theme, path="/gallery")


def stylesheet() -> bytes:
    return resources.files(__package__).joinpath("static", "preview.css").read_bytes()


# ------------------------------------------------------------------------------------------------------------ server


def make_handler(render_views, port: int):
    """A request handler. `render_views(theme)` returns the views page (re-running the pretend Core)."""
    allowed_hosts = {f"{HOST}:{port}", f"localhost:{port}"}

    class Handler(BaseHTTPRequestHandler):
        server_version = "safeclick-ext-preview"
        sys_version = ""

        def log_message(self, fmt, *args):  # quiet: one short line per request
            print(f"preview: {self.command} {urlsplit(self.path).path} -> {args[1] if len(args) > 1 else ''}")

        def _send(self, status: int, body: bytes, content_type: str):
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def do_GET(self):  # noqa: N802
            if self.headers.get("Host", "") not in allowed_hosts:
                self._send(421, b"Misdirected request\n", "text/plain; charset=utf-8")
                return
            url = urlsplit(self.path)
            theme = "dark" if parse_qs(url.query).get("theme", [""])[0] == "dark" else "light"
            try:
                if url.path == "/":
                    body = render_views(theme)
                elif url.path == "/gallery":
                    body = gallery_page(theme=theme)
                elif url.path == "/static/preview.css":
                    self._send(200, stylesheet(), "text/css; charset=utf-8")
                    return
                else:
                    self._send(404, b"Not found\n", "text/plain; charset=utf-8")
                    return
            except Exception as error:  # noqa: BLE001 — the developer's code failed; show it on the page
                body = page("Preview error", f'<div class="pv-problems"><p>{e(type(error).__name__)}: {e(error)}</p></div>',
                            theme=theme, path=url.path)
            self._send(200, body.encode("utf-8"), "text/html; charset=utf-8")

        do_HEAD = do_GET

    return Handler


def make_server(render_views, port: int = DEFAULT_PORT) -> ThreadingHTTPServer:
    """The preview server, bound to 127.0.0.1 (never another address)."""
    server = ThreadingHTTPServer((HOST, port), make_handler(render_views, port))
    actual = server.server_address[1]
    if actual != port:  # port 0: an ephemeral port was chosen; the Host check must name it
        server.RequestHandlerClass = make_handler(render_views, actual)
    return server
