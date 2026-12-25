# View blocks reference

An extension never ships JavaScript, HTML or CSS. A **view provider** returns **view data**: a small JSON object made
of a fixed set of blocks. SafeClick draws it in its own style, in light and dark themes, on its own pages. The pictures
below are taken from `safeclick-ext preview`, which draws view data the same way.

```python
from safeclick_sdk import ViewProvider


class StatusView(ViewProvider):
    def render(self, context):
        return {"schema_version": 1, "blocks": [
            {"type": "notice", "tone": "info", "text": "Checked daily."},
        ]}
```

SafeClick validates every response with `safeclick_sdk.validate_view` before drawing it. If a response is invalid,
SafeClick refuses it, logs it and shows a neutral "This view couldn't be shown" in its place. `view_problems(data)`
returns every problem as a `path: problem` string (for example `$.blocks[1].rows[3].cells.host: at most 500
characters`). `safeclick-ext run`, `preview` and `check` all show these problems.

## Views in the manifest

Each view is declared in `views` (see the [manifest reference](manifest.md#views)), with one of three placements:

| Placement | Where it appears | `context.asset` | `context.records` |
|---|---|---|---|
| `asset_tab` | A tab on an asset's page | That asset | Records of that asset |
| `dashboard_card` | A card on the organisation's dashboard | `None` | Records of every asset the extension covers |
| `extension_page` | A page of its own, under the extension's navigation entry | `None` | Records of every asset the extension covers |

A view of a module that is switched off isn't shown. SafeClick lists an extension's pages in one navigation bar, in the
order the manifest gives (`order`, then the manifest's own order).

## The view context

`render(context)` receives a `ViewContext`. It holds copies only, and nothing in it grants anything:

| Field | Value |
|---|---|
| `organisation_id` | The organisation's id (an opaque string) |
| `extension_id` | Your manifest `id` |
| `view_key` | The view's `key` |
| `placement` | `asset_tab`, `dashboard_card` or `extension_page` |
| `now` | The time of the request, `YYYY-MM-DDTHH:MM:SSZ` |
| `records` | A `RecordSet` of the stored records of the kinds listed in the view's `reads`, newest first, already loaded (at most 500; the newest of every kind and asset always comes before older history). See [storage](storage-modules-addons.md#reading-records-in-a-view) |
| `asset` | An `AssetSnapshot` (`id`, `asset_type`, `identifier`, `verified`) for `asset_tab`, otherwise `None` |
| `checks` *(1.4.0)* | A `CheckStatus` per check type for that asset, or for every asset using the extension: `asset_id`, `check_type`, `module_on`, `schedule` (`daily`, `weekly`, `monthly` or `off`), `last_attempt_at`, `last_success_at`, `last_failed`, `last_result`, `simulated`, and `state` (`ok`, `failed`, `never` or `off`). `context.check_status("MX", asset_id)` finds one |
| `assets` *(1.4.0)* | `extension_page` only: the assets using the extension (`id`, `name`, `asset_type`) |
| `records_limited` *(1.4.0)* | `True` when even the newest record of every kind and asset didn't fit in the 500: say so |
| `simulated` *(1.4.0)* | Whether the results shown come from simulated runs |

`render` is pure: no I/O, no network, no database, no clock (use `context.now`). SafeClick gives it about one second.
It never queries anything itself; everything it may read is already in the context.

## Rules for every block

- **Text only.** SafeClick shows every string as plain text, never as HTML. It refuses control characters and anything
  that looks like an HTML tag (`<b`, `</`, `<!--`, `<?`), and every string has a length limit. Titles, labels and
  values are single lines. Only fields marked "multi-line" below may contain line breaks.
- **Strings are not empty.** A required or present text field must contain something other than spaces.
- **Statuses are words, not colours.** A status is drawn as a coloured marker *with* its text label, so it never
  relies on colour alone. Statuses are `good`, `warning`, `critical`, `info`, `neutral` and `unknown`. Checklist items
  use `pass`, `fail`, `warning`, `unknown` and `not_assessed`.
- **Links stay inside SafeClick.** A link is `{"label": "...", "to": "/dashboard/..."}`. `to` is an absolute path
  below `/dashboard` with at most 8 plain segments: no scheme, host, query, fragment, `..` or `//`. `label` is at most
  80 characters.
- **Times** are UTC: `YYYY-MM-DDTHH:MM:SSZ`.
- **Sizes are capped.** A view has at most 20 blocks and 65536 bytes of compact UTF-8 JSON. Each block has the caps
  shown below.
- **Unknown keys are errors**, in the view and in every block.

The top level is exactly `{"schema_version": 1, "blocks": [...]}`. `blocks` may be empty.

## `summary_cards`

A row of up to 8 headline numbers or words.

![summary_cards](images/block-summary-cards.png)

```json
{"type": "summary_cards", "title": "Overview", "cards": [
  {"title": "Mail servers", "value": "2", "status": "good", "detail": "Both answered", "link": {"label": "Findings", "to": "/dashboard/findings"}}
]}
```

| Field | Required | Limit |
|---|---|---|
| `title` | no | 200 characters |
| `cards` | yes | 1-8 cards |
| `cards[].title` | yes | 80 characters |
| `cards[].value` | yes | 40 characters (a short value: a number or a word) |
| `cards[].status` | no | A status |
| `cards[].detail` | no | 200 characters |
| `cards[].link` | no | A link |

The same block in the dark theme:

![summary_cards in the dark theme](images/dark-summary-cards.png)

## `key_value`

Label and value pairs, such as the details of one thing.

![key_value](images/block-key-value.png)

```json
{"type": "key_value", "title": "Certificate", "items": [
  {"label": "Issuer", "value": "Example CA"},
  {"label": "Expires", "value": "In 12 days", "status": "warning"}
]}
```

| Field | Required | Limit |
|---|---|---|
| `title` | no | 200 characters |
| `items` | yes | 1-50 items |
| `items[].label` | yes | 80 characters |
| `items[].value` | yes | 500 characters |
| `items[].status` | no | A status |
| `items[].link` | no | A link |

## `table`

Rows and columns of text.

![table](images/block-table.png)

```json
{"type": "table", "title": "Current mail servers", "status_column": true,
 "columns": [{"key": "preference", "label": "Preference"}, {"key": "host", "label": "Server"}],
 "rows": [{"cells": {"preference": "10", "host": "mx1.example.com"}, "status": "good"}]}
```

| Field | Required | Limit |
|---|---|---|
| `title` | no | 200 characters |
| `status_column` | no | `true` shows each row's status in a column of its own |
| `columns` | yes | 1-8 columns |
| `columns[].key` | yes | Lower snake case, 1-32 characters, unique |
| `columns[].label` | yes | 80 characters |
| `rows` | yes | 0-200 rows (an empty table is allowed) |
| `rows[].cells` | yes | Column key to text (500 characters). Every key must be one of the columns; a missing cell is shown as a dash |
| `rows[].status` | no | A status |
| `rows[].link` | no | A link |

All cell values are text. Format numbers and dates yourself (`str(count)`).

## `timeline`

Events in time, such as changes.

![timeline](images/block-timeline.png)

```json
{"type": "timeline", "title": "History", "entries": [
  {"at": "2026-12-20T09:00:00Z", "title": "Mail servers changed", "detail": "mx2.example.com added", "status": "info"}
]}
```

| Field | Required | Limit |
|---|---|---|
| `title` | no | 200 characters |
| `entries` | yes | 1-100 entries, shown in the order you give (newest first is usual) |
| `entries[].at` | yes | A UTC time |
| `entries[].title` | yes | 200 characters |
| `entries[].detail` | no | 1000 characters, multi-line |
| `entries[].status` | no | A status |
| `entries[].link` | no | A link |

## `checklist`

Pass or fail items, such as a set of best practices.

![checklist](images/block-checklist.png)

```json
{"type": "checklist", "title": "Email authentication", "items": [
  {"label": "SPF record published", "status": "pass"},
  {"label": "DMARC policy enforces", "status": "fail", "detail": "The policy is p=none."},
  {"label": "DKIM", "status": "not_assessed", "detail": "This extension doesn't check DKIM."}
]}
```

| Field | Required | Limit |
|---|---|---|
| `title` | no | 200 characters |
| `items` | yes | 1-50 items |
| `items[].label` | yes | 200 characters |
| `items[].status` | yes | `pass`, `fail`, `warning`, `unknown` or `not_assessed` |
| `items[].detail` | no | 1000 characters, multi-line |
| `items[].link` | no | A link |

Use `not_assessed` for something your extension doesn't check, rather than leaving it out or marking it `pass`.

## `time_series`

Up to 4 lines of numbers over time.

![time_series](images/block-time-series.png)

```json
{"type": "time_series", "title": "Days until the certificate expires", "unit": "days", "series": [
  {"label": "example.com", "points": [{"at": "2026-12-01", "value": 40}, {"at": "2026-12-08", "value": 33}]}
]}
```

| Field | Required | Limit |
|---|---|---|
| `title` | no | 200 characters |
| `unit` | no | 20 characters |
| `series` | yes | 1-4 series |
| `series[].label` | yes | 80 characters |
| `series[].points` | yes | 1-200 points in strictly ascending time order |
| `points[].at` | yes | A UTC time or a date `YYYY-MM-DD`. Don't mix the two forms in one series: points are ordered as text |
| `points[].value` | yes | A finite number, at most 10^15 in size (not a boolean) |

SafeClick draws one shared axis. Put measures of different scales in separate blocks.

## `empty_state`

What to show when there is nothing yet.

![empty_state](images/block-empty-state.png)

```json
{"type": "empty_state", "title": "No results yet", "detail": "The mail-server check hasn't run for this asset."}
```

| Field | Required | Limit |
|---|---|---|
| `title` | yes | 200 characters |
| `detail` | no | 1000 characters, multi-line |

## `notice`

A message in one of four tones.

![notice, in its four tones](images/block-notice.png)

```json
{"type": "notice", "tone": "warning", "title": "Partial results", "text": "One of the two lookups timed out."}
```

| Field | Required | Limit |
|---|---|---|
| `tone` | yes | `info`, `success`, `warning` or `critical` |
| `title` | no | 200 characters |
| `text` | yes | 1000 characters, multi-line |

## Requesting a new block type

The block types and their fields are part of the SDK's contract, so SafeClick can draw and check every one. A new block
type, or a new field on an existing block, comes in a new SDK version, together with SafeClick's drawing and checking
of it. You can't add one in an extension.

To request one, open an issue in the SDK's repository and include:

- what the screen should show, and who reads it;
- why the existing blocks can't show it (a combination of `table`, `key_value` and `timeline` covers most needs);
- the fields you need, with their limits, and an example of the view data;
- a sketch or a picture, if you have one.

A block is added when it is useful for more than one extension and can be drawn safely as plain text and numbers.
Until a new SDK version is released and SafeClick supports it, `check` refuses a view that uses it. See
[versions and compatibility](releases-and-versions.md#versions-and-compatibility).
