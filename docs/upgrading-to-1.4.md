# Upgrading to SDK 1.4

SDK 1.4.0 only adds. An extension built for 1.3.0, with the range `>=1.3.0,<2.0.0`, keeps working without a change.
Read this when you want to use something new. A complete example with everything below is in the SDK's repository:
[`tests/advanced_example`](../tests/advanced_example).

**Extensions still give simulated results.** 1.4.0 defines how an extension runs live, but SafeClick runs a check
live only after its operator has switched live extension checks on and approved that exact check for that exact asset.

First raise the lower bound: `"sdk": ">=1.4.0,<2.0.0"`. `check` tells you when a manifest needs it.

## Let a check run live

Before, an adapter always made its answer up:

```python
def run(request, limits, net=None):
    return {"result_code": "ok", "data": made_up_answer(request)}
```

After, it answers from `net` when SafeClick gives it one, and the check type says so with `"live": true`:

```python
def run(request, limits, net=None):
    if net is not None:
        return net["dns_query"]()          # one callable, named after the request's kind; no arguments; one call
    return {"result_code": "ok", "data": made_up_answer(request)}
```

`net[...]()` returns `{"result_code", "data"}` in a documented shape. `safeclick-ext shape DNS_QUERY` prints it as a
result schema you can paste into the manifest, and `--example` prints an answer. A check type without `"live": true`
never runs live. `check` refuses one whose adapter ignores `net`, answers by itself, or turns a failure into an answer.

Try it without a network: `safeclick-ext run --live` gives your adapter a `net` that answers from your fixtures.

## Ask about `_dmarc` and other names below the host

Before, only the host itself could be asked about. After:

```python
from safeclick_sdk import dns_query

def plan(self, target, context):
    return [
        dns_query(target.identifier, "TXT"),                                    # SPF
        dns_query(target.identifier, "TXT", name_prefix="_dmarc"),
        dns_query(target.identifier, "TXT", name_prefix="selector1._domainkey"),
    ]
```

Only `_dmarc`, `_mta-sts`, `_smtp._tls` and `<selector>._domainkey` are accepted, with TXT or CNAME. SafeClick builds
the final name, and the answer's `data.name` says which one was asked. `include:` targets, parent domains and every
other host stay refused.

## Read facts about a page

`WEB_PAGE_REQUEST` gives the status and headers. `WEB_PAGE_FACTS` also reads the page inside SafeClick's executor and
gives you facts: script hosts and digests, frames, form targets, hidden links, counts of suspicious script patterns,
stated software versions. You never get the page, its text, script code, cookie names or full URLs.

```python
from safeclick_sdk import page_facts

def plan(self, target, context):
    return [page_facts(target.identifier)]              # or page_facts(host, "/checkout")

def parse(self, request, validated_result, context):
    if validated_result["outcome"] != "page":           # a redirect or an error page is recorded, never followed
        return []
    hosts = sorted({s["host"] for s in validated_result["scripts"] if s["off_site"]})
```

`complete: false` means a limit was reached: treat counts as "at least". A pattern count is a hint, not a verdict.

## Look for exposed files

```python
from safeclick_sdk import exposure_check

def plan(self, target, context):
    return [exposure_check(target.identifier, "git_repository"), exposure_check(target.identifier, "environment_file")]
```

You name an item of SafeClick's list (`EXPOSURE_ITEMS`), never a path. The check type must be
`VERIFIED_NON_INTRUSIVE` and can't mix this kind with others. `exposed` is SafeClick's conclusion. The file's content
is never returned.

## Compare versions with known flaws

```json
"reference_products": ["jquery", "wordpress"]
```

```python
lookup = context.reference.lookup("jquery", "3.4.1")
if lookup.status == "affected":
    worst = lookup.flaws[0]       # affected_from, affected_before, fixed_version, severity, link_id
```

`none_known` means the set covers the product and lists nothing for that version. `not_assessed` means SafeClick
can't tell. Never show it as a pass.

## Say what a view really knows

Before, an empty page could mean a failed lookup, a check that never ran or a switched-off module. After:

```python
status = context.check_status("MX")                     # asset tab; on a page, give an asset id too
if status.state == "failed":                            # "ok", "failed", "never" or "off"
    ...                                                 # status.last_success_at, status.last_result, status.schedule
for asset in context.assets:                            # extension pages: id, name, asset_type
    ...
```

`context.simulated` says whether the page shows simulated results, and `context.records_limited` that even the newest
records didn't all fit. Rules get `context.now`.

## Order your pages

```json
{"key": "OVERVIEW", "title": "Overview", "placement": "extension_page", "order": 10, "icon": "shield", "...": "..."}
```

SafeClick lists your pages in one navigation bar: those with an `order` first, then the others in the manifest's order.

## One record per kind and run

This isn't new, but `run` now warns about it: SafeClick stores one record per kind and asset in one run. A second one
is dropped. Put everything one run finds in one record, or give each question its own kind.

## Assets that aren't verified

This is a change in SafeClick, not in the SDK, and it applies to extensions of every SDK version. SafeClick's operator now
sets for each extension whether it needs ownership verification. Your manifest's `verification` and `authorisation` are
a hint, and you need no new release and no `statement_addon`. Read
[Who decides about ownership verification](storage-modules-addons.md#who-decides-about-ownership-verification), then
check three things: your views don't tell customers to verify first, your most important requests come first in the plan
(at most 5 run), and kinds that always need a verified asset have a check type of their own.
