"""safeclick_sdk.views and safeclick_sdk.gallery: every block, every refusal, the limits and the shared gallery."""

import copy
import unittest

from safeclick_sdk import gallery
from safeclick_sdk.checks import AssetSnapshot
from safeclick_sdk.storage import RecordSet
from safeclick_sdk.views import (
    BLOCK_TYPES, MAX_BLOCKS, MAX_VIEW_BYTES, ViewContext, ViewError, ViewProvider, validate_view, view_problems,
)


def view(*blocks):
    return {"schema_version": 1, "blocks": list(blocks)}


class GalleryTests(unittest.TestCase):
    def test_every_valid_example_passes(self):
        for name, data in gallery.valid().items():
            with self.subTest(name=name):
                self.assertEqual(view_problems(data), [])
                self.assertIs(validate_view(data), data)

    def test_the_gallery_shows_every_block_type(self):
        shown = {b["type"] for data in gallery.valid().values() for b in data["blocks"]}
        self.assertEqual(shown, set(BLOCK_TYPES))
        self.assertEqual({b["type"] for b in gallery.valid()["everything"]["blocks"]}, set(BLOCK_TYPES))
        for block_type in BLOCK_TYPES:
            self.assertIn(block_type, gallery.valid())

    def test_every_invalid_example_is_refused_at_its_path(self):
        for name, case in gallery.invalid().items():
            with self.subTest(name=name):
                problems = view_problems(case["view"])
                self.assertTrue(problems, "should be refused")
                self.assertTrue(any(p.startswith(case["path"] + ":") for p in problems), problems)
                with self.assertRaises(ViewError):
                    validate_view(case["view"])

    def test_sha256_is_of_the_packaged_file(self):
        import hashlib

        self.assertEqual(gallery.sha256(), hashlib.sha256(gallery.raw_bytes()).hexdigest())


class TextAndLinkTests(unittest.TestCase):
    def notice(self, text):
        return view({"type": "notice", "tone": "info", "text": text})

    def test_text_only(self):
        for bad in ("<b>x</b>", "a </p>", "<!-- c -->", "< script>", "<?php", "", "   ", "x\x00", "x\u2028y", "\x85"):
            with self.subTest(text=bad):
                self.assertTrue(view_problems(self.notice(bad)))
        for good in ("1 < 2", "a <= b", "x->y", "Line one\nline two", "tab\tok", "Ünïcödé ✓"):
            with self.subTest(text=good):
                self.assertEqual(view_problems(self.notice(good)), [])

    def test_line_breaks_only_in_long_text(self):
        self.assertTrue(view_problems(view({"type": "empty_state", "title": "a\nb"})))
        self.assertEqual(view_problems(view({"type": "empty_state", "title": "a", "detail": "a\nb"})), [])

    def test_links_are_internal_only(self):
        def with_link(to):
            return view({"type": "key_value", "items": [{"label": "L", "value": "v", "link": {"label": "Go", "to": to}}]})

        for good in ("/dashboard", "/dashboard/", "/dashboard/assets", "/dashboard/assets/3f2a-11", "/dashboard/ext/my_ext/page"):
            with self.subTest(to=good):
                self.assertEqual(view_problems(with_link(good)), [])
        for bad in ("https://example.com/dashboard", "//example.com", "/dashboard//x", "/dashboard/../x", "/dashboard/.",
                    "/dashboardx", "/admin", "/dashboard?x=1", "/dashboard#x", "javascript:alert(1)", "dashboard",
                    "/dashboard/a b", "/dashboard/%2e%2e", "", None, 1):
            with self.subTest(to=bad):
                self.assertTrue(view_problems(with_link(bad)))

    def test_link_needs_exactly_label_and_to(self):
        block = {"type": "key_value", "items": [{"label": "L", "value": "v", "link": {"to": "/dashboard"}}]}
        self.assertTrue(view_problems(view(block)))
        block["items"][0]["link"] = {"label": "x", "to": "/dashboard", "target": "_blank"}
        self.assertTrue(view_problems(view(block)))


class LimitTests(unittest.TestCase):
    def test_block_count(self):
        empty = {"type": "empty_state", "title": "x"}
        self.assertEqual(view_problems(view(*[empty] * MAX_BLOCKS)), [])
        self.assertTrue(view_problems(view(*[empty] * (MAX_BLOCKS + 1))))

    def test_total_size(self):
        rows = [{"cells": {"a": "x" * 500}} for _ in range(150)]
        data = view({"type": "table", "columns": [{"key": "a", "label": "A"}], "rows": rows})
        self.assertEqual(view_problems(data), [f"$: larger than {MAX_VIEW_BYTES} bytes"])

    def test_per_block_counts(self):
        cases = {
            "cards": ({"type": "summary_cards", "cards": []}, "cards", {"title": "t", "value": "v"}, 8),
            "items": ({"type": "key_value", "items": []}, "items", {"label": "l", "value": "v"}, 50),
            "columns": ({"type": "table", "columns": [], "rows": []}, "columns", None, 8),
            "rows": ({"type": "table", "columns": [{"key": "a", "label": "A"}], "rows": []}, "rows", {"cells": {"a": "1"}}, 200),
            "entries": ({"type": "timeline", "entries": []}, "entries", {"at": "2026-12-01T00:00:00Z", "title": "t"}, 100),
            "checklist": ({"type": "checklist", "items": []}, "items", {"label": "l", "status": "pass"}, 50),
            "series": ({"type": "time_series", "series": []}, "series", {"label": "s", "points": [{"at": "2026-12-01", "value": 1}]}, 4),
        }
        for name, (block, key, item, limit) in cases.items():
            with self.subTest(name=name):
                ok, over = copy.deepcopy(block), copy.deepcopy(block)
                if key == "columns":
                    ok[key] = [{"key": f"c{i}", "label": "C"} for i in range(limit)]
                    over[key] = [{"key": f"c{i}", "label": "C"} for i in range(limit + 1)]
                else:
                    ok[key] = [copy.deepcopy(item) for _ in range(limit)]
                    over[key] = [copy.deepcopy(item) for _ in range(limit + 1)]
                self.assertEqual(view_problems(view(ok)), [])
                self.assertTrue(view_problems(view(over)))

    def test_points_per_series(self):
        points = [{"at": f"2026-01-01T00:{m // 60:02d}:{m % 60:02d}Z", "value": m} for m in range(201)]
        self.assertTrue(view_problems(view({"type": "time_series", "series": [{"label": "s", "points": points}]})))
        self.assertEqual(view_problems(view({"type": "time_series", "series": [{"label": "s", "points": points[:200]}]})), [])

    def test_non_finite_and_huge_numbers(self):
        for value in (float("nan"), float("inf"), 1e16, True, None):
            with self.subTest(value=value):
                data = view({"type": "time_series", "series": [{"label": "s", "points": [{"at": "2026-12-01", "value": value}]}]})
                self.assertTrue(view_problems(data))


class StructureTests(unittest.TestCase):
    def test_root(self):
        for bad in (None, [], {"blocks": []}, {"schema_version": 1}, {"schema_version": 1, "blocks": [], "x": 1},
                    {"schema_version": True, "blocks": []}, {"schema_version": "1", "blocks": []}):
            with self.subTest(data=bad):
                self.assertTrue(view_problems(bad))
        self.assertEqual(view_problems(view()), ["$.blocks: must not be empty"])  # nothing to draw is refused
        self.assertEqual(view_problems(view({"type": "empty_state", "title": "Nothing yet"})), [])

    def test_required_and_unknown_keys_per_block(self):
        self.assertTrue(view_problems(view({"type": "notice", "text": "x"})))  # tone missing
        self.assertTrue(view_problems(view({"type": "checklist", "items": [{"label": "x", "status": "maybe"}]})))
        self.assertTrue(view_problems(view({"type": "table", "columns": [{"key": "A", "label": "x"}], "rows": []})))
        self.assertTrue(view_problems(view({"type": "table", "columns": [{"key": "a", "label": "x"}, {"key": "a", "label": "y"}], "rows": []})))
        self.assertTrue(view_problems(view({"type": "table", "columns": [{"key": "a", "label": "x"}], "rows": [], "status_column": "yes"})))
        self.assertTrue(view_problems(view({"type": "summary_cards", "cards": []})))  # must not be empty

    def test_problem_list_is_capped(self):
        data = view(*[{"type": "notice"} for _ in range(MAX_BLOCKS)])
        self.assertLessEqual(len(view_problems(data)), 50)


class ProviderContractTests(unittest.TestCase):
    def test_context_and_provider(self):
        class Provider(ViewProvider):
            def render(self, context):
                return view({"type": "notice", "tone": "info", "text": f"{len(context.records)} records"})

        asset = AssetSnapshot("a1", "DOMAIN", "example.com", False)
        context = ViewContext("org", "my_ext", "MAIL", "asset_tab", "2026-12-22T00:00:00Z", RecordSet(), asset)
        self.assertEqual(view_problems(Provider().render(context)), [])
        with self.assertRaises(ValueError):
            ViewContext("org", "my_ext", "MAIL", "sidebar", "2026-12-22T00:00:00Z", RecordSet())
        with self.assertRaises(TypeError):
            ViewProvider()  # type: ignore[abstract]


if __name__ == "__main__":
    unittest.main()
