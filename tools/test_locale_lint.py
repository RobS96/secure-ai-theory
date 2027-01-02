#!/usr/bin/env python3
"""Tests for locale_lint.py (standard library unittest)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import locale_lint as ll  # noqa: E402


def words(findings):
    return [(f.found, f.expected) for f in findings]


def one(items, kind):
    """The single item of `items`, checked to be a `kind`."""
    (item,) = items
    assert isinstance(item, kind), item
    return item


class Variants(unittest.TestCase):
    def test_american(self):
        f = ll.lint_text("We organise the colour of the defence; analyse it.", ll.US)
        self.assertEqual(
            words(f),
            [("organise", "organize"), ("colour", "color"), ("defence", "defense"), ("analyse", "analyze")],
        )

    def test_american_flags_british_licence_noun_only(self):
        self.assertEqual(words(ll.lint_text("a licence", ll.US)), [("licence", "license")])
        self.assertEqual(ll.lint_text("to license", ll.CAMBRIDGE), [])

    def test_oxford_is_ize_with_yse(self):
        f = ll.lint_text("Normalise the behavior, then analyze the organization.", ll.OXFORD)
        self.assertEqual(
            words(f), [("Normalise", "Normalize"), ("behavior", "behaviour"), ("analyze", "analyse")]
        )
        self.assertEqual(ll.lint_text("We normalize, analyse and organize colour.", ll.OXFORD), [])

    def test_cambridge_is_ise(self):
        f = ll.lint_text("Authorization and modeling of the center.", ll.CAMBRIDGE)
        self.assertEqual(
            words(f),
            [("Authorization", "Authorisation"), ("modeling", "modelling"), ("center", "centre")],
        )
        self.assertEqual(ll.lint_text("We authorise, analyse and organise.", ll.CAMBRIDGE), [])

    def test_words_that_never_alternate(self):
        for loc in ll.LOCALES:
            self.assertEqual(
                ll.lint_text("size, seize, prize, advertise, compromise, enterprise, revise", loc), []
            )

    def test_case_is_preserved(self):
        self.assertEqual(words(ll.lint_text("ORGANISE", ll.US)), [("ORGANISE", "ORGANIZE")])


class Skips(unittest.TestCase):
    def test_code_urls_links_and_comments(self):
        text = "`colour` https://example.com/colour [x](colour.md) <!-- colour -->"
        self.assertEqual(ll.lint_text(text, ll.US), [])

    def test_comment_endings_and_unclosed_comments(self):
        self.assertEqual(ll.lint_text("<!-- colour --!> fine", ll.US), [])
        self.assertEqual(ll.lint_text("fine <!-- colour", ll.US), [])
        self.assertEqual(one(ll.lint_text("<!-- x --> colour", ll.US), ll.Finding).column, 12)

    def test_proper_nouns_keep_their_spelling(self):
        self.assertEqual(ll.lint_text("the Department of Defense and NIST", ll.CAMBRIDGE), [])
        self.assertEqual(ll.lint_text("the UK National Cyber Security Centre", ll.US), [])
        self.assertEqual(
            ll.lint_text("International Organization for Standardization", ll.CAMBRIDGE), []
        )

    def test_ignore_marker(self):
        self.assertEqual(ll.lint_text("colour <!-- locale-lint: ignore -->", ll.US), [])

    def test_columns_are_one_based(self):
        (f,) = ll.lint_text("a colour", ll.US)
        self.assertEqual(f.column, 3)


class Files(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, rel, text):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        return p

    def test_layer_folders_need_a_matching_declaration(self):
        p = self.write("docs/underlay/a.md", "# Maths\n")
        self.assertIn("missing", one(ll.lint_markdown(p, "docs/underlay/a.md"), str))
        p = self.write("docs/underlay/b.md", "<!-- locale: en-US -->\n# Maths\n")
        self.assertIn("declares en-US", one(ll.lint_markdown(p, "docs/underlay/b.md"), str))
        p = self.write("docs/underlay/c.md", "<!-- locale: en-GB -->\nWe organise.\n")
        self.assertEqual(ll.lint_markdown(p, "docs/underlay/c.md"), [])

    def test_fenced_code_is_skipped_and_lines_are_reported(self):
        p = self.write("README.md", "Intro\n```\ncolour\n```\nThe colour.\n")
        f = one(ll.lint_markdown(p, "README.md"), ll.Finding)
        self.assertEqual((f.line, f.found), (5, "colour"))

    def test_multiline_html_comments_are_skipped(self):
        p = self.write("README.md", "Intro\n<!-- a note:\ncolour here\nstill colour -->\nThe colour.\n")
        f = one(ll.lint_markdown(p, "README.md"), ll.Finding)
        self.assertEqual((f.line, f.found), (5, "colour"))

    def test_text_after_a_multiline_comment_is_linted(self):
        p = self.write("README.md", "<!--\ncolour\n--> The colour.\n")
        f = one(ll.lint_markdown(p, "README.md"), ll.Finding)
        self.assertEqual((f.line, f.column, f.found), (3, 9, "colour"))

    def test_comment_markers_inside_code_fences_are_text(self):
        p = self.write("README.md", "```\n<!--\n```\nThe colour.\n")
        f = one(ll.lint_markdown(p, "README.md"), ll.Finding)
        self.assertEqual((f.line, f.found), (4, "colour"))

    def test_comment_marker_in_inline_code_is_text(self):
        p = self.write("README.md", "Write `<!--` to open one.\nThe colour.\n")
        f = one(ll.lint_markdown(p, "README.md"), ll.Finding)
        self.assertEqual((f.line, f.found), (2, "colour"))

    def test_off_switch(self):
        p = self.write("docs/x.md", "<!-- locale-lint: off -->\ncolour\n")
        self.assertEqual(ll.lint_markdown(p, "docs/x.md"), [])

    def test_catalogue_statements_follow_their_locale(self):
        cat = {
            "controls": [
                {"id": "A", "locale": "en-US", "title": "t", "statement": "Organize it."},
                {"id": "B", "locale": "en-GB", "title": "t", "statement": "Organize it."},
            ]
        }
        p = self.write("controls/catalogue.json", json.dumps(cat))
        f = one(ll.lint_catalogue(p, "controls/catalogue.json"), ll.Finding)
        self.assertEqual((f.path, f.found), ("controls/catalogue.json#B.statement", "Organize"))

    def test_catalogue_arguments_follow_their_locale(self):
        cat = {
            "controls": [
                {
                    "id": "A",
                    "locale": "en-US",
                    "title": "t",
                    "statement": "s",
                    "argument": {
                        "grounds": ["Fine.", "The colour."],
                        "conclusion": "Fine.",
                        "defeater": "Fine.",
                    },
                }
            ]
        }
        p = self.write("controls/catalogue.json", json.dumps(cat))
        f = one(ll.lint_catalogue(p, "controls/catalogue.json"), ll.Finding)
        self.assertEqual((f.path, f.found), ("controls/catalogue.json#A.grounds[1]", "colour"))

    def test_main_exit_codes(self):
        self.write("README.md", "Fine text.\n")
        self.assertEqual(ll.main([str(self.root)]), 0)
        self.write("docs/core/a.md", "<!-- locale: en-US -->\nThe colour.\n")
        self.assertEqual(ll.main([str(self.root)]), 1)
        self.assertEqual(ll.main([str(self.root / "missing")]), 2)


if __name__ == "__main__":
    unittest.main()
