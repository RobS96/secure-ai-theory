#!/usr/bin/env python3
"""Tests for reasoning_lint.py (standard library unittest)."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import reasoning_lint as rl  # noqa: E402

GOOD = {
    "abductive": {
        "grounds": ["The log has a gap.", "The machine ran normally in that time."],
        "conclusion": "Logging stopped, or someone removed entries.",
        "defeater": "The agent was idle.",
    },
    "inductive": {
        "grounds": ["One assistant leaked (CVE-2025-32711).", "So did others (Cisco, September 2025)."],
        "conclusion": "The next one is likely to leak too.",
        "defeater": "A model resists attacks that adapt to it.",
    },
    "deductive": {
        "grounds": ["Nobody can find two files with the same digest.", "The reader compares the digests."],
        "conclusion": "A file that passes is the file that was published.",
        "defeater": "The published digest was replaced as well.",
    },
}


def lint(reasoning, **changes):
    return rl.lint_argument(reasoning, {**GOOD[reasoning], **changes})


class Arguments(unittest.TestCase):
    def test_good_arguments_pass(self):
        for reasoning in GOOD:
            self.assertEqual(lint(reasoning), [], reasoning)

    def test_shape(self):
        for reasoning in GOOD:
            one = lint(reasoning, grounds=GOOD[reasoning]["grounds"][:1])
            self.assertEqual(one, ["grounds: an argument needs at least two"])
            self.assertEqual(lint(reasoning, defeater=""), ["defeater: missing"])
            self.assertIn("conclusion: missing", lint(reasoning, conclusion=""))

    def test_deductive_conclusions_do_not_hedge(self):
        for word in ("probably", "may", "should", "Usually"):
            (problem,) = lint("deductive", conclusion=f"The file {word} is the published one.")
            self.assertIn(f'"{word}" hedges', problem)
        # A proof may say "cannot"; that is what it is for.
        self.assertEqual(lint("deductive", conclusion="The file cannot be another one."), [])
        # Whole words only.
        self.assertEqual(lint("deductive", conclusion="The mayor's file is the published one."), [])

    def test_inductive_conclusions_say_how_strong_they_are(self):
        (problem,) = lint("inductive", conclusion="The next one leaks too.")
        self.assertIn("say how strong it is", problem)
        (problem,) = lint("inductive", conclusion="A filter is unlikely to help and never stops them.")
        self.assertIn('"never" claims more than inductive', problem)

    def test_inductive_grounds_can_be_looked_up(self):
        for reference in (
            "CVE-2021-42574", "arXiv:2510.09023", "RFC 9309", "AML.T0085.003",
            "AML.T0034, AML.T0029", "Rehberger, January 2024",
        ):
            grounds = [f"Seen once ({reference}).", f"Seen twice ({reference})."]
            self.assertEqual(lint("inductive", grounds=grounds), [], reference)
        for ground in (
            "Everyone knows this.",
            "Seen (somewhere).",
            "Seen (CVE-2021-42574) and then some.",
            "Seen in CVE-2021-42574.",
        ):
            problems = lint("inductive", grounds=["Seen (RFC 9309).", ground])
            self.assertEqual(len(problems), 1, ground)
            self.assertIn("grounds[1]: end with a reference", problems[0])

    def test_abductive_conclusions_claim_no_certainty(self):
        (problem,) = lint("abductive", conclusion="This proves that someone removed entries.")
        self.assertIn('"proves" claims more than abductive', problem)


class Markdown(unittest.TestCase):
    def test_only_layer_folders_are_checked(self):
        self.assertEqual(rl.expected_reasoning("docs/core/README.md"), "abductive")
        self.assertEqual(rl.expected_reasoning("docs/overlay/deep/er.md"), "inductive")
        self.assertEqual(rl.expected_reasoning("docs/underlay/mathematics.md"), "deductive")
        for rel in ("README.md", "docs/core", "docs/threat-model.md", "configs/overlay/x.md"):
            self.assertIsNone(rl.expected_reasoning(rel), rel)
        self.assertEqual(rl.lint_markdown("unbreakable", "README.md"), [])

    def test_declaration(self):
        (problem,) = rl.lint_markdown("# Title\n", "docs/core/a.md")
        self.assertIn("missing <!-- reasoning: abductive -->", problem)
        (problem,) = rl.lint_markdown("<!-- reasoning: deductive -->\n", "docs/core/a.md")
        self.assertIn("declares deductive but this folder is abductive", problem)
        late = "\n" * 5 + "<!-- reasoning: abductive -->\n"
        self.assertEqual(len(rl.lint_markdown(late, "docs/core/a.md")), 1)

    def test_claims(self):
        def claims(body, layer):
            head = f"<!-- reasoning: {rl.LAYER_REASONING[layer]} -->\n\n"
            return rl.lint_markdown(head + body, f"docs/{layer}/a.md")

        for layer in rl.LAYER_REASONING:
            (problem,) = claims("An unbreakable cipher.\n", layer)
            self.assertTrue(problem.startswith(f"docs/{layer}/a.md:3:4: "), problem)
        self.assertEqual(claims("The proof guarantees it.\n", "underlay"), [])
        for layer in ("core", "overlay"):
            self.assertEqual(len(claims("The filter guarantees it.\n", layer)), 1)
        for quiet in (
            "`guarantees`\n",
            "```\nguarantees\n```\n",
            "[text](https://example.com/guarantees)\n",
            'They say "guarantees". <!-- reasoning-lint: ignore -->\n',
        ):
            self.assertEqual(claims(quiet, "overlay"), [], quiet)


class Repository(unittest.TestCase):
    def run_main(self, controls):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "controls").mkdir()
            (root / "controls" / "catalogue.json").write_text(json.dumps({"controls": controls}))
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                code = rl.main([tmp])
            return code, out.getvalue()

    def test_catalogue(self):
        control = {
            "id": "SAI-U-07",
            "layer": "underlay",
            "reasoning": "deductive",
            "argument": GOOD["deductive"],
        }
        self.assertEqual(self.run_main([control]), (0, ""))
        code, out = self.run_main([{**control, "reasoning": "inductive"}])
        self.assertEqual(code, 1)
        self.assertIn("SAI-U-07: reasoning is 'inductive', the underlay is deductive", out)
        code, out = self.run_main([{**control, "argument": None}])
        self.assertEqual(code, 1)
        self.assertIn("SAI-U-07.argument.grounds", out)
        code, out = self.run_main([{**control, "layer": "crust"}])
        self.assertEqual((code, "unknown layer 'crust'" in out), (1, True))

    def test_missing_catalogue_is_a_usage_error(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(rl.main([tmp]), 2)


if __name__ == "__main__":
    unittest.main()
