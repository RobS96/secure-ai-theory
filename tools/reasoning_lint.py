#!/usr/bin/env python3
"""Check that each layer argues in its own way (docs/adr/0008-layer-reasoning.md).

    core      abductive   signs -> best explanation, until others are ruled out
    overlay   inductive   observed cases -> what is likely, open to revision
    underlay  deductive   premises -> what must follow

In controls/catalogue.json, for every control:

* ``reasoning`` is the one its layer uses, and the argument has at least two
  grounds, a conclusion and a defeater;
* an inductive conclusion says how strong it is ("likely", "often") and claims
  no certainty, and each of its grounds ends with a reference in parentheses;
* a deductive conclusion does not hedge: doubt belongs in a premise or in the
  defeater, where a reader can test it;
* an abductive conclusion claims no certainty.

Markdown under docs/core, docs/overlay and docs/underlay declares its reasoning
on an early line as ``<!-- reasoning: inductive -->``, and does not claim more
than that reasoning can support.

Code, links and comments are skipped as in locale_lint.py. A line that quotes
such a claim can carry ``<!-- reasoning-lint: ignore -->``.

This reads words, not logic: it cannot tell a sound argument from an unsound
one. A reviewer does that.

Standard library only. Exit status: 0 clean, 1 findings, 2 usage error.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import locale_lint as ll  # noqa: E402

DEDUCTIVE = "deductive"
INDUCTIVE = "inductive"
ABDUCTIVE = "abductive"
LAYER_REASONING = {"core": ABDUCTIVE, "overlay": INDUCTIVE, "underlay": DEDUCTIVE}


def _words(*words: str) -> re.Pattern[str]:
    return re.compile(rf"\b(?:{'|'.join(words)})\b", re.IGNORECASE)


# How strong an inductive conclusion is.
STRENGTH = _words(
    "likely", "unlikely", "probably", "usually", "often", "rarely", "mostly", "most",
    "tends?", "seldom",
)
# What only a proof could support.
CERTAINTY = _words(
    "always", "never", "cannot", "impossible", "certain", "certainly", "undoubtedly",
    "guarantees?", "guaranteed", "proves?", "proved", "proven",
)
# What a deductive conclusion must not lean on.
HEDGE = _words(
    "likely", "unlikely", "probably", "possibly", "perhaps", "maybe", "may", "might",
    "usually", "often", "mostly", "tends?", "seems?", "should",
)
# Claims in running text. Nothing in security supports the first set; the second
# needs a proof, which only the underlay deals in.
OVERCLAIM = _words(
    "unbreakable", "unhackable", "hack-proof", "foolproof", "bulletproof",
    "quantum-proof", "100% (?:safe|secure)", "completely (?:safe|secure)",
)
PROOF_CLAIM = _words("guarantees?", "guaranteed", "proves", "proven", "impossible")

# "(CVE-2025-32711).", "(arXiv:2510.09023).", "(Cisco, September 2025)."
REFERENCE = re.compile(
    r"\((?:[^()]*\b)?(?:CVE-\d{4}-\d{4,}|arXiv:\d{4}\.\d{4,5}|RFC \d+|AML\.T\d+(?:\.\d+)?|20\d\d)\)\.$"
)
DECLARATION = re.compile(r"<!--\s*reasoning:\s*([A-Za-z-]+)\s*-->")
IGNORE_LINE = "<!-- reasoning-lint: ignore -->"


def lint_argument(reasoning: str, argument: dict) -> list[str]:
    """What is wrong with one argument, as `field: message` lines."""
    grounds = argument.get("grounds") or []
    conclusion = argument.get("conclusion") or ""
    out = []
    if len(grounds) < 2:
        out.append("grounds: an argument needs at least two")
    for field in ("conclusion", "defeater"):
        if not argument.get(field):
            out.append(f"{field}: missing")
    if reasoning == DEDUCTIVE:
        if m := HEDGE.search(conclusion):
            out.append(
                f'conclusion: "{m.group(0)}" hedges; move the doubt to a premise or the defeater'
            )
        return out
    if m := CERTAINTY.search(conclusion):
        out.append(f'conclusion: "{m.group(0)}" claims more than {reasoning} reasoning supports')
    if reasoning == INDUCTIVE:
        if conclusion and not STRENGTH.search(conclusion):
            out.append('conclusion: say how strong it is ("likely", "often", "rarely")')
        for i, ground in enumerate(grounds):
            if not REFERENCE.search(ground):
                out.append(f"grounds[{i}]: end with a reference, such as (CVE-2025-32711)")
    return out


def lint_catalogue(path: Path, rel: str) -> list[str]:
    problems = []
    for c in json.loads(path.read_text(encoding="utf-8")).get("controls", []):
        where = f"{rel}#{c.get('id')}"
        expected = LAYER_REASONING.get(c.get("layer"))
        if expected is None:
            problems.append(f"{where}: unknown layer {c.get('layer')!r}")
            continue
        if c.get("reasoning") != expected:
            problems.append(
                f"{where}: reasoning is {c.get('reasoning')!r}, the {c['layer']} is {expected}"
            )
        problems += [f"{where}.argument.{p}" for p in lint_argument(expected, c.get("argument") or {})]
    return problems


def expected_reasoning(rel: str) -> str | None:
    parts = rel.split("/")
    if len(parts) > 2 and parts[0] == "docs":
        return LAYER_REASONING.get(parts[1])
    return None


def lint_markdown(text: str, rel: str) -> list[str]:
    """Lint one document. Only the layer folders have a way of reasoning."""
    expected = expected_reasoning(rel)
    if expected is None:
        return []
    declared = DECLARATION.search("\n".join(text.splitlines()[:5]))
    if not declared:
        return [f"{rel}: missing <!-- reasoning: {expected} --> declaration in the first five lines"]
    if declared.group(1) != expected:
        return [f"{rel}: declares {declared.group(1)} but this folder is {expected}"]
    claims = [OVERCLAIM] if expected == DEDUCTIVE else [OVERCLAIM, PROOF_CLAIM]
    problems = []
    for n, line in ll.prose_lines(text):
        if IGNORE_LINE in line:
            continue
        line = ll.mask_markup(line)
        for pattern in claims:
            for m in pattern.finditer(line):
                problems.append(
                    f'{rel}:{n}:{m.start() + 1}: [{expected}] "{m.group(0)}" claims too much'
                )
    return problems


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Check that each layer argues in its own way.")
    ap.add_argument("root", nargs="?", default=".", help="repository root (default: .)")
    root = Path(ap.parse_args(argv).root).resolve()
    catalogue = root / "controls" / "catalogue.json"
    if not catalogue.is_file():
        print(f"reasoning-lint: {catalogue} not found", file=sys.stderr)
        return 2
    problems = lint_catalogue(catalogue, "controls/catalogue.json")
    checked = 0
    for p in ll.markdown_files(root):
        rel = p.relative_to(root).as_posix()
        checked += expected_reasoning(rel) is not None
        problems += lint_markdown(p.read_text(encoding="utf-8"), rel)
    for p in problems:
        print(p)
    print(
        f"reasoning-lint: the control catalogue and {checked} layer document(s) checked; "
        f"{len(problems)} finding(s)",
        file=sys.stderr,
    )
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
