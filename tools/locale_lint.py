#!/usr/bin/env python3
"""Check that each part of the repository is written in its layer's English.

The Secure AI theory assigns an English variant to each layer:

    core      American English          en-US
    overlay   Oxford English            en-GB-oxendict  (-ize, but analyse, colour, defence)
    underlay  Cambridge (British) English  en-GB        (-ise, analyse, colour, defence)

Markdown under docs/core, docs/overlay and docs/underlay must declare its
locale on an early line as ``<!-- locale: en-GB -->`` and the declaration must
match the folder. Everything else defaults to en-US. Control statements in
controls/catalogue.json are checked against the locale each one carries.

Skipped: fenced code blocks, inline code, URLs, link targets, HTML comments,
files that contain ``<!-- locale-lint: off -->``, lines that contain
``<!-- locale-lint: ignore -->``, and the proper nouns in PROPER_NOUNS (an
organization's own name keeps its own spelling in every variant).

Standard library only. Exit status: 0 clean, 1 findings, 2 usage error.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator

US = "en-US"
OXFORD = "en-GB-oxendict"
CAMBRIDGE = "en-GB"
LOCALES = (US, OXFORD, CAMBRIDGE)

FOLDER_LOCALE = {
    "docs/core": US,
    "docs/overlay": OXFORD,
    "docs/underlay": CAMBRIDGE,
}

# Stems that alternate -ize / -ise (organize / organise). Words such as size,
# seize, prize, capsize, advertise, compromise, enterprise, exercise, expertise,
# franchise, revise, supervise and surprise are -ise or -ize in every variant
# and are deliberately absent.
IZE_STEMS = (
    "anonym", "apolog", "author", "capital", "categor", "central", "character",
    "container", "critic", "custom", "decentral", "digit", "emphas", "final",
    "general", "harmon", "initial", "jeopard", "legal", "local", "maxim",
    "memor", "minim", "modern", "monet", "neutral", "normal", "operational",
    "optim", "organ", "parameter", "personal", "priorit", "pseudonym", "random",
    "real", "recogn", "sanit", "serial", "special", "stabil", "standard",
    "summar", "synchron", "token", "util", "virtual", "visual",
)
IZE_SUFFIXES = r"(?:e|es|ed|ing|er|ers|ation|ations|able)"

# -yze (US) / -yse (both British variants).
YZE_STEMS = ("anal", "catal", "paral", "dial")
YZE_SUFFIXES = r"(?:e|es|ed|ing|er|ers)"

# (American, British) pairs that differ the same way in both British variants.
PAIRS = (
    ("color", "colour"), ("colors", "colours"), ("colored", "coloured"),
    ("behavior", "behaviour"), ("behaviors", "behaviours"), ("behavioral", "behavioural"),
    ("favor", "favour"), ("favorable", "favourable"), ("honor", "honour"),
    ("labor", "labour"), ("neighbor", "neighbour"), ("neighbors", "neighbours"),
    ("center", "centre"), ("centers", "centres"), ("centered", "centred"),
    ("defense", "defence"), ("defenses", "defences"),
    ("offense", "offence"), ("offenses", "offences"),
    ("traveled", "travelled"), ("traveling", "travelling"),
    ("modeling", "modelling"), ("modeled", "modelled"),
    ("labeled", "labelled"), ("labeling", "labelling"),
    ("canceled", "cancelled"), ("canceling", "cancelling"),
    ("signaling", "signalling"), ("signaled", "signalled"),
    ("fueled", "fuelled"), ("leveled", "levelled"),
)
# British-only words an American text should not use, beyond the pairs.
US_ONLY_FLAGS = {"licence": "license", "licences": "licenses"}

# Names keep their owners' spelling in every variant.
PROPER_NOUNS = (
    "Department of Defense", "Defense Information Systems Agency",
    "Defense Counterintelligence and Security Agency",
    "Defense Federal Acquisition Regulation", "Defense Industrial Base",
    "Defense Advanced Research Projects Agency",
    "Ministry of Defence", "Defence Science and Technology Laboratory",
    "National Cyber Security Centre", "Canadian Centre for Cyber Security",
    "Australian Cyber Security Centre", "Center for Internet Security",
    "National Cybersecurity Center of Excellence", "AI Security Center",
    "Artificial Intelligence Security Center",
    "International Organization for Standardization",
    "North Atlantic Treaty Organization",
    "Organisation for Economic Co-operation and Development",
    "Authorization to Operate", "Authorizing Official", "FedRAMP Authorization",
    "Unicode Normalization", "Normalization Form",
)

FENCE = re.compile(r"^\s*(```|~~~)")
INLINE_CODE = re.compile(r"`[^`]*`")
# An HTML comment ends at "-->" or "--!>" (the HTML parser accepts both). One
# left open runs to the end of the text; lint_markdown carries it to later lines.
HTML_COMMENT = re.compile(r"<!--.*?(?:--!?>|\Z)", re.DOTALL)
COMMENT_OPEN = "<!--"
COMMENT_END = re.compile(r"--!?>")
URL = re.compile(r"\b(?:https?|mailto|ftp)://\S+|\bwww\.\S+")
LINK_TARGET = re.compile(r"\]\([^)]*\)")
REF_DEF = re.compile(r"^\s*\[[^\]]+\]:\s*\S+")
DECLARATION = re.compile(r"<!--\s*locale:\s*([A-Za-z-]+)\s*-->")
OFF = "<!-- locale-lint: off -->"
IGNORE_LINE = "<!-- locale-lint: ignore -->"


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    column: int
    locale: str
    found: str
    expected: str

    def __str__(self) -> str:
        return (
            f"{self.path}:{self.line}:{self.column}: [{self.locale}] "
            f'"{self.found}" -> "{self.expected}"'
        )


def _match_case(model: str, word: str) -> str:
    if model.isupper():
        return word.upper()
    if model[:1].isupper():
        return word[:1].upper() + word[1:]
    return word


Rule = tuple[re.Pattern[str], Callable[[re.Match[str]], str]]


def _rules(locale: str) -> list[Rule]:
    """(pattern, replacement-builder) pairs for words that are wrong in `locale`."""
    rules: list[Rule] = []
    stems = "|".join(IZE_STEMS)
    if locale in (US, OXFORD):
        pat = re.compile(rf"\b((?:{stems}))is({IZE_SUFFIXES})\b", re.IGNORECASE)
        rules.append((pat, lambda m: f"{m.group(1)}iz{m.group(2)}"))
    if locale == CAMBRIDGE:
        pat = re.compile(rf"\b((?:{stems}))iz({IZE_SUFFIXES})\b", re.IGNORECASE)
        rules.append((pat, lambda m: f"{m.group(1)}is{m.group(2)}"))
    ystems = "|".join(YZE_STEMS)
    if locale == US:
        pat = re.compile(rf"\b((?:{ystems}))ys({YZE_SUFFIXES})\b", re.IGNORECASE)
        rules.append((pat, lambda m: f"{m.group(1)}yz{m.group(2)}"))
    else:
        pat = re.compile(rf"\b((?:{ystems}))yz({YZE_SUFFIXES})\b", re.IGNORECASE)
        rules.append((pat, lambda m: f"{m.group(1)}ys{m.group(2)}"))
    if locale == US:
        table = {gb: us for us, gb in PAIRS}
        table.update(US_ONLY_FLAGS)
    else:
        table = {us: gb for us, gb in PAIRS}
    words = "|".join(sorted(map(re.escape, table), key=len, reverse=True))
    pat = re.compile(rf"\b({words})\b", re.IGNORECASE)
    rules.append((pat, lambda m, t=table: t[m.group(1).lower()]))
    return rules


_RULE_CACHE: dict[str, list[Rule]] = {}


def _mask(text: str, pattern: re.Pattern[str]) -> str:
    """Replace matches with spaces so columns stay right."""
    return pattern.sub(lambda m: " " * len(m.group(0)), text)


def mask_markup(text: str) -> str:
    """Blank out comments, inline code, URLs and link targets."""
    for pat in (HTML_COMMENT, INLINE_CODE, URL, LINK_TARGET):
        text = _mask(text, pat)
    return text


def _strip_proper_nouns(text: str) -> str:
    for noun in PROPER_NOUNS:
        text = re.sub(re.escape(noun), lambda m: " " * len(m.group(0)), text, flags=re.IGNORECASE)
    return text


def lint_text(text: str, locale: str, path: str = "<text>", line_no: int = 1) -> list[Finding]:
    """Lint one line (or a short text) of prose."""
    if locale not in _RULE_CACHE:
        _RULE_CACHE[locale] = _rules(locale)
    if IGNORE_LINE in text:
        return []
    text = _strip_proper_nouns(mask_markup(text))
    out = []
    for pat, build in _RULE_CACHE[locale]:
        for m in pat.finditer(text):
            found = m.group(0)
            out.append(Finding(path, line_no, m.start() + 1, locale, found, _match_case(found, build(m))))
    out.sort(key=lambda f: (f.line, f.column))
    return out


def expected_locale(rel: str) -> str | None:
    for folder, loc in FOLDER_LOCALE.items():
        if rel == folder or rel.startswith(folder + "/"):
            return loc
    return None


def lint_markdown(path: Path, rel: str) -> list[Finding | str]:
    text = path.read_text(encoding="utf-8")
    if OFF in text:
        return []
    head = "\n".join(text.splitlines()[:5])
    declared = DECLARATION.search(head)
    folder_loc = expected_locale(rel)
    problems: list[Finding | str] = []
    if declared:
        loc = declared.group(1)
        if loc not in LOCALES:
            return [f"{rel}: unknown locale declaration {loc!r} (use one of {', '.join(LOCALES)})"]
        if folder_loc and loc != folder_loc:
            return [f"{rel}: declares {loc} but files under this folder are {folder_loc}"]
    elif folder_loc:
        return [f"{rel}: missing <!-- locale: {folder_loc} --> declaration in the first five lines"]
    else:
        loc = US
    for i, line in prose_lines(text):
        problems.extend(lint_text(line, loc, rel, i))
    return problems


def prose_lines(text: str) -> Iterator[tuple[int, str]]:
    """The numbered lines of a Markdown text, without fenced code, link
    definitions and comments that span lines."""
    in_fence = False
    in_comment = False
    for i, line in enumerate(text.splitlines(), start=1):
        if in_comment:
            end = COMMENT_END.search(line)
            if not end:
                continue
            # Blank out the comment's tail; spaces keep the columns right.
            line = " " * end.end() + line[end.end():]
            in_comment = False
        if FENCE.match(line):
            in_fence = not in_fence
            continue
        if in_fence or REF_DEF.match(line):
            continue
        # "<!--" inside inline code is text, not the start of a comment.
        bare = _mask(line, INLINE_CODE)
        last_open = bare.rfind(COMMENT_OPEN)
        if last_open != -1 and not COMMENT_END.search(bare, last_open + len(COMMENT_OPEN)):
            in_comment = True
        yield i, line


def lint_catalogue(path: Path, rel: str) -> list[Finding | str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    problems: list[Finding | str] = []
    for c in data.get("controls", []):
        loc = c.get("locale")
        if loc not in LOCALES:
            problems.append(f"{rel}: {c.get('id')}: unknown locale {loc!r}")
            continue
        argument = c.get("argument", {})
        texts = [(field, c.get(field, "")) for field in ("title", "statement")]
        texts += [(f"grounds[{i}]", g) for i, g in enumerate(argument.get("grounds", []))]
        texts += [(field, argument.get(field, "")) for field in ("conclusion", "defeater")]
        for field, text in texts:
            problems.extend(lint_text(text, loc, f"{rel}#{c.get('id')}.{field}", 1))
    return problems


SKIP_DIRS = {".git", "target", "LICENSES", "node_modules", ".claude"}


def markdown_files(root: Path) -> list[Path]:
    files = []
    for p in sorted(root.rglob("*.md")):
        if any(part in SKIP_DIRS for part in p.relative_to(root).parts):
            continue
        files.append(p)
    return files


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Check each layer's English variant.")
    ap.add_argument("root", nargs="?", default=".", help="repository root (default: .)")
    args = ap.parse_args(argv)
    root = Path(args.root).resolve()
    if not root.is_dir():
        print(f"locale-lint: {root} is not a directory", file=sys.stderr)
        return 2
    problems: list[Finding | str] = []
    files = markdown_files(root)
    for p in files:
        problems.extend(lint_markdown(p, p.relative_to(root).as_posix()))
    cat = root / "controls" / "catalogue.json"
    if cat.is_file():
        problems.extend(lint_catalogue(cat, "controls/catalogue.json"))
    for p in problems:
        print(p)
    n = len(problems)
    print(
        f"locale-lint: {len(files)} Markdown file(s) and the control catalogue checked; "
        f"{n} finding(s)",
        file=sys.stderr,
    )
    return 1 if n else 0


if __name__ == "__main__":
    sys.exit(main())
