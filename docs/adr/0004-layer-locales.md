# 0004. Each layer is written in its own English variant, enforced in CI

- Status: accepted
- Date: 2026-12-11

## Context

The theory assigns a language to each layer: American English to the core, Oxford English
to the overlay, Cambridge (British) English to the underlay. Left to habit, documents drift
to one variant and the distinction disappears.

## Decision

Layer folders declare their variant (`<!-- locale: en-US | en-GB-oxendict | en-GB -->`);
`tools/locale_lint.py` checks spelling pairs (`-ize`/`-ise`, `-yze`/`-yse`, `color`/`colour`,
`center`/`centre`, `license`/`licence` and others) in Markdown and in each control's title and statement, skipping code,
links and proper nouns. CI fails on any mismatch. Everything outside the layer folders is
American English.

## Consequences

- The three layers are recognizable at a glance, as the theory intends.
- Organization names keep their own spelling (for example, the
  National Cyber Security Centre); the linter has a proper-noun list for them.
- The spelling checker (`typos`) runs only on the American-English parts, because it
  follows en-US.
