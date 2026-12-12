# 0006. Reading settings follow published evidence, not assumptions

- Status: accepted
- Date: 2026-12-12

## Context

Readers with dyslexia, low vision or attention differences need adjustable text. Popular
advice is mixed: some "dyslexia fonts" show no benefit in controlled studies, while
spacing and line length have stronger evidence.

## Decision

Defaults and presets follow WCAG 2.2 success criteria 1.4.12 (text spacing: line height
1.5, paragraph spacing 2 and letter spacing 0.12, relative to font size; egui has no
separate word-spacing control, so the 0.16 word-spacing value is not applied) and 1.4.8 (line length at most 80 characters), and the British Dyslexia Association
style guide (cream or soft backgrounds, no pure white, larger text). Letter spacing is
offered because of evidence that it helps dyslexic readers (Zorzi et al., 2012).
OpenDyslexic is offered as a choice because some readers prefer it, but it is not the
default, because studies have found no benefit (Wery & Diliberto, 2017). Status is never
shown by color alone (WCAG 1.4.1), and colors come from the Okabe–Ito palette.

## Consequences

- Every preset value is traceable to a source (see [accessibility.md](../accessibility.md)).
- Readers can still choose anything within the allowed ranges; the preset becomes "Custom".
- Headless layout tests run every page with every preset to catch layouts that break at
  large sizes.
