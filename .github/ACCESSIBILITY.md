# Accessibility

Secure AI Theory should be usable by people who read, see, move or concentrate
differently. That goes for the desktop app, the command line and the documents.

## What helps today

- **Reading settings in the app.** Presets for dyslexia, low vision, attention and visual
  stress, or your own choice of typeface, text size, spacing, background and line length.
  [Reading and accessibility](../docs/accessibility.md) explains every setting and the
  evidence behind it.
- **Status is never color alone.** Every result also has a symbol and a word.
- **Keyboard.** Tab and Shift+Tab move between the app's controls; Space or Enter
  activates them.
- **Screen readers.** The app describes its interface to VoiceOver on macOS, Narrator on
  Windows and Orca on Linux.
- **Command line.** `sait` prints plain text, without color codes or animation. `--json`
  gives the same results as data.

## Known barriers

- We still need feedback from people who use a screen reader or these reading settings
  every day. Automatic tests draw every page with every preset, but they cannot tell
  whether it reads well.
- The diagrams in the documents have no text description yet. In the app they appear as
  Mermaid source text.
- The app and the documents are in English only.
- The app cannot set word spacing on its own: extra letter spacing widens both the words
  and the gaps between them.

## Tell us about a barrier

Open an issue with the
[Accessibility or reading problem](https://github.com/RobS96/secure-ai-theory/issues/new?template=accessibility.md)
template. Say what was hard, and which settings or assistive technology you were using.
Every issue is read. This is a volunteer project with one maintainer, so an answer can
take time.

## If you contribute

- Show a new status with a symbol and a word, not only with a color.
- Keep `gui/src/layout_tests.rs` green: it draws every page of the app with every preset.
- Write short sentences and everyday words, and define a technical term the first time it
  appears. [CONTRIBUTING.md](../CONTRIBUTING.md) has the other rules.
