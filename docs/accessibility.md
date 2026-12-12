# Reading and accessibility

The desktop app is built to be readable by people with dyslexia, low vision, attention
differences, visual stress and other learning differences, and usable with a keyboard or
a screen reader. This page explains each setting and the evidence behind it.

Open **Reading settings** in the app. Changes apply at once and are saved on your
computer, never sent anywhere.

## Presets

| Preset | Text size | Letter spacing | Line spacing | Paragraph spacing | Background | Longest line | Also |
|---|---|---|---|---|---|---|---|
| Standard | 100% | none | 1.3 | 0.8 | White | 95 characters | |
| Dyslexia-friendly | 120% | 0.12 | 1.5 | 2.0 | Cream | 65 characters | Reading ruler, plain language, no animation |
| Low vision | 175% | 0.05 | 1.5 | 1.5 | High contrast | 60 characters | No animation |
| Focus (attention) | 110% | none | 1.45 | 1.5 | Soft grey | 70 characters | One result at a time, plain language, no animation |
| Calm (visual stress) | 110% | 0.05 | 1.5 | 1.5 | Soft blue | 75 characters | No animation |

Spacing values are multiples of the font size. Change any setting after choosing a preset
and your combination is kept as "Custom".

## The settings

- **Typeface.** Atkinson Hyperlegible is the default. The Braille Institute designed it
  so that letters that are easy to confuse (I, l and 1; O and 0; b, d, p and q) look
  different. OpenDyslexic is offered because some readers prefer it. The app's own
  typeface (Ubuntu-derived) is the third choice.
- **Text size.** 80% to 250%. Ctrl or Cmd with + and − also works, and is remembered.
- **Letter, line and paragraph spacing.** The Dyslexia-friendly preset uses the values in
  WCAG 2.2 success criterion 1.4.12. The app cannot set word spacing separately; extra
  letter spacing widens words and the gaps between them together.
- **Background.** White, cream, soft blue, soft peach, soft green, soft grey, dark and high
  contrast. Tinted backgrounds reduce glare for many readers.
- **Longest line.** 40 to 120 characters. Shorter lines are easier to track from one line
  to the next. WCAG 1.4.8 recommends no more than 80.
- **Reading ruler.** A tinted band follows the pointer across the page to help you keep
  your place.
- **Focus mode.** Shows one result at a time, worst first, with Previous and Next, so
  nothing else competes for attention.
- **Plain language.** Each result starts with an everyday question ("Is the disk
  encrypted?") and why it matters, statuses use words such as "Needs fixing" instead of
  "FAIL", and framework codes are hidden. The Learn page also has a glossary.
- **Reduce motion.** Turns off animations, including the progress spinner.

## Status is never color alone

Every result has a symbol, a word and a color: ✔ PASS, ℹ INFO, ? SKIP, ⚠ WARN and
✖ FAIL. The colors come from the Okabe–Ito palette, which stays distinct for the common
kinds of color blindness, and they are adjusted for dark backgrounds.

## Keyboard and screen readers

- Tab and Shift+Tab move between controls; Space or Enter activates them.
- The app exposes its interface through AccessKit, which VoiceOver (macOS), Narrator
  (Windows) and Orca (Linux) can read.
- Below a window width of about 720 points (for example with very large text), the side
  navigation becomes a menu at the top so the page keeps its room.

## The evidence

| Source | What it supports |
|---|---|
| W3C, WCAG 2.2, success criteria 1.4.1, 1.4.8 and 1.4.12 | Status not by color alone; line length and color choice; the spacing values |
| British Dyslexia Association, Dyslexia Style Guide | Sans-serif type, larger text, generous spacing, cream or pastel backgrounds, short left-aligned lines |
| Zorzi and others, *PNAS* 109 (2012) | Extra letter spacing improved reading speed and accuracy for children with dyslexia |
| Wery and Diliberto, *Annals of Dyslexia* 67 (2017) | OpenDyslexic did not improve reading rate or accuracy, so it is a preference, not a treatment |
| Kuster and others, *Annals of Dyslexia* 68 (2018) | The same result for the Dyslexie typeface |
| Braille Institute, Atkinson Hyperlegible | Letterforms designed to be told apart |
| Okabe and Ito, *Color Universal Design* (2008) | A palette that color-blind readers can distinguish |

## Fonts and licenses

Atkinson Hyperlegible and OpenDyslexic are under the SIL Open Font License 1.1. Both are
distributed unmodified; OpenDyslexic's name is a Reserved Font Name. Their license texts
and source details are in `gui/assets/fonts/`.
