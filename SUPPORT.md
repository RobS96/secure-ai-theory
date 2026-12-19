# Getting help

## Where to look first

- [docs/usage.md](docs/usage.md) for every `sait` command, its options and its exit codes.
- The guide for your system in [docs/os/](docs/os/), and the README in each
  [configs/](configs/) folder for what a reference configuration sets and why.
- [docs/verify-downloads.md](docs/verify-downloads.md) if a download does not verify.

## Where to ask

| You want to | Use |
|---|---|
| Report a check, the app or a configuration that does not work as documented | An issue from the **Bug report** template. Include `sait --version`, your operating system and version, and the output (for example `sait check --json`), with anything private removed. |
| Propose or correct a control, a mapping or a reference configuration | An issue from the **Control, mapping or configuration change** template, with the primary source. |
| Report an accessibility problem in the app | An issue from the **Accessibility or reading problem** template. |
| Report a security vulnerability | Never an issue. Use private reporting, as [SECURITY.md](SECURITY.md) explains. |
| Report a conduct problem | Private reporting, as the [code of conduct](CODE_OF_CONDUCT.md) explains. |

## What is supported

| Version | Supported |
|---|---|
| Latest release | Yes |
| `main` | Yes (fixes land here first) |
| Older releases | No: please upgrade |

Release builds are made for macOS (one universal binary for Intel and Apple silicon),
Windows on x86-64 and Linux on x86-64 with glibc 2.35 or later. CI builds and tests
`main` on all three.

## What to expect

This is a volunteer project with one maintainer, no paid support and no service-level
agreement. Every issue is read, but an answer can take time. Security reports have the
response targets in [SECURITY.md](SECURITY.md). [GOVERNANCE.md](GOVERNANCE.md) explains
how decisions are made.
