# Usage, building and releases

## Install

Download the archive for your platform from the
[releases page](https://github.com/RobS96/secure-ai-theory/releases) and
[verify it](verify-downloads.md) before you run anything from it.

| Archive | Contains |
|---|---|
| `secure-ai-theory-<version>-macos-universal.zip` | `Secure AI Theory.app` (the desktop app) and `sait`, for Intel and Apple silicon |
| `secure-ai-theory-<version>-windows-x86_64.zip` | `sait-gui.exe` and `sait.exe` |
| `secure-ai-theory-<version>-linux-x86_64.tar.gz` | `sait-gui` and `sait` (glibc 2.35 or later: Ubuntu 22.04+, Debian 12+) |

Every archive also holds the README, licenses, `BUILD-INFO.txt` and the CycloneDX SBOMs.

## The command-line tool

### `sait check`

Audits this computer. Run it as your normal user; a few checks report SKIP without
administrator rights and say so.

```sh
sait check                          # all layers, human-readable
sait check --layer core             # one layer: core, overlay or underlay
sait check --skip SAIT-UND-03       # leave a check out (repeatable)
sait check --json > posture.json    # machine-readable, for a SIEM or a ticket
sait check --sarif > posture.sarif  # SARIF 2.1.0, for code-scanning tools
sait check --strict                 # exit 1 on WARN as well as FAIL (for CI gates)
```

Each finding has a status, the evidence seen, the controls it supports, and, for WARN and
FAIL, the fix. On macOS, run it from Terminal rather than from a sandboxed environment:
sandboxes hide FileVault and firewall state, and the check reports SKIP rather than guess.

### `sait site`

Audits a public web property with three GET requests (no cookies, no credentials): the
page, `/robots.txt` and `/.well-known/security.txt`. Each follows up to four HTTPS
redirects, to another host too.

```sh
sait site https://example.org
sait site https://example.org --cnsa         # expect the CNSA 2.0 group too
sait site https://example.org --timeout 20 --json
```

It reports AI-crawler and content-use preferences, `security.txt` (including its expiry),
browser security headers, the edge in front of the site, TLS 1.3, and whether the server
chose a hybrid post-quantum key exchange (X25519MLKEM768). A network failure is a SKIP,
not a FAIL. `--timeout` (default 15 seconds) bounds each request as a whole, from connecting
to the last byte, so a server that sends slowly cannot hold the audit open; name resolution
uses your system's resolver and its own timeout. If the site has several addresses, they
share that time, IPv6 and IPv4 in turn, so one address that never answers does not hide a
working one. A TLS-inspecting proxy between you and the site (common on corporate networks)
changes what the TLS checks see: run it from an uninspected network for the site's real
answer.

### `sait scan-text`

Finds characters people cannot see: Unicode tag characters (which can carry hidden
instructions to an AI model), bidirectional controls, zero-width characters, long
variation-selector runs, and every other character that Unicode 17.0 lists as invisible. It
decodes hidden tag text so you can read it. Invisible characters that the writing needs are
left alone, such as a direction mark in Hebrew, a joiner in Sinhala, or the ones inside a
family emoji.

```sh
sait scan-text prompt.txt
cat page.html | sait scan-text -
sait scan-text --strip prompt.txt > clean.txt    # write the text without them
sait scan-text --sarif prompt.txt > hidden.sarif # SARIF, with file, line and column
```

Input must be UTF-8 and at most 16 MiB.

### `sait self-test`

Known-answer and round-trip tests of ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384 and
SHA-512 in the binary's AWS-LC module. A build with the `fips` feature reports the FIPS
module.

### `sait controls`

```sh
sait controls                     # readable list
sait controls --layer overlay
sait controls --json              # = controls/catalogue.json
sait controls --oscal             # = controls/oscal-catalog.json (OSCAL 1.1 catalogue)
sait controls --markdown          # = docs/compliance/crosswalk.md
sait controls --arguments --layer overlay   # = docs/overlay/arguments.md
```

`--arguments` prints why each control of one layer holds and what would show that it does
not. The underlay names premises, the overlay observed attacks with their sources, and the
core the signs to look for on a system ([why they differ](theory/README.md#how-each-layer-reasons)).
In `check` and `site`, the line under each layer's heading says what a PASS there supports.

### Exit codes, JSON and SARIF

| Code | Meaning |
|---|---|
| 0 | Nothing failed |
| 1 | A FAIL was found (or a WARN with `--strict`, or hidden text with `scan-text`) |
| 2 | Usage or input error, including an unknown check ID given to `--skip` |
| 101 | Internal error: `sait` panicked. This is a bug; please report it. |

A check that could not run (for example, a setting hidden by a sandbox, or a site that
could not be reached) is a SKIP. A SKIP does not change the exit code, even with
`--strict`. A CI gate that must not pass without checking should read the JSON report:
`summary.skip` for `check`, and the `skipped` field that `site` writes when it cannot
reach the URL. Codes 126, 127 and 128 plus a signal number come from the shell, not from
`sait`.

JSON reports carry `tool`, `version`, `report_format` (currently 1), `command`,
`generated` (RFC 3339, UTC), `platform`, `target`, a `summary` line and `findings`. In
every report (text, JSON and SARIF), text taken from the system, a website or a file name
is escaped (a right-to-left override becomes `\u{202e}`), so control and bidirectional
characters cannot change how a report displays in a terminal, a ticket or a dashboard.

`--sarif` (on `check`, `site` and `scan-text`) writes [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/sarif-v2.1.0-errata01-os-complete.html),
the format code-scanning tools read; CI checks it against the official schema, and the
exit codes do not change. Messages write `{` and `}` as `{{` and `}}`, as the standard
requires, so that no text reads as a placeholder. WARN and FAIL become results of kind
`fail` (level `warning` and `error`), PASS `pass`, INFO `informational` and SKIP `open`
("could not tell"). Results from `scan-text` point at the file, line and column
(`columnKind` is `unicodeCodePoints`, as the human report counts). A computer or a website
has no file, so results from `check` and `site` carry no location. GitHub code scanning
displays only results that have one, so use `scan-text` reports there (it also takes at
most 25,000 results per run).

## The desktop app

Start **Secure AI Theory** (macOS), `sait-gui.exe` (Windows) or `sait-gui` (Linux). The
pages are:

| Page | What it does |
|---|---|
| Start here | What the project is, and where to begin |
| Reading settings | Presets, font, size, spacing, background, line length, ruler, plain language, reduced motion |
| Check this computer | `sait check`, with focus mode (one result at a time) |
| Check a website | `sait site` |
| Check text for hidden characters | Paste or drop text; see and remove hidden characters; copy the cleaned text |
| Cryptography self-test | `sait self-test` |
| Recommended settings | Every reference configuration, by platform: read, copy, save a copy, export all |
| Controls | The 39 controls, searchable and filtered by layer |
| Learn | The theory, the layer and platform guides, accessibility and compliance notes |
| Verify a download | SHA-256 and SHA-512 of a dropped file, compared with a published value |

Settings are saved to:

- macOS: `~/Library/Application Support/Secure AI Theory/settings.conf`
- Windows: `%APPDATA%\Secure AI Theory\settings.conf`
- Linux: `$XDG_CONFIG_HOME/secure-ai-theory/settings.conf` (default `~/.config/secure-ai-theory/`)

The file is plain `key = value` text; a damaged value is clamped to its allowed range.
Exports go to `Documents/Secure AI Theory/` (or your home folder if there is no Documents
folder).

## Build from source

You need Rust 1.95 or later (1.88 for the library and CLI alone).

```sh
cargo build --release --locked --workspace
```

**Linux** also needs the windowing headers for the app:

```sh
sudo apt-get install libx11-dev libxkbcommon-dev libxkbcommon-x11-dev libgl1-mesa-dev pkg-config   # Debian, Ubuntu
sudo dnf install libX11-devel libxkbcommon-devel libxkbcommon-x11-devel mesa-libGL-devel            # Fedora
```

**FIPS 140-3 module:** build with `--features fips` to link AWS-LC's FIPS-validated module
instead of the default one. That needs CMake, Go and a C compiler. FIPS mode only counts
as validated on the operating environments listed in the module's certificate.

```sh
cargo build --release --locked -p secure-ai-theory --features fips
```

## How a release is made

1. The version in `Cargo.toml` and `gui/Cargo.toml` is bumped together, and
   `CHANGELOG.md` gets a `## [x.y.z] - YYYY-MM-DD` heading.
2. A signed, annotated tag `vx.y.z` is pushed for a commit already on `main`.
3. CI builds on macOS, Windows and Linux, generates SBOMs in a separate job, packages,
   checks that the binaries report the tag's version, and runs them on older and newer
   systems than they were built on.
4. The publish job, which runs no code from the repository, checks that the tag is signed
   and on `main`, merges the checksums, attests the archives with Sigstore build
   provenance, and publishes the release from a draft once every file is attached.
   Releases are immutable.
