# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/). The control catalogue has its own calendar
version (`catalogue.rs`, currently `2027.01.02`).

## [Unreleased]

### Added

- Each layer now reasons in its own way, and every control says why it holds and what would
  show that it does not. The underlay argues deductively, from premises. The overlay argues
  inductively, from observed attacks with their sources. The core argues abductively, from
  signs to the explanation that fits them best. `docs/adr/0008-layer-reasoning.md` has the
  reasons.
- `sait controls --arguments --layer <layer>` prints a layer's arguments. They are also in
  `docs/<layer>/arguments.md`, in the app, and in both catalogue files: new fields
  `reasoning` and `argument` in the JSON, and a new part `argument` for each control in the
  OSCAL catalog.
- A linter, `tools/reasoning_lint.py`, checks in CI that the wording fits the layer's way of
  reasoning.
- An accessibility statement, where GitHub looks for it: what helps today, the known
  barriers and how to report one (`.github/ACCESSIBILITY.md`).

### Changed

- The text reports of `sait check` and `sait site`, and the app, say under each layer's
  heading what a PASS there supports. The JSON report, the SARIF output and the exit codes
  are unchanged.

### Fixed

- SAI-U-02 and SAI-U-10 cited RFC 8446 for TLS 1.3. RFC 9846 has replaced it since July
  2026, and the catalogue (now version `2027.01.02`) cites that.

## [0.1.4] - 2027-01-02

### Added

- Control SAI-O-14, "Agent network egress": agents, their tools and local model servers
  connect only where a task needs them to, and something outside the agent enforces it.
  The catalogue is now version `2027.01.01` and has 39 controls.
- Check SAIT-OVL-03. It reports whether Codex gives its commands network access and, on
  Linux, whether the limits below are in force and whether Ollama's service may connect
  out.
- Network limits for AI agents on Linux, with a guide (`configs/agents/egress.md`): an
  nftables rule for the account that agents run under, a Squid proxy that passes HTTPS only
  to the hosts on a list, and a systemd drop-in that keeps Ollama off the network. CI
  installs them on Ubuntu 24.04 and 26.04 and tries to get past them.

### Changed

- The Claude Code files in `configs/agents/` set `failIfUnavailable`: where the command
  sandbox cannot start, Claude Code now stops. It went on without the sandbox before. This
  affects native Windows, Linux without `bubblewrap` and `socat`, and Ubuntu 24.04 and later
  until AppArmor allows `bubblewrap`.
- `claude-code/managed-settings.json` lets sandboxed commands reach only the hosts in
  `allowedDomains`. Replace the placeholder before you deploy it. The switches that would
  loosen the sandbox are held off.
- The MITRE ATLAS mappings are checked against release 2026.12 (was 2026.11). Every
  technique cited until now is still there. Four controls gain one: SAI-C-05
  (AML.T0155), SAI-C-10 (AML.T0154), SAI-O-01 and SAI-O-13 (AML.T0157). The reasons are in
  `docs/research/2026-12-31-atlas-release-check.md`.

### Fixed

- `sait site` and the desktop app gave the first address of a site the whole time limit. Where
  that address never answers, on a network with broken IPv6 for example, the working IPv4
  address was never tried and every web check was skipped. The addresses now share the limit,
  and IPv6 and IPv4 take turns.
- `docs/verify-downloads.md` said that `sait.exe` still works when Microsoft Defender's rule
  against unknown programs blocks the desktop app. The rule can block both.

### Security

- The desktop app on Linux uses `zbus` 5.19.3 (was 5.19.2), which fixes RUSTSEC-2026-0752: a
  service on the D-Bus message bus could stop answering until it was restarted. Nothing could
  be read or changed through it. The command line tool and the apps for macOS and Windows do
  not contain `zbus`.
- The macOS programs are compiled without a network, as the Linux ones already were: once the
  locked crates are downloaded, a dependency's build script can neither fetch anything nor
  send anything away. Windows has nothing comparable for a build, so its programs are still
  compiled with one.

## [0.1.3] - 2026-12-31

### Changed

- The Linux programs are compiled in an Ubuntu 22.04 container, because GitHub is retiring
  its Ubuntu 22.04 machines. They still need glibc 2.35 or later, which every build now
  checks, and `BUILD-INFO.txt` names the container.
- `docs/verify-downloads.md` (`VERIFY.md` in the archives) says what to do when Microsoft
  Defender blocks the desktop app.

### Fixed

- `sait.exe` and `sait-gui.exe` did not start on a PC without the Visual C++ runtime
  (`VCRUNTIME140.dll`). It is now built in.

### Security

- The desktop app on Linux uses `zbus` 5.19.2 (was 5.19.0) and `zvariant` 5.15.2 (was 5.15.1)
  for RUSTSEC-2026-0724, RUSTSEC-2026-0740 and RUSTSEC-2026-0741. Another program in the same
  desktop session could cut the app off from the accessibility bus, make it use a lot of
  memory or crash it. The `sait` command and the macOS and Windows builds contain neither.

## [0.1.2] - 2026-12-27

### Fixed

- `sait check` on macOS 12 reported stealth mode as off when it was on, because it only
  recognized the wording of later releases.
- The macOS README said the OpenSSH client file works as it is; it needs OpenSSH 9.9 or
  later.
- `sait site` refused an IPv6 address without a port (`https://[2001:db8::1]/`) and an
  upper-case `HTTPS://`, also in a redirect.
- `sait site` judged an interim response (103 Early Hints) as the page itself and reported
  its security headers as missing. It also looked at the first Content-Security-Policy
  only.
- `sait scan-text` called text clean that hid soft hyphens, left-to-right or right-to-left
  marks, or other invisible characters it did not know. It now knows every character that
  Unicode 17.0 lists as invisible, and reports show them as codes.
- `sait scan-text --strip` removed the joiners that Sinhala, Bengali, Marathi, Persian and
  Mongolian need, and an arrow emoji's, so the text was drawn wrongly afterwards.
- The documentation said that `sait site` contacts only the address you give it. It also
  follows HTTPS redirects, up to four per request, which can lead to another host.
- `sait check` (SAIT-CORE-01) did not see the encryption under a btrfs root file system, as
  Fedora and openSUSE set it up, and reported WARN. When `lsblk` does not know the root
  device, as can happen in a container, it now reports SKIP rather than FAIL.
- `sait check` (SAIT-CORE-06) failed on files that only the user's private group can write
  to, which is how Ubuntu creates them, and warned about files in a folder that nobody else
  can open.
- The desktop app's "Verify a download" page compared a file with the first checksum in a
  pasted list only, so it reported a good download as "does NOT match" when the whole of
  SHA256SUMS was pasted.
- The catalogue listed the CNSA 2.0 self-test (SAIT-UND-04) as evidence for SAI-U-09,
  randomness, which it does not test. The catalogue is now version `2026.12.25`.

### Security

- `sait check` (SAIT-CORE-06) passed an agent's configuration file when other accounts could
  write to its folder, and so put another file in its place. It now checks every folder from
  the home directory down.

## [0.1.1] - 2026-12-19

### Added

- A platform fact check dated 2026-12-18 (`docs/research/2026-12-18-platform-fact-check.md`):
  the Apple, Windows and post-quantum facts re-checked against their sources.
- The high-tier Apple Intelligence declarations for iOS and macOS also turn off Mail
  summaries and smart replies, Notes transcription summaries and Safari summaries.
- The iOS and macOS READMEs list the keys Apple added in 27.0 and say why the declarations
  leave them out.
- The Windows README lists the updates that add hybrid ML-KEM key exchange to Schannel and
  the two ways to turn it on.
- The post-quantum guide names the specification behind each hybrid (RFC 10024, RFC 10042,
  RFC 9954), the status of FN-DSA and HQC-KEM, and the US federal deadlines in Executive
  Orders 14306 and 14412 and OMB memorandum M-26-15.
- `GOVERNANCE.md` (roles, how changes are accepted, releases and versions, and what users
  can rely on if the project stops) and `SUPPORT.md` (where to ask, what is supported,
  what to expect). The README gains a "Status and support" section, and the issue chooser
  links to `SUPPORT.md`.

### Changed

- `configs/agents/codex/config.toml` sets `approvals_reviewer = "user"`, so Codex asks you
  rather than its automated reviewer.
- On Windows, `sait check` (SAIT-UND-03) reports the legacy FIPS policy as INFO when it is
  off (it was WARN): Microsoft no longer recommends it, and it turns off post-quantum TLS
  in Schannel. When the policy is on, the PASS carries that note.

### Fixed

- The macOS high-tier declaration set `AllowVisualIntelligenceSummary`, which Apple's schema
  says is not available on macOS.
- The post-quantum guide gave the 2024 draft of NIST IR 8547, which deprecated only 112-bit
  algorithms in 2030. The final report deprecates every quantum-vulnerable public-key
  algorithm after 2030.
- The Apple READMEs said the external-AI restriction keys apply only up to 26.3; Apple
  deprecated them in 26.4 but did not remove them. The macOS README and guide now say that
  the declarations need a supervised Mac.
- The Windows README, guide and `.reg` comments now say that the Click to Do and Settings
  agent policies apply only to Windows Insider Preview builds, and that Microsoft no longer
  recommends the legacy FIPS policy, which turns off Schannel's X25519 and ML-KEM groups.
- On Windows, `sait check` (SAIT-UND-05) told every build 26100 or later that Schannel
  supports hybrid ML-KEM. It now reads the update revision and the edition, and WARNs when
  the update that adds the groups is missing.

### Security

- `sait check` (SAIT-OVL-02) reported PASS for coding-agent settings that approve requests
  without a person: Claude Code's `defaultMode = "auto"` and Codex's automated reviewer
  (`approvals_reviewer = "auto_review"` or `"guardian_subagent"`). It now WARNs on them,
  and reports INFO when `~/.codex/config.toml` leaves `approvals_reviewer` unset, because
  eligible OpenAI sessions then use the automated reviewer.

## [0.1.0] - 2026-12-18

### Added

- The three-layer model (core, overlay, underlay) with 38 controls mapped to NIST
  SP 800-53 Rev. 5, CSF 2.0, the AI RMF, CNSSI 1253, OWASP (LLM and Agentic Top 10s),
  MITRE ATLAS, ETSI EN 304 223, FIPS 203/204/140-3, CNSA 2.0 and NIST IR 8547; exported
  as JSON, OSCAL and a Markdown crosswalk.
- `sait`, a read-only checker: `check` (13 host checks on macOS, Windows and Linux),
  `site` (6 web-edge checks, including hybrid ML-KEM key exchange), `scan-text`
  (invisible-character and hidden-tag detection), `self-test` (ML-KEM-1024, ML-DSA-87,
  AES-256-GCM, SHA-384/512 known-answer tests) and `controls`.
- `sait-gui`, a desktop app for macOS, Windows and Linux with every CLI function, the
  catalogue, all reference configurations and guides, download verification, and reading
  settings for dyslexia, low vision and attention differences.
- Reference configurations for macOS, iOS and iPadOS, Windows, Linux, Android, web edges
  and AI coding agents.
- Documentation: the theory, the three layers, operating-system guides, compliance,
  architecture, threat model, decision records and accessibility evidence, with each
  layer written in its own English variant and checked in CI.
- CI on macOS, Windows and Linux; signed, immutable releases with SHA-256/SHA-512
  checksums, Sigstore build provenance and CycloneDX bills of materials.
- Report formats: `check`, `site` and `scan-text` print text, JSON (`--json`) or SARIF
  2.1.0 (`--sarif`, for GitHub code scanning and other SARIF readers). Text from a website,
  an OS tool or a file name is escaped in all three, so control and bidirectional
  characters cannot change how a report displays.
- A documented exit-code contract: 0 nothing failed; 1 a FAIL, a WARN with `--strict`, or
  hidden text found; 2 a usage or input error, including an unknown check ID given to
  `--skip`; 101 an internal error. A SKIP never changes the exit code.
- `scan-text` judges zero-width non-joiners and variation selectors by the visible text
  around them, so a run of invisible characters cannot hide its own members, and its
  `--strip` output always scans clean.
- `site` bounds each request, TLS handshake included, by one `--timeout` deadline. It
  percent-encodes request targets and follows redirects as a browser resolves them.
- Testing: end-to-end tests of the `sait` binary; CI checks the OSCAL export against
  NIST's OSCAL 1.1.3 schema and the SARIF output against the OASIS schema; libFuzzer
  targets for the text, HTTP, URL and JSON parsers, fuzzed on every change; and line
  coverage measured in CI with a 70% floor.
- Supply chain: `cargo vet` in CI, with audits imported from seven published audit sets
  and the remaining crates listed as exemptions in `supply-chain/config.toml`.
- Research: the 2026-12-11 brief and the 2026-12-18 refresh, in `docs/research/`.
  Catalogue 2026.12.18 maps to MITRE ATLAS release 2026.11.
