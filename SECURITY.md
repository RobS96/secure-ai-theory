# Security policy

## Supported versions

| Version | Supported |
|---|---|
| Latest release | Yes |
| `main` | Yes (fixes land here first) |
| Older releases | No: please upgrade |

## Reporting a vulnerability

Please report vulnerabilities **privately**, through GitHub's
[private vulnerability reporting](https://github.com/RobS96/secure-ai-theory/security/advisories/new).
Do not open a public issue, pull request or discussion about an unfixed vulnerability.

Include what you can of: the affected component (`sait`, `sait-gui`, a configuration
file, a workflow, a document), the version or commit, steps to reproduce, and the impact
you expect.

| Step | Target |
|---|---|
| Acknowledge the report | 3 working days |
| First assessment (accepted, needs information, or out of scope) | 10 working days |
| Fix or published mitigation for an accepted high or critical issue | 30 days |

We will credit you in the advisory unless you ask us not to. This is a volunteer project
with no bug bounty.

## Scope

In scope:

- **The checker and the app.** For example: a check that reports PASS when the setting is
  off; `sait` or `sait-gui` reading a secret value, writing a setting, or sending data
  anywhere other than the URL given to `sait site`; memory-safety or parsing bugs reachable
  from files the app opens or the responses `sait site` reads.
- **The reference configurations.** A setting that weakens security compared with the
  platform default, or that does something other than its README says.
- **The build and release pipeline.** Anything that could let someone other than the
  maintainers change a release, its checksums, its provenance or its bill of materials.

Out of scope:

- The documented trade-off of a configuration (for example, a setting that disables a
  feature on purpose).
- Findings in third-party dependencies with no demonstrated effect on this project: report
  them upstream. `cargo deny` and Dependabot track published advisories.
- The fact that release binaries are not signed with a paid Apple Developer ID or Windows
  Authenticode certificate. [docs/verify-downloads.md](docs/verify-downloads.md) explains
  how to verify them instead.

## Safe harbor

We will not pursue or support legal action against research done in good faith that
follows this policy: test only against systems you own or are authorized to test, avoid
privacy violations and service disruption, and give us reasonable time to fix an issue
before you disclose it.

## How the project protects itself

- No `unsafe` code in the project's own crates (`#![forbid(unsafe_code)]`).
- Cryptography from AWS-LC through `aws-lc-rs`, pinned to exact versions; no OpenSSL,
  `ring` or `native-tls` (banned in `deny.toml`).
- `cargo deny` advisory, license, ban and source checks, `cargo vet` (audits imported from
  seven organizations' published sets; every other crate is a named exemption, the
  baseline to audit down), and dependency review, on every pull request; Dependabot
  updates with a seven-day cool-down.
- No network for the build: CI compiles and tests the code without one on Linux and macOS,
  and the Linux and macOS downloads are built that way. A dependency's build script that
  tries to fetch something or to send something away fails (`.github/offline.sh`).
- GitHub Actions pinned to full commit SHAs, least-privilege tokens, and `zizmor` workflow
  analysis; OpenSSF Scorecard published.
- Signed commits and tags; branch protection on `main`; immutable releases with
  SHA-256/SHA-512 checksums, Sigstore build-provenance attestations and CycloneDX SBOMs.
