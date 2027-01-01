# Threat model

This page covers threats to **this project**: the `sait` checker, the `sait-gui` app, the
reference configurations, and how releases are built and delivered. Threats to the AI
systems the project helps secure are in the layer guides, mainly
[LLM and agent security](overlay/llm-agent-security.md) and
[bot protection](overlay/bot-protection.md).

Method: data-flow diagram, then STRIDE per element, then each threat's mitigation and
the residual risk. Reviewed 2026-12-18 against version 0.1.0.

## Assets

| Asset | Why it matters |
|---|---|
| The reader's computer and its secrets | `sait` runs with the reader's rights on machines that hold API keys, agent configs and SSH keys |
| The truth of a result | A false PASS hides a weakness; a false FAIL wastes effort and erodes trust |
| The release archives | A tampered binary would run with the reader's rights |
| The reference configurations | A weakened setting would spread to every device that applies it |
| The reader's attention and reading needs | The app must stay usable for readers with dyslexia, low vision or attention differences |

## Data flow

```mermaid
flowchart LR
    reader(["Reader"]) -->|commands, settings| app["sait / sait-gui"]
    app -->|fixed programs, minimal env| os["OS tools"]
    os -->|text output| app
    app -->|read, size-limited| cfg["local config files"]
    app -->|3 HTTPS GETs| web(["web server named by the reader"])
    web -->|headers, bodies| app
    text(["text or file supplied by the reader"]) --> app
    app -->|report, JSON, exports| reader
    gh(["GitHub Actions"]) -->|signed, attested archives| rel["release"]
    rel -->|download| reader
```

## Threats and mitigations

| # | STRIDE | Threat | Mitigation | Residual risk |
|---|---|---|---|---|
| T1 | Information disclosure | `sait` reads or prints a secret (API key, token) | Checks receive environment variable **names** only; files are checked for existence and permissions, not read for values; child processes get a minimal environment | A future check could regress; review rule in CONTRIBUTING.md, tests cover the context |
| T2 | Elevation / tampering | A check changes system state | Checks only run fixed, read-only invocations; no shell; nothing is written outside the app's own settings and export folder | Depends on OS tools behaving as documented |
| T3 | Tampering | Hostile tool output or HTTP response exploits a parser | No `unsafe` code; size limits (512 KiB per HTTP body, 16 MiB for `scan-text`, 16 KiB settings file); timeouts on every probe and request; libFuzzer targets for the text, HTTP, URL and JSON parsers run on every change | Bugs in dependencies (tracked by cargo-deny, cargo-vet and Dependabot) |
| T4 | Spoofing (of a result) | Control or bidirectional characters in tool output or a web response make a report display something false | `report::sanitize` escapes C0/C1 controls, bidi controls, invisible formatting and tag characters in every report (text, JSON, SARIF) and in the app; SARIF messages also double `{` and `}` so no text reads as a placeholder | Terminal-specific rendering quirks |
| T5 | Repudiation / integrity of a result | A sandbox or missing privilege makes a check misread state | Indeterminate states are SKIP with a reason, never PASS or FAIL; macOS checks cross-check managed profiles | A misconfigured OS tool that reports wrongly |
| T6 | Information disclosure | `sait site` leaks data about the reader | Three GET requests to the URL given, each with at most four HTTPS redirects; no cookies, credentials or bodies | The target, and any host it redirects to, learns the reader's IP address and that a scan ran |
| T7 | Tampering (network) | A TLS-intercepting proxy changes what the TLS checks see | Certificates verified against the OS trust store; the limitation is documented in `usage.md` | Readers behind inspection see the proxy's TLS, not the origin's |
| T8 | Tampering (supply chain) | A malicious or compromised dependency | Exact pins for cryptography; `cargo deny` advisories, bans (no second crypto stack), licenses and sources; `cargo vet` (imported audits, every other crate a named exemption); dependency review; Dependabot with a 7-day cool-down; CI and the Linux and macOS downloads are compiled without a network | A compromise in a version already accepted |
| T9 | Tampering (CI) | A workflow is abused to alter a release | Actions pinned to commit SHAs; read-only default token; write permissions only in the publish job, which runs no repository code; `zizmor` audits; caches never used on tag runs | Compromise of GitHub itself |
| T10 | Spoofing (release) | Someone publishes a fake build | Signed annotated tags verified by the publish job; immutable releases; Sigstore build provenance tied to this repository's workflow; SHA-256/512 checksums | Readers who skip verification; unsigned (no paid certificate) binaries trigger OS warnings, which readers may learn to click through |
| T11 | Tampering (content) | A reference configuration is weakened by a contribution | Every file has a README with its source; CI validates syntax with the real tools; review required; CODEOWNERS | A subtle semantic change that still parses |
| T12 | Denial of service | Huge inputs or slow servers hang the tool | Size limits, probe timeouts (10 s), one `--timeout` deadline per web request (TLS handshake included), bounded redirects (4) | None significant |
| T13 | Information disclosure | Hidden instructions in text the reader pastes into an AI tool | `scan-text` finds and decodes tag characters, bidi controls, zero-width runs; `--strip` removes them | New encodings not yet covered |
| T14 | Accessibility harm | A setting makes the app unusable for a reader (motion, contrast, color-only status) | Reduced-motion option; status always shown by symbol and word as well as color; a high-contrast theme; headless layout tests for every page with every preset | Needs feedback from readers with lived experience |

## Out of scope

- A computer that is already compromised: `sait` reads what the operating system reports,
  and a rootkit can lie to it.
- Certification: a PASS is evidence for a control, not an assessment (see
  [compliance and its limits](compliance/README.md)).
- The security of third-party services named in guides (Cloudflare, Apple, Microsoft,
  Google): the guides describe their documented settings only.

## Review

The threat model is reviewed with each minor release and whenever a check gains a new
data source, a new network request or a new kind of input.
