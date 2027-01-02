# Secure AI Theory

[![CI](https://github.com/RobS96/secure-ai-theory/actions/workflows/ci.yml/badge.svg)](https://github.com/RobS96/secure-ai-theory/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/RobS96/secure-ai-theory/badge)](https://scorecard.dev/viewer/?uri=github.com/RobS96/secure-ai-theory)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18365/badge)](https://www.bestpractices.dev/projects/18365)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

A three-layer model for securing AI systems, turned into something you can run: a
read-only checker (`sait`), a desktop app with reading settings for dyslexia and other
learning differences (`sait-gui`), 39 controls mapped to the major frameworks, and
reference configurations for macOS, iOS and iPadOS, Windows, Linux, Android, web edges
and AI coding agents.

> **Scope.** This is an independent project. It is not affiliated with, endorsed by or
> certified by any government, standards body or vendor named here. Framework names are
> design targets, not claims of compliance. See [DISCLAIMER.md](DISCLAIMER.md).

## The model

The theory names three layers, each with its own domain, its own English variant, its own
way of reasoning and its own main sources ([full explanation](docs/theory/README.md)).

```mermaid
flowchart TB
    subgraph O["Overlay · Oxford English · the edges"]
        O1["Bot management, verified bots"]
        O2["AI crawler and content-use preferences"]
        O3["Prompt-injection and agent guardrails"]
    end
    subgraph C["Secure AI core · American English · the system"]
        C1["Governance, inventory, risk"]
        C2["Identity, credentials, human oversight"]
        C3["Platform: encryption, firewall, updates, integrity"]
    end
    subgraph U["Underlay · Cambridge English · the mathematics"]
        U1["Post-quantum key exchange: ML-KEM"]
        U2["Signatures and hashes: ML-DSA, SHA-384/512"]
        U3["Validated modules, randomness, provenance"]
    end
    O --> C --> U
```

| Layer | Controls | Reasons | Draws mainly on |
|---|---|---|---|
| Core | `SAI-C-01` … `SAI-C-14` | Abductively: from signs to the best explanation | NIST SP 800-53 Rev. 5, CSF 2.0, AI RMF, CNSSI 1253 |
| Overlay | `SAI-O-01` … `SAI-O-14` | Inductively: from observed attacks to the next ones | OWASP Top 10 for LLM and Agentic Applications, MITRE ATLAS, ETSI EN 304 223, IETF AI preferences |
| Underlay | `SAI-U-01` … `SAI-U-11` | Deductively: from premises to what must follow | FIPS 203/204/140-3, CNSA 2.0, NIST IR 8547, SLSA |

Every control says why it holds and what would show that it does not:
[core](docs/core/arguments.md) · [overlay](docs/overlay/arguments.md) ·
[underlay](docs/underlay/arguments.md).

The full catalogue is in [`controls/catalogue.json`](controls/catalogue.json), as an
[OSCAL catalogue](controls/oscal-catalog.json), and as a readable
[crosswalk](docs/compliance/crosswalk.md).

## What is in the repository

```mermaid
flowchart LR
    subgraph Repo["secure-ai-theory"]
        LIB["secure_ai_theory library<br/>catalogue · checks · site · textscan · selftest · report"]
        CLI["sait (CLI)"]
        GUI["sait-gui (desktop app)"]
        CFG["configs/<br/>per-platform reference files"]
        DOCS["docs/<br/>theory · layers · OS guides · compliance"]
        CTRL["controls/<br/>JSON · OSCAL"]
    end
    LIB --> CLI
    LIB --> GUI
    CFG -->|embedded| GUI
    DOCS -->|embedded| GUI
    LIB -->|generates| CTRL
```

| Path | Contents |
|---|---|
| [`src/`](src) | The library and the `sait` command-line tool |
| [`gui/`](gui) | The `sait-gui` desktop app (eframe/egui, AccessKit screen-reader support) |
| [`configs/`](configs) | Reference configurations, one folder per platform, each with its own README |
| [`controls/`](controls) | The generated control catalogue (JSON and OSCAL) |
| [`docs/`](docs) | The theory, the three layers, operating-system guides, compliance, architecture, threat model and decisions |
| [`tools/`](tools) | The linters that keep each layer in its English variant and its way of reasoning |

## Quick start

### Download the desktop app

Each [release](https://github.com/RobS96/secure-ai-theory/releases) has the app and the
command-line tool for macOS (universal), Windows (x86-64) and Linux (x86-64), with
SHA-256 and SHA-512 checksums, a Sigstore build-provenance attestation and CycloneDX bills
of materials. **Verify before you run it:** [Verify your download](docs/verify-downloads.md).

### Build from source

You need Rust 1.95 or later (the command-line tool alone needs 1.88).

```sh
git clone https://github.com/RobS96/secure-ai-theory.git
cd secure-ai-theory
cargo build --release --locked --workspace  # builds sait and sait-gui
./target/release/sait check               # audit this computer
./target/release/sait-gui                 # open the desktop app
```

On Linux the app needs the X11/Wayland development headers; see [docs/usage.md](docs/usage.md).

### Use the checker

```sh
sait check                              # host: core, overlay and underlay checks
sait check --layer underlay --json      # one layer, machine-readable
sait site https://example.org           # AI-crawler preferences, headers, TLS 1.3, hybrid ML-KEM
sait site https://example.org --cnsa    # also expect the CNSA 2.0 group (ML-KEM-1024 + P-384)
sait scan-text suspicious-prompt.txt    # hidden Unicode tags, bidi controls, zero-width runs
sait scan-text --sarif prompt.txt       # SARIF 2.1.0 with file, line and column
sait self-test                          # ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384/512
sait controls --markdown                # the control catalogue and crosswalk
```

Exit codes: `0` nothing failed, `1` a FAIL (or a WARN with `--strict`, or hidden text
found), `2` a usage or input error, `101` an internal error (a bug: please report it).
Every result is PASS, INFO, SKIP, WARN or FAIL, and SKIP always says why (for example, a
check that needs administrator rights); a SKIP never changes the exit code. All of this is
in [docs/usage.md](docs/usage.md#exit-codes-json-and-sarif).

`sait` is read-only. It never changes a setting, never reads a secret value (it reports
only that a variable or file exists, and its permissions), and sends nothing anywhere
except the three requests `sait site` makes to the address you give it, and to where that
site redirects them.

## What it checks

| ID | Layer | Check | macOS | Windows | Linux |
|---|---|---|:-:|:-:|:-:|
| `SAIT-CORE-01` | Core | Full-disk encryption | ✔ | ✔ | ✔ |
| `SAIT-CORE-02` | Core | Host firewall | ✔ | ✔ | ✔ |
| `SAIT-CORE-03` | Core | Automatic security updates | ✔ | ✔ | ✔ |
| `SAIT-CORE-04` | Core | Platform integrity (secure boot, code integrity) | ✔ | ✔ | ✔ |
| `SAIT-CORE-05` | Core | AI provider credentials not exported in the environment | ✔ | ✔ | ✔ |
| `SAIT-CORE-06` | Core | AI agent and MCP configuration files are private | ✔ | ✔ | ✔ |
| `SAIT-OVL-01` | Overlay | Local model servers bound to loopback only | ✔ | ✔ | ✔ |
| `SAIT-OVL-02` | Overlay | AI agents keep human approval and sandboxing | ✔ | ✔ | ✔ |
| `SAIT-OVL-03` | Overlay | Agents and model servers have no open network access | ✔ | ✔ | ✔ |
| `SAIT-UND-01` | Underlay | OpenSSL on PATH supports ML-KEM | ✔ | ✔ | ✔ |
| `SAIT-UND-02` | Underlay | SSH client offers hybrid post-quantum key exchange | ✔ | ✔ | ✔ |
| `SAIT-UND-03` | Underlay | Validated cryptographic module / FIPS mode | ✔ | ✔ | ✔ |
| `SAIT-UND-04` | Underlay | CNSA 2.0 algorithms self-test | ✔ | ✔ | ✔ |
| `SAIT-UND-05` | Underlay | Operating-system TLS stack offers hybrid ML-KEM | ✔ | ✔ | ✔ |

`sait site` adds six web-edge checks (`SAIT-SITE-OVL-01` … `-04`, `SAIT-SITE-UND-01`,
`-02`). iOS, iPadOS and Android cannot run a local checker without an MDM; their
configurations are in `configs/` and can be read in the app.

## The desktop app

`sait-gui` does everything the command-line tool does, shows the 39 controls, and lets
you read, copy and export every reference configuration and guide. Its reading settings
follow WCAG 2.2 (success criteria 1.4.8 and 1.4.12) and the British Dyslexia Association
style guide:

- presets for **dyslexia**, **low vision**, **focus** (one result at a time), **calm** and standard reading;
- font choice (Atkinson Hyperlegible, OpenDyslexic or the built-in font), text size, letter, line and paragraph spacing, and line length;
- tinted backgrounds, a high-contrast theme and a reading ruler;
- plain-language explanations of every result and term;
- reduced motion, and status shown by symbol and word as well as color (Okabe–Ito palette);
- screen-reader support through AccessKit, and settings that persist between sessions.

The evidence behind each setting is in [docs/accessibility.md](docs/accessibility.md).

## Reference configurations

| Platform | Files |
|---|---|
| macOS | Configuration profile, declarative-management (DDM) Apple Intelligence settings |
| iOS and iPadOS | Configuration profile, DDM intelligence, external-intelligence and Siri settings (supervised devices) |
| Windows | Registry policy files (Windows AI, Recall, Copilot, firewall, LSA protection, legacy TLS off), optional FIPS mode |
| Linux | OpenSSL hybrid post-quantum groups (default and CNSA 2.0), SSH client and server, sysctl, local model server sandboxing, network limits for AI agents (nftables and Squid) |
| Android | Android Management API policy |
| Web edge | `robots.txt` with AI content-use preferences, `security.txt`, nginx, Caddy, Cloudflare guidance |
| AI agents | Claude Code user and managed settings, Codex configuration, network limits, MCP security guidance |

Each folder's README says what every setting does, what it breaks, and how to roll it
back. CI validates every file (`plutil`, JSON and TOML parsers, `sshd -t`, `nginx -t`) and
tries to get past the network limits for agents.

## Documentation

| Topic | Document |
|---|---|
| The theory | [docs/theory/README.md](docs/theory/README.md) |
| Core, overlay and underlay layers | [core](docs/core/README.md) · [overlay](docs/overlay/README.md) · [underlay](docs/underlay/README.md) |
| Why each control holds | [core](docs/core/arguments.md) · [overlay](docs/overlay/arguments.md) · [underlay](docs/underlay/arguments.md) |
| Bot protection; LLM and agent security | [bot protection](docs/overlay/bot-protection.md) · [LLM and agents](docs/overlay/llm-agent-security.md) |
| Post-quantum cryptography; the mathematics | [post-quantum](docs/underlay/post-quantum.md) · [mathematics](docs/underlay/mathematics.md) |
| Operating-system guides | [macOS](docs/os/macos.md) · [iOS/iPadOS](docs/os/ios-ipados.md) · [Windows](docs/os/windows.md) · [Linux](docs/os/linux.md) · [Android](docs/os/android.md) |
| Architecture and diagrams | [docs/architecture.md](docs/architecture.md) |
| Threat model | [docs/threat-model.md](docs/threat-model.md) |
| Compliance and its limits | [docs/compliance/README.md](docs/compliance/README.md) · [crosswalk](docs/compliance/crosswalk.md) |
| Usage, building and releases | [docs/usage.md](docs/usage.md) · [verify a download](docs/verify-downloads.md) |
| Accessibility | [what helps, known barriers, how to report one](.github/ACCESSIBILITY.md) · [every reading setting and its evidence](docs/accessibility.md) |
| Design decisions | [docs/adr/](docs/adr) |
| Research behind the 2026.12 catalogue | [2026-12-11 brief](docs/research/2026-12-11-research-brief.md) · [2026-12-18 refresh](docs/research/2026-12-18-research-refresh.md) · [2026-12-18 platform fact check](docs/research/2026-12-18-platform-fact-check.md) · [2026-12-31 ATLAS check](docs/research/2026-12-31-atlas-release-check.md) · [2027-01-01 agent network egress](docs/research/2027-01-01-agent-network-egress.md) · [2027-01-02 argument sources](docs/research/2027-01-02-argument-sources.md) |
| Roadmap | [docs/ROADMAP.md](docs/ROADMAP.md) |
| Governance and support | [GOVERNANCE.md](GOVERNANCE.md) · [SUPPORT.md](SUPPORT.md) |

## Status and support

The project has not reached 1.0. The catalogue, the checks and the app are ready to use,
but a minor release may still change the JSON report, SARIF output or exit codes; the
[CHANGELOG](CHANGELOG.md) says when one does. One maintainer reviews changes and publishes
releases: [GOVERNANCE.md](GOVERNANCE.md) explains how decisions are made, and
[SUPPORT.md](SUPPORT.md) says where to ask for help and which versions are supported.

## Security

Report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/RobS96/secure-ai-theory/security/advisories/new),
not in public issues. See [SECURITY.md](SECURITY.md) for scope and response times.

The project holds itself to its own underlay: pinned dependencies with `cargo deny`
license and advisory checks and `cargo vet` audits, actions pinned to full commit SHAs, signed commits and tags,
immutable releases with build provenance, and no `unsafe` code in the project's own
crates.

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md), including the
layer rules (each has its own English variant and its own way of reasoning) and the
[code of conduct](CODE_OF_CONDUCT.md).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT), at your option. The bundled fonts are under the SIL Open Font
License 1.1; see [NOTICE](NOTICE).

Unless you explicitly state otherwise, any contribution intentionally submitted for
inclusion in this project by you, as defined in the Apache-2.0 license, shall be dual
licensed as above, without any additional terms or conditions.

## Citing

If you use the catalogue or the model in research, please cite it using
[CITATION.cff](CITATION.cff).
