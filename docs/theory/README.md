# The Secure AI theory

The project starts from a short note that names three layers:

| Layer | English variant | Domain in the note |
|---|---|---|
| Secure AI (core) | American (International) English | Standard Internet, state government |
| Overlay | Oxford English | Bots protection, etc. |
| Underlay | Cambridge English | Mathematical algorithms, etc. |

This page explains how the repository reads that note. Each layer gets three things:
a **domain** of security work, a **language** its documents are written in, and the
**standards** it draws on most.

## The layers

```mermaid
flowchart TB
    subgraph O["Overlay · en-GB-oxendict · the edges"]
        O1["Bot management and verified bots"]
        O2["AI crawler and content-use preferences"]
        O3["Prompt-injection and agent guardrails"]
    end
    subgraph C["Secure AI core · en-US · the system"]
        C1["Governance, inventory, risk"]
        C2["Identity, credentials, human oversight"]
        C3["Platform: encryption, firewall, updates, integrity"]
    end
    subgraph U["Underlay · en-GB · the mathematics"]
        U1["Post-quantum key exchange: ML-KEM"]
        U2["Signatures and hashes: ML-DSA, SHA-384/512"]
        U3["Validated modules, randomness, provenance"]
    end
    O --> C --> U
```

### Secure AI core: the system itself

The core is the AI system and the platform it runs on: who owns it, what it may do,
which credentials it holds, and whether the computer underneath is encrypted, patched
and intact. "Standard Internet, state government" points to the U.S. public-sector
baseline. The core therefore maps first to NIST (SP 800-53 Rev. 5, the Cybersecurity
Framework 2.0 and the AI Risk Management Framework), and its documents use American
English.

### Overlay: the edges

The overlay is where people, bots and AI agents meet the system: web crawlers, scrapers,
AI assistants that browse, documents that carry instructions, and agents that call
tools. "Bots protection" names the oldest part of that work. The overlay therefore covers
bot management, published preferences for AI crawlers, and the defenses against prompt
injection and excessive agency. Its documents use Oxford spelling (-ize, with British
vocabulary), the house style of many international organizations, which suits the
international sources this layer draws on: OWASP, MITRE ATLAS, ETSI and the IETF.

### Underlay: the mathematics

The underlay is everything the other two layers trust without seeing: key exchange,
signatures, hashes, random numbers, and the proofs that a downloaded file is the one
that was built. "Mathematical algorithms" points here. The underlay therefore covers the
move to post-quantum cryptography (FIPS 203 and 204, CNSA 2.0), validated cryptographic
modules and provenance. Its documents use Cambridge (British) spelling.

## Why the languages matter

The languages are part of the design, not decoration. They make each layer's documents
recognizable at a glance. They are also enforced: `tools/locale_lint.py` checks every
Markdown file and every control statement against its layer's variant, in CI. A document
under `docs/overlay/` that spells "analyze" fails the build, as does a core control that
spells `colour`.

## From theory to practice

| What the theory says | Where it becomes concrete |
|---|---|
| Three layers | `Layer` in `src/model.rs`; every control and check carries one |
| What each layer must do | 38 controls in `src/catalogue.rs`, exported to `controls/catalogue.json` and OSCAL |
| How to check it | `sait check`, `sait site`, `sait scan-text`, `sait self-test`, and the desktop app |
| How to configure it | `configs/` for macOS, iOS and iPadOS, Windows, Linux, Android, web edges and AI agents |
| Which standards say the same | `docs/compliance/crosswalk.md` |

## What the theory does not claim

The mappings show where a control meets a published requirement. They do not certify a
system, and they do not make one "military grade". Phrases such as CNSA 2.0, FIPS 140-3
or the SP 800-53 HIGH baseline are design targets the project aims at. Only an
authorizing official, using the evidence of a real assessment, can accept a system's
risk. See [Compliance and its limits](../compliance/README.md).
