# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/). The control catalogue has its own calendar
version (`catalogue.rs`, currently `2026.12.11`).

## [Unreleased]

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
