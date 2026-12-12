# 0007. Releases are verified by checksums and provenance, without paid code signing

- Status: accepted
- Date: 2026-12-12

## Context

Apple notarization and Windows Authenticode certificates cost money every year, and the
project has no budget. Readers still need a way to know that a download is the one this
repository built.

## Decision

Each release carries SHA-256 and SHA-512 checksums, a Sigstore build-provenance
attestation produced by GitHub Actions (also attached as a bundle for offline checks),
CycloneDX SBOMs and a `BUILD-INFO.txt`. Releases are cut only from signed annotated tags on
`main`, by a publish job that runs no repository code, and are immutable. The macOS app
bundle is ad-hoc signed so that Gatekeeper offers "Open Anyway" rather than reporting it
damaged.

## Consequences

- Operating systems warn on first launch; [verify-downloads.md](../verify-downloads.md)
  tells readers to verify first and then how to open the app.
- Verification needs either the GitHub CLI or a careful checksum comparison.
- If a sponsor provides certificates later, signing can be added to the publish pipeline
  without changing the verification story.
