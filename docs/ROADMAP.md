# Roadmap

Plans, not promises. Each item becomes an issue before work starts.

## Next (0.2)

- **cargo-vet:** replace exemptions with audits, starting with the crates on the
  cryptographic path (`aws-lc-rs`, `aws-lc-sys`, `rustls`, `rustls-webpki`, `zeroize`).
- **More host checks:** screen lock and idle timeout, Bluetooth and AirDrop exposure,
  browser AI-extension inventory, local model file permissions.
- **Windows:** read the WindowsAI and Copilot policies directly, and Schannel's hybrid
  ML-KEM group state.
- **Linux:** system-wide crypto policy (Fedora/RHEL `update-crypto-policies`) and
  AppArmor/SELinux state.
- **Reports:** an OSCAL assessment-results export.
- **Exit codes:** decide whether `--strict` also fails when a check could not run, as
  distinct from one skipped on request. Until then, a CI gate reads `summary.skip` in the
  JSON report ([research refresh](research/2026-12-18-research-refresh.md#exit-status)).

## Later

- Reproducible builds, so readers can compare checksums with their own builds.
- Translations of the app's interface (the layer documents keep their English variants).
- A read-only companion for iOS/iPadOS and Android that reads managed configuration where
  the platform allows it.
- Native code signing for macOS and Windows if a sponsor provides the certificates
  ([ADR 0007](adr/0007-release-verification-without-paid-signing.md)).

## Not planned

- Changing settings from the tool ([ADR 0001](adr/0001-read-only-checker.md)).
- Telemetry of any kind.
