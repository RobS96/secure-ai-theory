# Architecture decision records

Short records of decisions that shape the project, in the format of Michael Nygard's
ADRs: context, decision, consequences. A superseded record stays, marked as such.

| # | Decision | Status |
|---|---|---|
| [0001](0001-read-only-checker.md) | The checker is read-only; configurations are separate files | Accepted |
| [0002](0002-one-cryptographic-module.md) | One cryptographic module: AWS-LC through aws-lc-rs, with a FIPS build | Accepted |
| [0003](0003-minimal-dependencies.md) | Minimal dependencies: hand-written JSON and argument parsing | Accepted |
| [0004](0004-layer-locales.md) | Each layer is written in its own English variant, enforced in CI | Accepted |
| [0005](0005-desktop-app-egui.md) | The desktop app uses eframe/egui with the glow renderer and AccessKit | Accepted |
| [0006](0006-evidence-based-reading-settings.md) | Reading settings follow published evidence, not assumptions | Accepted |
| [0007](0007-release-verification-without-paid-signing.md) | Releases are verified by checksums and provenance, without paid code signing | Accepted |
| [0008](0008-layer-reasoning.md) | Each layer argues in its own way, stated per control and enforced in CI | Accepted |
