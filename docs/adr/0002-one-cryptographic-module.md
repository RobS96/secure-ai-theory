# 0002. One cryptographic module: AWS-LC through aws-lc-rs, with a FIPS build

- Status: accepted
- Date: 2026-12-11

## Context

The underlay asks for ML-KEM (FIPS 203), ML-DSA (FIPS 204), AES-256 and SHA-384/512, and
for a validated module where policy requires one. Two cryptographic stacks in one binary
double the attack surface and the validation question. AWS-LC provides ML-KEM and ML-DSA,
has FIPS 140-3 validated versions, and backs rustls through `aws-lc-rs`.

## Decision

All cryptography comes from AWS-LC through `aws-lc-rs`, pinned to an exact version, and
TLS uses rustls on that provider with the operating system's trust store
(`rustls-platform-verifier`). `ring`, `openssl` and `native-tls` are banned in
`deny.toml`. A `fips` feature builds against `aws-lc-fips-sys`.

## Consequences

- `sait self-test` exercises the same module that the binary uses for TLS.
- Building the FIPS variant needs CMake and Go; CI builds it on every change.
- A FIPS build is only "validated" on the operating environments in the module's
  certificate; the documentation says so.
- Exact pins mean every AWS-LC update is a deliberate change (Dependabot, 7-day cool-down).
