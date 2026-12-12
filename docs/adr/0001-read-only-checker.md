# 0001. The checker is read-only; configurations are separate files

- Status: accepted
- Date: 2026-12-11

## Context

A tool that both audits and changes security settings needs administrator rights, can
lock people out of their machines, and becomes a high-value target. Readers in regulated
environments usually cannot run third-party remediation at all, but can run a read-only
audit and apply settings through their own MDM or configuration management.

## Decision

`sait` and `sait-gui` never change a setting, never read a secret's value and never send
data anywhere except the URL given to `sait site`. Remediation is delivered as reference
files under `configs/`, each with a README that states what it does, what it breaks and
how to roll it back, for the reader's own tooling to apply.

## Consequences

- The tool can run as a normal user; checks that need more report SKIP with the reason.
- Readers must apply fixes themselves; every WARN and FAIL carries the fix text.
- Contributions that write to the system are out of scope (CONTRIBUTING.md, rule 1).
