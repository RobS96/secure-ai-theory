# ATLAS release check behind catalogue 2026.12.31

- Date: 2026-12-31
- Scope:
  - every MITRE ATLAS ID the catalogue cites, against ATLAS v2026.12 (published
    2026-12-23);
  - the NIST drafts that the [2026-12-18 refresh](2026-12-18-research-refresh.md) is
    waiting for.
- Method: `ATLAS-2026.12.yaml`, the data file attached to the
  [v2026.12 release](https://github.com/mitre-atlas/atlas-data/releases/tag/v2026.12)
  (SHA-256 `bfb8d17d7f9759a56e72cb036815c3d9d167e30d7f49c1165ca8ef1580e7ffe8`), was compared
  with the 2026.11 file, technique by technique.

Treat every fact here as true on the date above, and check it again before you rely on it.

## What changed in the catalogue

All 13 IDs cited until now are still in the data, under the same names. Four controls gain
a technique:

| Control | Before | After | Why |
|---|---|---|---|
| SAI-C-05 Flaw remediation | none | AML.T0155 | "Exploitation for Defense Impairment" is new: flaws in software are used to weaken or switch off the defenses of an AI system. Installing the updates of AI clients, agents and model runtimes in time closes those flaws. |
| SAI-C-10 AI activity logging | none | AML.T0154 | "Tamper with AI Agent Monitoring" is new: the record of what an agent did is switched off or falsified. This control asks for logs that are protected from tampering. |
| SAI-O-01 Untrusted-content segregation | AML.T0051 | + AML.T0157 | "AI Agent Activation" was "LLM Prompt Injection: Triggered" (AML.T0051.002) until this release. It is a technique of its own now, so the parent ID no longer covers it. |
| SAI-O-13 Adversarial testing | AML.T0054, AML.T0051 | + AML.T0157 | The same move. ATLAS names "AI Red Team" (AML.M0035) as a mitigation for it. |

## What changed in ATLAS

- **Size:** 141 techniques (was 137), 99 sub-techniques (was 98) and 44 mitigations
  (unchanged).
- **Tactics:** "Defense Impairment" (AML.TA0016) is new. AML.TA0007 is now called
  "Stealth"; it was "Defense Evasion".
- **Rewritten, same name:** AML.T0051 "LLM Prompt Injection" and AML.T0054 "LLM
  Jailbreak". Both mappings were read again and still fit.
- **New, not mapped:**
  - AML.T0054.000 "Prompting" and AML.T0054.001 "Model Modification": the catalogue
    cites their parent, AML.T0054.
  - AML.T0156 "AI-Driven UI Automation": an attacker's own software uses a model to
    operate a device. No control in this catalogue addresses that.

## Drafts read on the same day

| Source | Status | Effect on the catalogue |
|---|---|---|
| [NIST COSIS](https://csrc.nist.gov/projects/cosis) | No update since 2026-12-14. NIST IR 8605 and 8605A are still initial public drafts; comments close 2027-02-12. | None |
| [NIST IR 8596](https://csrc.nist.gov/pubs/ir/8596/iprd) (Cyber AI Profile) | Still the initial preliminary draft of 2025-12-16 | None |
| [NIST SP 2400-102e2026 ipd](https://csrc.nist.gov/pubs/sp/2400-102/e2026/ipd) | Still the draft of 2026-11-09; comments closed 2026-12-18 | None. SAI-O-13 keeps citing AI 100-2 E2025. |
| NIST SP 800-53 Rev. 5 | [Release 5.2.0](https://csrc.nist.gov/projects/risk-management) (2025-08-27) is still the latest final release | None |

## Next review

- When ATLAS publishes a release after 2026.12.
- For everything else, the dates in the 2026-12-18 refresh still apply.
