# Compliance and its limits

Secure AI Theory maps each of its 38 controls to the published frameworks that ask for
the same thing. The mappings help you answer "which of our obligations does this
cover?" They do not replace an assessment.

## What is mapped

| Framework | Origin | Used for |
|---|---|---|
| NIST SP 800-53 Rev. 5 (Release 5.2.0) | U.S. federal | Security and privacy controls; the HIGH baseline is the design target |
| NIST Cybersecurity Framework 2.0 | U.S. federal | Outcome categories |
| NIST AI Risk Management Framework 1.0 | U.S. federal | Govern, Map, Measure, Manage |
| OWASP Top 10 for LLM Applications | International, open community | LLM risks |
| OWASP Top 10 for Agentic Applications | International, open community | Agent risks |
| MITRE ATLAS | U.S. non-profit, used internationally | Adversary techniques against AI |
| ETSI EN 304 223 | European standard | Baseline security requirements for AI |
| CNSA 2.0, FIPS 203, 204 and 205, NIST IR 8547 | U.S. federal | Post-quantum algorithms and dates |
| Others (ISO/IEC 42001, RFCs, SLSA, CycloneDX) | Various | Named per control |

The full table is in [crosswalk.md](crosswalk.md), generated from `src/catalogue.rs`. The
same data is in `controls/catalogue.json` and, for compliance tools, in OSCAL 1.1.3 as
`controls/oscal-catalog.json`.

## Design targets, not certifications

The project aims at the requirements used for high-impact and national security systems:
the SP 800-53 HIGH baseline, CNSSI 1253 overlays, CNSA 2.0 and FIPS 140-3 validated
cryptography. Words such as "military grade" or "intelligence grade" are not
certifications, and this project does not claim them. Specifically:

- **No authorization.** Only an authorizing official can accept a system's risk, under
  the Risk Management Framework (and ICD 503 in the U.S. intelligence community).
  `sait` output can be evidence in that process. It is never the decision.
- **No validation claim.** `sait` uses AWS-LC. Its FIPS build uses a module that has been
  through FIPS 140-3 validation, but this project is not itself a validated module, and
  the default build is the non-FIPS one.
- **Partial automation.** 19 checks cover a subset of the controls. Governance, logging,
  incident response, supply chain and end of life are organizational; the catalogue says
  what to do, and you show that you do it.
- **No affiliation.** The project is independent. It is not affiliated with, or endorsed
  by, NIST, NSA, CISA, OWASP, MITRE, ETSI, Apple, Microsoft, Google, Cloudflare or any
  government.

## Using the catalogue in an assessment

1. Import `controls/oscal-catalog.json` into your compliance tool, or read
   `controls/catalogue.json`.
2. Run `sait check --json` (and `sait site --json` for public sites) on representative
   systems, and keep the reports with the date and platform they record.
3. For each control without an automated check, record the policy, procedure or
   configuration that meets it.
4. Use the framework mappings to reuse that evidence across your obligations.
