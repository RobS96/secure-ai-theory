# Research refresh behind catalogue 2026.12.18

- Date: 2026-12-18
- Scope:
  - what changed since the [2026-12-11 brief](2026-12-11-research-brief.md) in the
    standards the catalogue maps to;
  - the exit-status conventions `sait` follows.
- Method:
  - Primary sources only: the standards body's own page, data release or legal text.
  - Where only secondary sources could be reached, the entry says so.
  - Every MITRE ATLAS ID was looked up in the release data file, not on a web page.

Treat every fact here as true on the date above, and check it again before you rely on it.

## What changed in the catalogue

Version 2026.12.18 changes the MITRE ATLAS mappings of four controls and nothing else.

| Control | Before | After | Why |
|---|---|---|---|
| SAI-O-11 | AML.T0056 | AML.T0085.003 | ATLAS 2026.10 moved "Extract LLM System Prompt" (AML.T0056) to "Data from AI Services: System Instructions" (AML.T0085.003). AML.T0056 is no longer in the data. |
| SAI-O-09 | AML.T0070, AML.T0020 | + AML.T0080.000 | "AI Agent Context Poisoning: Memory" is the ATLAS technique for the agent memory this control protects. |
| SAI-C-07 | none | AML.T0083 | "Credentials from AI Agent Configuration" is the attack this control prevents (keys kept in agent configuration files). |
| SAI-C-12 | AML.T0010, AML.T0020 | + AML.T0110 | "AI Agent Tool Poisoning" covers tampered tool definitions, MCP servers and agent skills, which this control obtains only from vetted sources. |

Two related fixes come with this version:

- **ATLAS release pinned.** The catalogue now names the ATLAS release it was checked
  against (`ATLAS_RELEASE`, 2026.11), and the crosswalk header shows it.
  - A new test fails if a control cites an ATLAS ID that is not on the list checked
    against that release.
  - It also fails if the list keeps an ID that no control cites any more.
- **OSCAL date fixed.** The OSCAL `last-modified` date is now derived from the catalogue
  version. It had been fixed at 2026-12-11.

**How the IDs were checked.** Each ID was looked up in `ATLAS-2026.11.yaml`, the data
file attached to the [v2026.11 release](https://github.com/mitre-atlas/atlas-data/releases/tag/v2026.11)
(published 2026-11-27; SHA-256
`e35c866d6a8758643a81c0bb78b83516d96d60eb4f0a7044379ea9e4d500d3ce`).

- The renumbering is recorded in the project's
  [CHANGELOG](https://github.com/mitre-atlas/atlas-data/blob/main/CHANGELOG.md), under
  2026.10.
- The old single-file `dist/ATLAS.yaml` is marked deprecated and is no longer updated.
  Read the release asset instead.

## Standards status on 2026-12-18

| Source | Status | Effect on the catalogue |
|---|---|---|
| [MITRE ATLAS](https://github.com/mitre-atlas/atlas-data/releases) | v2026.11 (2026-11-27): 137 techniques, 98 sub-techniques, 44 mitigations | The four mapping changes above |
| [OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/top-10-for-llm-applications-2026/) | Published by the OWASP GenAI Security Project. LLM01 Prompt Injection, LLM02 Sensitive Information Disclosure, LLM03 Excessive Agency, LLM04 Supply Chain, LLM05 Data and Model Poisoning, LLM06 Unbounded Consumption, LLM07 Misinformation, LLM08 Hidden Context Exposure, LLM09 Vector and Embedding Weaknesses, LLM10 Improper Output Handling | None. Every `LLMxx:2026` mapping was re-read against this list and still fits. The numbering differs from 2025, so never mix the two editions. |
| [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/) | ASI01 to ASI10, unchanged since the 2026-12-11 brief | None |
| [NIST COSIS](https://csrc.nist.gov/projects/cosis) | Renamed from COSAiS on 2026-10-20, and the series now says "SI" (super intelligence) where it said "AI". [NIST IR 8605 ipd](https://csrc.nist.gov/pubs/ir/8605/ipd) (methodology) and NIST IR 8605A ipd (predictive systems) were published 2026-12-11; comments close 2027-02-12. NIST plans volumes on generative and agentic systems, and on secure development, in 2027. | None while these are drafts. When 8605A is final, map the core and overlay controls to its SP 800-53 tailoring. |
| [NIST IR 8596](https://csrc.nist.gov/pubs/ir/8596/iprd) (Cyber AI Profile) | Still the initial preliminary draft of 2025-12-16; no public draft yet | None |
| [NIST SP 2400-102e2026 ipd](https://csrc.nist.gov/pubs/sp/2400-102/e2026/ipd) | The adversarial machine learning taxonomy, renumbered from AI 100-2. Draft published 2026-11-09; comments closed 2026-12-18. It "builds on" AI 100-2 and adds agentic systems. | SAI-O-13 keeps citing the final AI 100-2 E2025 until this edition is final |
| NIST SP 800-53 Rev. 5 | [Release 5.2.0](https://csrc.nist.gov/projects/risk-management) (2025-08-27) is still the latest final release | None |
| [ETSI EN 304 223 V2.1.1](https://www.etsi.org/deliver/etsi_en/304200_304299/304223/02.01.01_60/en_304223v020101p.pdf) | Published 2025-12 and announced by ETSI on 2026-01-14 | None. The catalogue already cites V2.1.1 (13 principles). |
| ISO/IEC 27090:2026 | Reported as published 2026-10-14 (guidance on AI security threats; not certifiable). iso.org refused automated access, so this comes from secondary sources only. | None yet. Read the standard before mapping to it. |
| EU AI Act | Amended by [Regulation (EU) 2026/1744](https://eur-lex.europa.eu/eli/reg/2026/1744/oj/eng) (the Digital Omnibus on AI), in force 2026-07-27. Stand-alone (Annex III) high-risk obligations now apply from 2027-12-02, and those for AI in products under Annex I from 2028-08-02. | None. SAI-C-02 cites the classification rules (Art. 6 and Annex III), not the dates. |

## Exit status

`sait` exits 0 when nothing failed. It exits 1 on a FAIL, on a WARN under `--strict`, or
when `scan-text` finds hidden text. It exits 2 on a usage or input error.

### What the conventions say

| Source | Convention |
|---|---|
| ISO C and POSIX, via the [GNU C Library manual](https://sourceware.org/glibc/manual/latest/html_node/Exit-Status.html) | 0 is success and `EXIT_FAILURE` (1 on POSIX) is failure. "Programs that perform comparison use a different convention: they use status 1 to indicate a mismatch, and status 2 to indicate an inability to compare." Never use `errno` as the status, because it can exceed 255. |
| [Bash manual](https://www.gnu.org/software/bash/manual/html_node/Exit-Status.html) | 126 means found but not executable and 127 means not found. "When a command terminates on a fatal signal whose number is N, Bash uses the value 128+N as the exit status." |
| [sysexits(3)](https://man.freebsd.org/cgi/man.cgi?query=sysexits&sektion=3) (FreeBSD) | Codes 64 to 78: "This interface has been deprecated and is retained only for compatibility. Its use is discouraged." |
| [Command Line Interface Guidelines](https://clig.dev/) | "Return zero exit code on success, non-zero on failure", and "Map the non-zero exit codes to the most important failure modes". Machine-readable output goes to stdout and errors go to stderr. |
| Scanners and linters | [Ruff](https://docs.astral.sh/ruff/linter/): 1 for violations, 2 for invalid configuration or options or an internal error ("mirrors that of tools like ESLint, Prettier, and RuboCop"). [ShellCheck](https://github.com/koalaman/shellcheck/blob/master/shellcheck.1.md): 1 for issues, 2 when some files could not be processed, 3 and 4 for bad syntax or options. [Semgrep](https://semgrep.dev/docs/cli-reference): 1 for findings only with `--error`, 2 and above for failures. |

### How `sait` measures up

- **It follows the common convention.** 0, 1 and 2 mean what they mean for `grep`, `diff`,
  Ruff and ESLint, so a CI step can treat 1 as "findings" and 2 as "the run itself went
  wrong".
- **It stays clear of reserved codes.** It uses nothing above 2, so it never collides with
  the shell's 126, 127 and 128+N or with the deprecated `sysexits` range. Every exit
  path passes 0, 1 or 2, and a value that does not fit in a byte would become 2.
- **A panic exits with 101, and this is not documented.** That is Rust's status for a
  panic in `main` with the default unwinding strategy. It was measured on this date with
  rustc 1.100.1: 101 with unwinding, 134 (128 + SIGABRT) with `panic = "abort"`.
  - The release profile does not set `abort`.
  - Recommendation: document 101 as "internal error, please report it".
- **`check --skip` accepts IDs that do not exist.** `--skip SAIT-UND-3` (a typo for
  `SAIT-UND-03`) is silently ignored.
  - Ruff and ShellCheck both treat a bad option value as a usage error.
  - Recommendation: reject an unknown check ID with exit 2, before 0.1.0 fixes the contract.
- **An unreachable site exits 0, even with `--strict`.** This is deliberate: a network
  failure is a SKIP, and SKIP is not a finding.
  - For a CI gate this fails open: the job passes without the site having been checked.
  - ShellCheck exits 2 when it could not process a file.
  - **Open decision:** before 1.0, either make `--strict` fail when a check could not be
    run (as distinct from one skipped on request), or document that a CI gate must read
    `summary` in the JSON report.
- **SARIF output does not change the exit code.** GitHub code scanning reads the SARIF
  file, not the status.
  - GitHub shows a result only if it has at least one location, and accepts at most
    25,000 results per run
    ([SARIF support](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning)).
  - `sait` stays far below that limit.

## Next review

- When NIST IR 8605A or SP 2400-102e2026 is final, or IR 8596 reaches a public draft.
- When ATLAS publishes a release after 2026.11: check every cited ID in the new data
  file, then update `ATLAS_RELEASE` and the test's list together.
- At the latest by 2027-06-18. The platform facts in the 2026-12-11 brief keep their
  own six-month cycle.
