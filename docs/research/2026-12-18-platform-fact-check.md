# Platform fact check, 2026-12-18

- Date: 2026-12-18 (sources read on that date; one Microsoft page was last updated on
  2026-12-17).
- Scope: the Apple, Windows and post-quantum facts in the
  [2026-12-11 brief](2026-12-11-research-brief.md) and in the files that rely on them.
  This check came early because macOS 27 and iOS 27 have shipped and Microsoft has
  changed its post-quantum TLS and FIPS guidance.
- Not re-checked here: Android, Cloudflare, the coding-agent settings other than approval,
  and the build-machine handshake tests. Their facts keep the dates in the 2026-12-11
  brief.
- Method:
  - Apple: every key in `configs/macos/ddm` and `configs/ios/ddm` was looked up in the
    schema files themselves (the `release` branch of `apple/device-management`), not on
    a web page.
  - Microsoft, NIST and the IETF: the publisher's own page.
  - Each source and the date it was read are listed at the end.

Treat every fact here as true on the date above, and check it again before you rely on it.

## Corrections

| Where | What it said | What the source says |
|---|---|---|
| `configs/macos/ddm/intelligence.settings.high.json` | Set `AllowVisualIntelligenceSummary` | Not available on macOS (`introduced: n/a`). Removed from the macOS file; the iOS file keeps it. |
| `configs/macos/README.md`, `configs/ios/README.md` | The external-AI restriction keys apply on macOS 15.2 and iOS 18.2 "to 26.3" | Deprecated in 26.4, not removed: they still apply on 26.4 and later, until Apple removes them. |
| The 2026-12-11 brief | The declarations need supervision "on iOS and iPadOS" | `supervised` is the only allowed enrollment type for `intelligence.settings`, `external-intelligence.settings` and `siri.settings` on every platform, macOS included. The macOS README and guide now say so. |
| `configs/windows/README.md`, `secure-ai-windows.reg`, `docs/os/windows.md` | `DisableSettingsAgent` applies to Enterprise and Education; "Microsoft marks some of them as preview" | `DisableClickToDo` and `DisableSettingsAgent` both apply only to Windows Insider Preview builds. The agent connector policies are Insider-only too, and the page gives no registry value for them. |
| `configs/windows/README.md`, `docs/os/windows.md` | Hybrid ML-KEM in Schannel became available "in 2026"; the repository did not say how to turn it on | Microsoft names the first update for each version (table below). The groups are off by default and work with TLS 1.3 only. |
| `secure-ai-windows-fips-optional.reg`, `docs/os/windows.md` | Microsoft recommends the FIPS algorithm policy "only where it is required" | "The legacy FIPS mode setting is no longer recommended nor required to operate with FIPS approval." With it on, Schannel cannot use X25519 or any ML-KEM group. |
| `docs/underlay/post-quantum.md` | 2030: "112-bit quantum-vulnerable algorithms deprecated" (NIST IR 8547) | That was the 2024 draft. The final IR 8547 (October 2026) deprecates every quantum-vulnerable public-key algorithm after 2030, whatever its key size, and disallows them after 2035. |
| `sait check`, SAIT-UND-05 on Windows | Every build 26100 or later "supports hybrid ML-KEM groups" | Only from the updates in the table below. `sait` now reads the update revision and the edition, and WARNs when the update is missing. |
| `sait check`, SAIT-UND-03 on Windows | WARN when the legacy FIPS policy is off | INFO: Microsoft no longer recommends the switch, and it turns off post-quantum TLS. PASS when it is on, with that note. |

## Additions

- **Apple, 26.4 keys.** Both high-tier `intelligence.settings` declarations now also turn
  off Mail summaries and smart replies (`Apps.Mail`), Notes transcription summaries
  (`Apps.Notes.AllowTranscriptionSummary`) and Safari summaries (`Apps.Safari`).
  - These keys have no OS version of their own, so they inherit the declaration's 26.4.
  - The Notes keys are unavailable only on visionOS.
- **Windows updates that add hybrid ML-KEM to Schannel**, from Microsoft's FAQ:

  | Windows | First update | Build |
  |---|---|---|
  | Windows 11 24H2 and 25H2 | KB5089573 | 26100.8524 and 26200.8524 |
  | Windows 11 26H1 | KB5095091 | 28000.2340 |
  | Windows Server 2025 | KB5099536 (2026-07-14) | 26100.33158 |

  Windows Server 2025 and Windows 11 24H2 are both build 26100, but their update
  revisions no longer match, so read the edition as well as the build. Turn the groups on
  with `Enable-TlsEccCurve` or the ECC Curve Order policy, not both: Group Policy
  overrides the cmdlet.
- **Windows CNG** has offered ML-KEM and ML-DSA since the November 11, 2025 update
  (KB5068861), after an October 2025 preview.
- **Post-quantum specifications.**
  - The hybrids now have RFC numbers: RFC 10024 (TLS 1.3 hybrid groups, Proposed
    Standard, August 2026) and RFC 10042 (SSH, August 2026).
  - RFC 9954 (Informational, July 2026) describes the design of hybrid key exchange in
    TLS 1.3 that RFC 10024 follows.
  - Pure ML-KEM for TLS (draft-ietf-tls-mlkem) is still an Internet-Draft.
- **Algorithms on the way.** NIST is writing FIPS standards for FN-DSA (from FALCON) and
  HQC-KEM, which it chose in March 2025 (NIST IR 8545). Neither was final on this date.
- **US federal deadlines.** Agencies are to support TLS 1.3 by January 2, 2030 (Executive
  Order 14306). High value assets and high-impact systems are to use post-quantum key
  establishment by December 31, 2030, and post-quantum signatures by December 31, 2031
  (Executive Order 14412 and OMB memorandum M-26-15). NSM-10's 2035 goal for national
  security systems is unchanged.

## AI coding agents: who approves

Both agents gained a way to approve requests without a person. `sait` treated neither as
a finding before this check.

| Agent | Setting | What the schema says | `sait` (SAIT-OVL-02) |
|---|---|---|---|
| Claude Code | `permissions.defaultMode = "auto"` | "auto-approves tool calls with background safety checks that verify actions align with your request" | WARN when the user file sets it. Project and local files cannot set it (since v2.1.257). |
| Codex | `approvals_reviewer` | Routes escalated approval requests to `user`, or to `auto_review`, "a carefully prompted subagent". "Eligible OpenAI sessions default to `auto_review`." `guardian_subagent` is a legacy name for it. | WARN for `auto_review` or `guardian_subagent`; INFO when the setting is missing; PASS for `user`. `configs/agents/codex/config.toml` now sets `user`. |

Sources: the Claude Code settings schema
([json.schemastore.org/claude-code-settings.json](https://json.schemastore.org/claude-code-settings.json))
and the Codex configuration schema
([`codex-rs/core/config.schema.json`](https://github.com/openai/codex/blob/main/codex-rs/core/config.schema.json)),
both read on 2026-12-18.

## Keys documented but not set

Apple's schema adds these after 26.4. The declarations here keep to keys that every 26.4
device knows, because Apple does not say whether a device on an earlier release ignores
a key it does not know or rejects the whole declaration. The iOS and macOS READMEs list
them, to send in separate declarations to devices on the release shown.

| Key | Where | iOS | macOS | Note |
|---|---|---|---|---|
| `AllowVisualIntelligence` | `intelligence.settings` | 27.0 | 27.0 | Replaces `AllowVisualIntelligenceSummary`, which is deprecated in iOS 27.0 |
| `Apps.Calendar.AllowNaturalLanguageEditing` | `intelligence.settings` | 27.0 | 27.0 | Calendar and Reminders |
| `AllowSiriAI` | `siri.settings` | 27.0 | 27.0 | |
| `ForceReduceSensitiveContent` | `siri.settings` | 27.0 | 27.0 | |
| `AllowAutomaticNotes`, `AllowLiveRewind` | `siri.settings` | 27.3 | not available | Apple Watch features that Apple says are in beta releases only |
| `allowSiriAI` | Restrictions profile | 27.0 | not available | Deprecated in the release that adds it. Not limited to supervised devices, so an unsupervised iPhone applies it. |

## Re-checked, unchanged

- Apple still lists every Apple Intelligence key in `com.apple.applicationaccess` and
  `allowAssistantWhileLocked` as deprecated in 26.4, and none of them as removed.
- `AllowWhileLocked` in `siri.settings` is still iOS-only, so `configs/ios/ddm` is the
  only place it is set.
- The WindowsAI policy CSP page is still the 2026-10-23 version.
  - `AllowRecallEnablement` and `DisableAIDataAnalysis` apply to Windows 11 24H2 from
    KB5055627 (build 26100.3915).
  - The Paint policies apply to released builds, under the registry path
    `secure-ai-windows.reg` uses.
  - `TurnOffWindowsCopilot` is deprecated, and `RemoveMicrosoftCopilotApp` exists for
    Enterprise and Education.

## Sources

| Source | Read |
|---|---|
| [apple/device-management, `release` branch](https://github.com/apple/device-management/tree/release): `intelligence.settings.yaml`, `external-intelligence.settings.yaml`, `siri.settings.yaml` (declarations) and `com.apple.applicationaccess.yaml` (profiles) | 2026-12-18 |
| [Policy CSP – WindowsAI](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowsai), updated 2026-10-23 | 2026-12-18 |
| [Windows, TLS 1.3 and Post Quantum Crypto FAQ](https://techcommunity.microsoft.com/blog/post-quantum-crypto-tech-blog/windows-tls-1-3-and-post-quantum-crypto-faq/4556389), 2026-09-14, version 2.0 of 2026-09-28 | 2026-12-18 |
| [TLS Supported Groups in Windows 11 versions 24H2, Windows Server 2025, and later](https://learn.microsoft.com/en-us/windows/win32/secauthn/tls-supported-groups-in-windows-11-24h2-and-later), updated 2026-12-17 | 2026-12-18 |
| [July 14, 2026—KB5099536 (OS Build 26100.33158)](https://support.microsoft.com/en-us/servicing/os/windows-server/2026/07/july-14-2026-kb5099536-os-build-26100-33158) for Windows Server 2025 | 2026-12-18 |
| [Post-Quantum Cryptography APIs Now Generally Available on Microsoft Platforms](https://techcommunity.microsoft.com/blog/microsoft-security-blog/post-quantum-cryptography-apis-now-generally-available-on-microsoft-platforms/4469093), November 2025 | 2026-12-18 |
| [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final), *Transition to Post-Quantum Cryptography Standards*, final | 2026-12-18 |
| [NIST IR 8545](https://csrc.nist.gov/pubs/ir/8545/final), status report on the fourth round, which selected HQC | 2026-12-18 |
| [RFC 9954](https://www.rfc-editor.org/rfc/rfc9954), [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024), [RFC 10042](https://www.rfc-editor.org/rfc/rfc10042); [draft-ietf-tls-mlkem](https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/) | 2026-12-18 |
| Executive Orders 14306 and 14412; OMB memorandum M-26-15 | 2026-12-18 |
| [Claude Code settings schema](https://json.schemastore.org/claude-code-settings.json); [Codex configuration schema](https://github.com/openai/codex/blob/main/codex-rs/core/config.schema.json) | 2026-12-18 |

## Next review

- When Apple's schema adds keys for a release after 27.3, or marks any key used here as
  removed.
- When the WindowsAI CSP page changes, or Click to Do and the Settings agent policies
  reach released builds.
- When NIST publishes the FN-DSA or HQC-KEM standard, or pure ML-KEM for TLS becomes an
  RFC.
- At the latest by 2027-06-18, together with the Android, Cloudflare and other agent facts
  that this check left out.
