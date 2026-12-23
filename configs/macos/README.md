# macOS reference configuration

Read-only evidence: `sait check` (SAIT-CORE-01 to 06, SAIT-OVL-01/02, SAIT-UND-01 to 05).

| File | What it sets | Controls |
|---|---|---|
| `secure-ai-macos.mobileconfig` | Application firewall with stealth mode; automatic security responses, system data files and macOS updates; Gatekeeper; password immediately after the screen saver (10 minutes idle); third-party (external) AI integrations off (macOS 15.2 and later; deprecated in 26.4, not removed) | SAI-C-04, SAI-C-05, SAI-C-06, SAI-C-07, SAI-O-04 |
| `ddm/external-intelligence.settings.json` | Declarative replacement (macOS 26.4+, supervised Macs) for the external-AI restriction: integrations and their sign-in off | SAI-O-04, SAI-C-12 |
| `ddm/intelligence.settings.high.json` | High tier only (macOS 26.4+, supervised Macs): Writing Tools, Genmoji, Image Playground, Mail summaries and smart replies, Notes transcription summaries and Safari summaries off; the Apple Intelligence Report stays on because it is a transparency record | SAI-C-09, SAI-O-11 |

## Apple deprecated the profile keys in 26.4

Apple's device-management schema (`apple/device-management`, `release` branch,
re-read 2026-12-18) marks every Apple Intelligence key in
`com.apple.applicationaccess` (`allowWritingTools`,
`allowExternalIntelligenceIntegrations`, `allowGenmoji` and the rest) as
deprecated in macOS and iOS 26.4. The replacements are the declarative
configurations `com.apple.configuration.intelligence.settings` and
`com.apple.configuration.external-intelligence.settings`. Deploy the profile for
devices before 26.4, and the declarations from `ddm/` through an MDM that supports
declarative device management. An MDM without a declarative channel can only send
the deprecated keys. Apple has deprecated them but not removed them; expect them to stop
working in a later release.

Both declarations need a **supervised** Mac: Apple's schema lists `supervised` as their
only allowed enrollment type. Automated Device Enrollment supervises a Mac; for any other
Mac, check its supervision status in your MDM's device inventory. On an unsupervised Mac,
only the profile keys apply.

## Keys that need macOS 27

Apple's schema adds keys in macOS 27.0 that the 26.4 declarations here leave out:
`AllowVisualIntelligence` and `Apps.Calendar.AllowNaturalLanguageEditing` in
`intelligence.settings`, and `AllowSiriAI` and `ForceReduceSensitiveContent` in
`com.apple.configuration.siri.settings`. Apple does not document how a device on an
earlier release treats a key it does not know, so send these in separate declarations
to Macs on macOS 27 or later. The schema lists `AllowVisualIntelligenceSummary` as not
available on macOS; this file set it until 2026-12-18.

## Deploying

1. Read every payload. Change the `PayloadIdentifier` prefix
   (`com.github.robs96.secure-ai-theory`) to your organization's reverse-DNS name,
   and generate new `PayloadUUID` values (`uuidgen`).
2. Validate: `plutil -lint secure-ai-macos.mobileconfig`.
3. Install it through your MDM. A profile installed by hand cannot enforce
   everything, and some MDMs reject XML comments, which is why this file has none.
4. Confirm with `sait check`: run it in Terminal, not inside an application sandbox,
   because a sandboxed `socketfilterfw` reports the firewall off. `sait` shows SKIP
   when its evidence conflicts.

## Not covered by the profile

- **FileVault** needs a recovery-key escrow payload (`com.apple.MCX.FileVault2` plus
  `com.apple.security.FDERecoveryKeyEscrow`) tied to your MDM's certificate. Enable
  it from your MDM; `sait` checks the result (SAIT-CORE-01).
- **FIPS**: macOS has no FIPS switch. Apple's corecrypto modules are validated per
  release; check Apple's Platform Certifications pages for your version.
- **Post-quantum TLS**: macOS 26 offers X25519MLKEM768 by default in URLSession and
  Network.framework. Nothing to configure; SAIT-UND-05 confirms the version.
- **OpenSSH**: macOS ships its own OpenSSH. For the client settings, see
  `configs/linux/ssh_config.d/`. The file works in `~/.ssh/config` with OpenSSH 9.9 or
  later (`ssh -V`). An older client rejects it and will not connect; there, remove
  `mlkem768x25519-sha256` and `sntrup761x25519-sha512` from `KexAlgorithms` and keep
  `sntrup761x25519-sha512@openssh.com`.
