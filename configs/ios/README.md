# iOS and iPadOS reference configuration

`sait` cannot run on iPhone or iPad, so this configuration has no automated
evidence. Confirm it in your MDM's device inventory.

| File | What it sets | Controls |
|---|---|---|
| `secure-ai-ios.mobileconfig` | Alphanumeric passcode of 8+ characters, auto-lock after 2 minutes, immediate re-lock, wipe after 10 failures; encrypted backups; no prompt to trust an untrusted TLS certificate; no Siri while locked; third-party (external) AI integrations off (iOS 18.2 and later; deprecated in 26.4, not removed) | SAI-C-03, SAI-C-07, SAI-O-04, SAI-U-10 |
| `ddm/external-intelligence.settings.json` | Declarative replacement (iOS 26.4+, supervised): external AI integrations and their sign-in off | SAI-O-04, SAI-C-12 |
| `ddm/intelligence.settings.high.json` | High tier only (iOS 26.4+, supervised): Writing Tools, Genmoji, Image Playground, Visual Intelligence summaries, Mail summaries and smart replies, Notes transcription summaries and Safari summaries off | SAI-C-09, SAI-O-11 |
| `ddm/siri.settings.json` | Declarative replacement for "Siri while locked" (iOS 26.4+, supervised) | SAI-C-09 |

## Supervision

Apple's schema says many restrictions take effect only on **supervised** devices
(Automated Device Enrollment). The schema notes that
`allowExternalIntelligenceIntegrations` was "temporarily allowed on unsupervised and
user enrollments" and will later require supervision. The declarative replacements
already list supervision as a requirement. Treat an unsupervised iPhone as unable to
enforce the AI settings, and record that as a risk.

## Deprecation in 26.4

The profile's Apple Intelligence keys and `allowAssistantWhileLocked` are
deprecated in iOS 26.4. Send the `ddm/` declarations through an MDM with declarative
device management; keep the profile for devices on earlier versions. See
`configs/macos/README.md` for the same change on the Mac.

## Keys that need iOS 27

Apple's schema (re-read 2026-12-18) changes these in iOS 27.0:

- `AllowVisualIntelligence` replaces `AllowVisualIntelligenceSummary`, which is
  deprecated in 27.0. The declaration here keeps the older key for devices on 26.4 to 26.x.
- `com.apple.configuration.siri.settings` gains `AllowSiriAI` and
  `ForceReduceSensitiveContent`.
- The restrictions profile gains `allowSiriAI`, which Apple marks deprecated in the same
  release. Unlike most AI restrictions it is not limited to supervised devices, so it is
  one of the few Apple Intelligence controls an unsupervised iPhone applies.

Apple does not document how a device on an earlier release treats a key it does not
know, so send the 27.0 keys in separate declarations or profiles to devices on iOS 27 or
later.

## Deploying

Change the identifiers and UUIDs to your own, run `plutil -lint`, and install the
profile through your MDM. Then confirm on the device in Settings > General >
VPN & Device Management, and in the MDM console.
