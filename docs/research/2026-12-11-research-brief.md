# Research brief behind catalogue 2026.12.11

- Date: 2026-12-11 to 2026-12-12
- Scope: the sources and platform facts the 38 controls, the checks and the reference
  configurations rely on.
- Method: primary sources only (standards bodies, vendor documentation, published
  schemas, peer-reviewed papers); every platform key used in `configs/` was checked
  against the vendor's current reference on the dates above.

This brief records what was checked and when, so that a later review can see what may
have changed. Product settings move quickly: treat any fact here as true on the date
above, and re-check before relying on it.

## Standards and frameworks

| Source | Used for |
|---|---|
| NIST SP 800-53 Rev. 5 and the CNSSI 1253 overlays | Core control mappings and the HIGH baseline as a design target |
| NIST Cybersecurity Framework 2.0; AI Risk Management Framework (AI 100-1) and its Generative AI profile (AI 600-1) | Core governance controls |
| NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 140-3 | Underlay algorithms and validated modules |
| NIST IR 8547, *Transition to Post-Quantum Cryptography Standards* | Deprecation and disallowance dates for quantum-vulnerable algorithms |
| NSA CNSA 2.0 (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512) and its transition timeline | The `--cnsa` profile and the CNSA self-test |
| [OWASP Top 10 for LLM Applications and for Agentic Applications](https://genai.owasp.org/) | Overlay risks and mappings |
| [MITRE ATLAS](https://atlas.mitre.org/) | Adversary techniques against AI systems |
| ETSI EN 304 223 (baseline cyber security requirements for AI models and systems) | International overlay mappings |
| [IETF AI Preferences working group](https://datatracker.ietf.org/wg/aipref/); [RFC 9116](https://www.rfc-editor.org/rfc/rfc9116) (`security.txt`); [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421) (HTTP Message Signatures) | Content-use preferences, disclosure contacts, signed bot requests |
| SLSA build provenance; CycloneDX 1.7 (ECMA-424, 2nd edition) | The release pipeline |
| [WCAG 2.2](https://www.w3.org/TR/WCAG22/) and the BDA Dyslexia Style Guide | The app's reading settings |

## Platform facts verified

### Apple (macOS 26, iOS and iPadOS 26)

Source: [Apple device management reference](https://developer.apple.com/documentation/devicemanagement).

- The Apple Intelligence restriction keys in `com.apple.applicationaccess` (for example
  `allowWritingTools`, `allowGenmoji`, `allowExternalIntelligenceIntegrations` and its
  sign-in key) and `allowAssistantWhileLocked` are marked deprecated in 26.4.
- Their replacements are declarative device management configurations:
  `com.apple.configuration.intelligence.settings`,
  `com.apple.configuration.external-intelligence.settings` (`Enabled`, `AllowSignIn`,
  `AllowedWorkspaceIDs`) and `com.apple.configuration.siri.settings`.
- On iOS and iPadOS these require a supervised device.
- The configuration profiles in `configs/macos` and `configs/ios` therefore carry the
  older keys for devices before 26.4, and `ddm/` folders carry the declarations.

### Windows 11

Source: [Policy CSP – WindowsAI](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-windowsai)
(page updated 2026-10-23).

- Under `SOFTWARE\Policies\Microsoft\Windows\WindowsAI`: `AllowRecallEnablement` (0
  removes Recall), `DisableAIDataAnalysis`, `DisableClickToDo` (Insider builds at the
  time), `DisableSettingsAgent` (Enterprise and Education).
- Paint's generative features have their own policies (`DisableCocreator`,
  `DisableGenerativeFill`, `DisableImageCreator`).
- `TurnOffWindowsCopilot` is deprecated; `RemoveMicrosoftCopilotApp` exists. Agent
  connector policies were Insider-only and are not used.

### Android

Source: [Android Management API policy reference](https://developers.google.com/android/management/reference/rest/v1/enterprises.policies).

- `assistContentPolicy: ASSIST_CONTENT_DISALLOWED`; `screenCaptureDisabled` also blocks
  Circle to Search.
- `advancedSecurityOverrides`: `untrustedAppsPolicy`, `googlePlayProtectVerifyApps`,
  `developerSettings`, `commonCriteriaMode`, `mtePolicy`, `contentProtectionPolicy`.
- `crossProfilePolicies` for copy-paste and data sharing; `usbDataAccess`;
  `autoDateAndTimeZone`.

### Cloudflare (web edge)

Source: [Cloudflare developer documentation](https://developers.cloudflare.com/).

- "AI Security for Apps" (formerly Firewall for AI) exposes fields such as
  `cf.llm.prompt.pii_detected`, `cf.llm.prompt.unsafe_topic_detected` and
  `cf.llm.prompt.injection_score` (1–99, lower is riskier). It is an Enterprise add-on.
- `cf.verified_bot_category` includes "AI Crawler", "AI Assistant" and "AI Search".
- Web Bot Auth (RFC 9421 signatures with a `Signature-Agent` header) can mark a bot as
  verified.

### AI coding agents

- Claude Code settings keys were checked against the published schema
  ([json.schemastore.org/claude-code-settings.json](https://json.schemastore.org/claude-code-settings.json)):
  `permissions.defaultMode`, `permissions.disableBypassPermissionsMode`,
  `sandbox.enabled`, `sandbox.allowUnsandboxedCommands`, `enableAllProjectMcpServers`,
  `cleanupPeriodDays`, and the managed-only keys `allowManagedPermissionRulesOnly`,
  `allowManagedHooksOnly` and `allowManagedMcpServersOnly`.

### Cryptography on the build machine

- OpenSSH 10.x offers `mlkem768x25519-sha256`; OpenSSL 3.5 and later negotiate
  `X25519MLKEM768` by default in TLS 1.3. Both reference configurations were tested with
  real handshakes and `sshd -t`.

## Accessibility evidence

See [accessibility.md](../accessibility.md) for the full list: WCAG 2.2 (1.4.1, 1.4.8,
1.4.12), the BDA Dyslexia Style Guide, Zorzi et al. (*PNAS*, 2012) on letter spacing,
Wery and Diliberto (*Annals of Dyslexia*, 2017) and Kuster et al. (2018) on dyslexia
fonts, and the Okabe–Ito palette.

## Next review

Re-check the platform facts when macOS/iOS 27, a Windows feature update or a new AMAPI
release ships, and at least every six months. Record the result in a new brief.

Update: macOS and iOS 27 have shipped. The
[2026-12-18 platform fact check](2026-12-18-platform-fact-check.md) re-checked the platform
facts and corrects some of the claims here.
