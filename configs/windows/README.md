# Windows reference configuration

Read-only evidence: `sait check` (BitLocker, Defender Firewall, Windows Update,
Secure Boot, FIPS policy, local model listeners, build number for post-quantum TLS).

| File | What it sets | Controls |
|---|---|---|
| `secure-ai-windows.reg` | Recall removed and snapshots off; Click to Do, the Settings agent and Paint's generative features off; automatic updates; Defender Firewall on every profile with inbound blocked by default; LSA protection; LLMNR off; TLS 1.0/1.1 off | SAI-C-04, SAI-C-05, SAI-C-07, SAI-O-04, SAI-O-11, SAI-U-10 |
| `secure-ai-windows-fips-optional.reg` | FIPS approved-only mode, **only** where a regulation requires it | SAI-U-04 |

## Where these values come from

- Windows AI policies: Microsoft Learn, *WindowsAI Policy CSP* (page updated
  2026-10-23). `AllowRecallEnablement = 0` removes the Recall component and deletes
  saved snapshots after a restart; `DisableAIDataAnalysis = 1` stops saving snapshots.
  `DisableSettingsAgent` and `SetDenyAppListForRecall` apply to Enterprise and
  Education only. `TurnOffWindowsCopilot` is deprecated and does not cover the new
  Copilot app, so it is left out; on Enterprise and Education, the CSP's
  `RemoveMicrosoftCopilotApp` uninstalls that app.
- The CSP also lists preview policies for agent connectors (MCP)
  (`AgentConnectorAccessPolicy`, `ConfigureAgentConnectors`). They apply only to
  Insider builds, so they are not set here; review them when they reach general
  availability (control SAI-O-10).

## Post-quantum TLS on Windows

Hybrid ML-KEM in Schannel became generally available in 2026 on Windows 11 24H2 and
Windows Server 2025 (build 26100 and later). It is **off by default**. Turn it on
using Microsoft's current Schannel documentation; this repository does not guess
the registry values. `sait check` reports the build as able to support it
(SAIT-UND-05, INFO).

## Deploying

1. Prefer Intune (Policy CSP) or Group Policy (the `WindowsCopilot.admx` template
   and the firewall and Windows Update templates). They write the same keys and
   report compliance.
2. To test on one machine: as an administrator, run `reg import secure-ai-windows.reg`,
   then restart.
3. Confirm with `sait check` from an elevated PowerShell. BitLocker status needs
   administrator rights; without them, `sait` reports SKIP, not FAIL.

BitLocker is not in the `.reg` file. Enable it with TPM + PIN through Intune or
`manage-bde`, and escrow the recovery key to your directory (SAI-C-03).
