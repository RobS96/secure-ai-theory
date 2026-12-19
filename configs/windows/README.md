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
  `DisableClickToDo` and `DisableSettingsAgent` apply only to Windows Insider Preview
  builds for now, so on a released build they have no effect yet.
  `DisableSettingsAgent` and `SetDenyAppListForRecall` apply to Enterprise and
  Education only. `TurnOffWindowsCopilot` is deprecated and does not cover the new
  Copilot app, so it is left out; on Enterprise and Education, the CSP's
  `RemoveMicrosoftCopilotApp` uninstalls that app.
- The CSP also lists policies for agent connectors (MCP)
  (`AgentConnectorAccessPolicy`, `ConfigureAgentConnectors`). They are Insider-only too,
  and the CSP page gives no registry value for them, so this file cannot set them. Set
  them through Intune when you need them, after deciding which connectors to allow
  (control SAI-O-10).

## Post-quantum TLS on Windows

Schannel can negotiate hybrid ML-KEM key exchange from these updates on, as Microsoft's
*Windows TLS 1.3 and post-quantum crypto FAQ* (2026-09-14, updated 2026-09-28) lists them:

| Windows | First update | Build |
|---|---|---|
| Windows 11 24H2 and 25H2 | KB5089573 | 26100.8524 and 26200.8524 |
| Windows 11 26H1 | KB5095091 | 28000.2340 |
| Windows Server 2025 | KB5099536 (2026-07-14) | 26100.33158 |

The groups are **off by default** and work with TLS 1.3 only. To turn them on, put a
hybrid group first in the curve order with one of these methods. Use only one, because
Group Policy overrides the cmdlet:

- from an elevated PowerShell: `Enable-TlsEccCurve -Name "X25519_MLKEM768" -Position 0`;
- with Group Policy: Computer Configuration › Administrative Templates › Network ›
  SSL Configuration Settings › ECC Curve Order (Microsoft Learn, *TLS Supported Groups in
  Windows 11 versions 24H2, Windows Server 2025, and later*, updated 2026-12-17).

`sait check` (SAIT-UND-05) reads the build, its update revision and the edition. It
reports INFO when Schannel has the groups, which are still off by default, and WARN when
the update that adds them is missing.

## FIPS mode

`secure-ai-windows-fips-optional.reg` turns on the legacy FIPS algorithm policy.
Microsoft Learn's *TLS Supported Groups* page (updated 2026-12-17) says this setting "is no
longer recommended nor required to operate with FIPS approval", and lists the ML-KEM
groups and X25519 as unavailable in that mode. Windows' validated cryptographic modules
do not need the switch. Import the file only where a regulation or contract names it.
`sait check` (SAIT-UND-03) reports the switch as PASS when it is on, with a note that it
turns off post-quantum TLS, and as INFO when it is off.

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
