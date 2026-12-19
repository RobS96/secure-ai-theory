# Windows guide

This guide covers Windows 11. Organizations deploy the settings in `configs/windows/`
through Group Policy, Intune or another MDM; the
[configuration README](../../configs/windows/README.md) explains each value. This page is
for everyone else.

## Check first

Run `sait check` in PowerShell or Windows Terminal, or "Check this computer" in the app.
Some checks need an administrator prompt to read their setting and show SKIP without one.

## Settings to make

| Protection | Where | Control |
|---|---|---|
| Device encryption or BitLocker | Settings › Privacy & security › Device encryption (Home), or Control Panel › BitLocker Drive Encryption (Pro and above) | SAI-C-03 |
| Firewall on for every network type | Windows Security › Firewall & network protection | SAI-C-04 |
| Automatic updates | Settings › Windows Update › Advanced options | SAI-C-05 |
| Memory integrity and Secure Boot | Windows Security › Device security › Core isolation; Secure Boot is set in the PC's firmware | SAI-C-06 |
| Smart App Control or reputation-based protection | Windows Security › App & browser control | SAI-C-12 |

## AI features in Windows

- **Recall** (Copilot+ PCs) saves snapshots of the screen. If you do not want it,
  turn it off under Settings › Privacy & security › Recall & snapshots, and delete
  existing snapshots there. Organizations can remove it with the `AllowRecallEnablement`
  policy in `configs/windows/secure-ai-windows.reg`.
- **Click to Do, the Settings agent and Paint's generative features** have their own
  policies in the same file. The Click to Do and Settings agent policies work only on
  Windows Insider Preview builds for now; the README says so.
- **FIPS mode** (`secure-ai-windows-fips-optional.reg`) belongs only where a regulation
  requires it. It breaks software that uses non-approved algorithms and turns off
  post-quantum key exchange in Schannel, and Microsoft no longer recommends it.

## AI tools on your PC

- **Keys and tokens (SAI-C-07).** Do not set AI provider keys as user or system
  environment variables, where every program inherits them. Use Windows Credential Manager
  through the tool, or the tool's own sign-in.
- **Agent settings (SAI-C-08, SAI-O-04).** Keep approval prompts on in coding agents;
  `configs/agents/` has hardened settings.
- **Local models (SAI-O-12).** Keep Ollama on `127.0.0.1` (do not set `OLLAMA_HOST` to
  `0.0.0.0`) and leave LM Studio's network serving off.

## Post-quantum

Windows' cryptography platform (CNG) has offered ML-KEM and ML-DSA since the November 2025
updates. Schannel added hybrid ML-KEM key exchange for TLS 1.3 in 2026 updates; it is off
by default, and the configuration README lists the updates and shows how to turn it on.
Current Edge and Chrome versions already negotiate `X25519MLKEM768` on their own. Windows'
bundled OpenSSH lags upstream, so `sait check` may report a classical-only SSH key
exchange.
