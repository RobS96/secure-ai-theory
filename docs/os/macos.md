# macOS guide

This guide covers macOS 26 (Tahoe). Organizations deploy `configs/macos/` through their
device-management (MDM) service; the
[configuration README](../../configs/macos/README.md) explains each payload. This page is
for everyone else: the same protections, set by hand.

## Check first

Run `sait check` in Terminal, or "Check this computer" in the app. Some checks need
administrator rights to read their setting and show SKIP without them; run
`sudo sait check` for a complete answer.

## Settings to make

| Protection | Where | Control |
|---|---|---|
| FileVault disk encryption | System Settings › Privacy & Security › FileVault | SAI-C-03 |
| Firewall, with stealth mode | System Settings › Network › Firewall › Options | SAI-C-04 |
| Automatic security updates | System Settings › General › Software Update › Automatic Updates: turn on "Install Security Responses and system files" and "Install macOS updates" | SAI-C-05 |
| Password straight after sleep or screen saver | System Settings › Lock Screen › "Require password after screen saver begins or display is turned off": Immediately | SAI-C-03 |
| Apps from known developers only | System Settings › Privacy & Security › Security: "App Store & Known Developers" | SAI-C-06, SAI-C-12 |

Keep System Integrity Protection on. It is on unless someone turned it off from Recovery,
and `sait check` reports its state.

## Apple Intelligence and outside AI services

System Settings › Apple Intelligence & Siri lists the features and any extensions (such as
ChatGPT) that send requests to an outside service. Turn off any extension you do not use.
When you do use one, remember that what you send leaves Apple's Private Cloud Compute and
is handled under that provider's terms (SAI-O-04, SAI-C-12).

Organizations should note that Apple deprecated the older restriction keys for these
features in macOS 26.4. The supported way to manage them is now declarative device
management; `configs/macos/ddm/` has the declarations, which need a supervised Mac.

## AI tools on your Mac

- **Keys and tokens (SAI-C-07).** Do not put AI provider keys in `~/.zshrc` or other shell
  start-up files, where every program you run inherits them. Store them in the Keychain and
  let the tool read them, or use the tool's own sign-in.
- **Agent settings (SAI-C-08, SAI-O-04).** Keep approval prompts and sandboxing on in
  coding agents. `configs/agents/` has hardened settings for Claude Code and Codex.
  `sait check` reports configuration files that other users can read.
- **Local models (SAI-O-12).** Ollama listens on `127.0.0.1` unless `OLLAMA_HOST` says
  otherwise; keep it that way. In LM Studio, leave "Serve on Local Network" off.

## Post-quantum

macOS 26 offers the hybrid `X25519MLKEM768` key exchange in its own TLS stack, so Safari
and apps that use Apple's networking get it automatically. The `ssh` that ships with
macOS 26 offers `mlkem768x25519-sha256`. `sait check` confirms both.
