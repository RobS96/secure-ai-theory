<!-- locale: en-US -->
<!-- reasoning: abductive -->

# Secure AI core

The core is the AI system and the platform underneath it. It answers four questions:

1. **What AI do we have?** An inventory of every model, agent, tool and MCP server, with
   an owner and a risk category (SAI-C-01, SAI-C-02, SAI-C-13).
2. **Is the platform sound?** Encrypted disks, a host firewall, automatic updates and
   platform integrity (SAI-C-03 to SAI-C-06).
3. **Who and what can act?** AI credentials kept out of reach, agent configuration
   protected like code, and a human approving consequential actions (SAI-C-07 to SAI-C-09).
4. **Can we see and recover?** Activity logging, an AI-aware incident response plan, a
   vetted supply chain and a deliberate end of life (SAI-C-10 to SAI-C-12, SAI-C-14).

The core is written in American English and maps first to NIST SP 800-53 Rev. 5, the
Cybersecurity Framework 2.0 and the AI Risk Management Framework 1.0.

## How the core reasons

The core reasons **abductively**: from the signs on one system to the explanation that
fits them best. A disk tool says that encryption is on. The likeliest explanation is that a
thief gets nothing readable, but an unencrypted backup would leave the same sign. Two habits
follow:

- **Name the other explanation, and rule it out.** Each control lists what else could have
  caused the signs. An assessment that skips that step has only confirmed what it hoped
  for.
- **Leave it open when the signs do not decide.** That is what SKIP is for.

The core works within what the underlay establishes, and looks first where the overlay's
record of attacks points. Then a named person decides. [Why each control holds](arguments.md)
has the signs, the explanation and the alternatives for all 14 controls.

## What `sait check` looks at

| Check | What it reads | Control |
|---|---|---|
| SAIT-CORE-01 | FileVault, BitLocker or LUKS status | SAI-C-03 |
| SAIT-CORE-02 | Application firewall, Defender Firewall profiles, or ufw/firewalld/nftables | SAI-C-04 |
| SAIT-CORE-03 | Automatic update settings for the operating system | SAI-C-05 |
| SAIT-CORE-04 | System Integrity Protection, Secure Boot, code-integrity policy | SAI-C-06 |
| SAIT-CORE-05 | Names (never values) of AI provider credentials in the environment | SAI-C-07 |
| SAIT-CORE-06 | Permissions of agent and MCP configuration files and of the folders they are in | SAI-C-08 |

Every check is read-only. A check that cannot decide, because it needs administrator
rights or a tool is missing, reports SKIP. SKIP never counts as a failure, because an
unknown state is not a bad state.

## Practices the checks cannot see

Several core controls are organizational. No tool can read them from a laptop:

- **Inventory (SAI-C-01).** Keep an AI bill of materials. CycloneDX 1.7 can describe
  models, datasets and services next to ordinary software components.
- **Human oversight (SAI-C-09).** Decide which actions need a person's approval: payments,
  deletions, messages sent on someone's behalf, changes to production. Then configure the
  agent so it cannot skip that approval. `configs/agents/` shows how for Claude Code and
  Codex.
- **Logging (SAI-C-10).** Record prompts, tool calls, approvals and model versions with
  timestamps and identities. Treat the logs as sensitive, because prompts often contain
  personal data.
- **Incident response (SAI-C-11).** Add AI-specific scenarios to the plan: a prompt
  injection that triggered a tool, a poisoned model or dataset, a leaked system prompt,
  or an agent that ran away with its budget.
- **End of life (SAI-C-14).** When a model or agent retires, revoke its keys, archive or
  delete its data under the retention schedule, and remove it from the inventory.

## Configurations

`configs/macos`, `configs/ios`, `configs/windows`, `configs/linux` and `configs/android`
hold the platform settings. `configs/agents` holds the AI agent settings. The
[macOS](../os/macos.md), [iPhone and iPad](../os/ios-ipados.md),
[Windows](../os/windows.md), [Linux](../os/linux.md) and [Android](../os/android.md)
guides explain them for people without a device-management service.
