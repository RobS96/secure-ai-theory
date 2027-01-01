# AI agent reference configuration (overlay)

Coding and desktop agents act with their user's privileges, so their settings are
security controls. Read-only evidence: `sait check` (SAIT-CORE-05 credentials not
in the environment, SAIT-CORE-06 configuration files private, SAIT-OVL-02 approvals
and sandbox kept, SAIT-OVL-03 no open network access).

| File | Install to | What it does | Controls |
|---|---|---|---|
| `claude-code/settings.json` | a project's `.claude/settings.json` (shared) or `~/.claude/settings.json` | Normal approval mode; bypass mode disabled; secrets and key directories unreadable; no raw `curl`/`wget`; pushes, commits and web fetches ask first; Bash sandbox on, required at startup, with no unsandboxed retry; project MCP servers need explicit approval; transcripts kept 14 days | SAI-C-09, SAI-O-04, SAI-C-07, SAI-C-12 |
| `claude-code/managed-settings.json` | your MDM, or the system `managed-settings.json` | The organization layer: only managed permission rules, hooks and MCP allow-lists apply; sandboxed commands reach only the hosts in `allowedDomains`, and nobody can loosen the sandbox | SAI-C-08, SAI-C-13, SAI-O-14 |
| `codex/config.toml` | `~/.codex/config.toml` | Approval on request, answered by you rather than an automated reviewer; workspace-write sandbox without network; minimal child environment | SAI-C-09, SAI-O-04, SAI-C-07, SAI-O-14 |
| `egress.md` | n/a | Network limits that the agent cannot change: a separate account, a kernel rule and an allow-list proxy on Linux | SAI-O-14 |
| `mcp-security.md` | n/a | How to admit, pin, isolate and monitor MCP servers | SAI-C-12, SAI-O-04, SAI-O-10 |

Every key in the two Claude Code files was checked on 2026-12-11 against the
published schema (`https://json.schemastore.org/claude-code-settings.json`).
According to Claude Code's settings documentation:

- `permissions.defaultMode` values `auto` and `bypassPermissions` do not take effect
  from project or local files (since v2.1.257). A repository therefore cannot switch
  off your approvals, but your user file can, so `sait` reads the user file.
- `deny` and `ask` rules in a committed project file apply at once; `allow` rules
  wait until each person trusts the folder.
- `allowManagedPermissionRulesOnly`, `allowManagedHooksOnly` and
  `allowManagedMcpServersOnly` work only from managed settings.

The sandbox keys were checked the same way on 2027-01-01, against the schema and
[Anthropic's guide for administrators](https://code.claude.com/docs/en/sandbox-admin-config):

- **`failIfUnavailable: true` can stop Claude Code from starting.** It exits on native
  Windows, where there is no sandbox, and on Linux and WSL 2 without the packages
  `bubblewrap` and `socat`. On Ubuntu 24.04 and later, AppArmor also has to
  [allow bubblewrap](https://code.claude.com/docs/en/sandbox-troubleshooting#add-an-apparmor-profile-for-bubblewrap).
  Without this key it starts all the same, and commands run outside the sandbox. To spare
  native Windows, add `"enabledPlatforms": ["macos", "linux", "wsl"]` to the managed
  sandbox settings: no sandbox applies there then.
- **`allowManagedDomainsOnly: true` works only from managed settings.** Replace
  `example.com` in `allowedDomains` with the hosts your developers need. Other hosts are
  refused without a question.
- The keys set to `false` are switches that would loosen the sandbox. People can still add
  commands to `excludedCommands` and sockets to `allowUnixSockets` in their own settings.

Both agents can now approve requests without a person. Claude Code's `auto` mode
"auto-approves tool calls with background safety checks", and Codex can route
escalated approvals to an automated reviewer (`approvals_reviewer = "auto_review"`,
or the legacy `guardian_subagent`). Codex's configuration schema says that eligible
OpenAI sessions use that reviewer by default. Both schemas were read on 2026-12-18.
`sait` reports these as follows:

- WARN when your user file sets `defaultMode` to `auto`, or Codex's
  `approvals_reviewer` to an automated reviewer;
- INFO when `~/.codex/config.toml` leaves `approvals_reviewer` unset;
- PASS for `approvals_reviewer = "user"`, which `codex/config.toml` sets.

## Principles behind the settings

1. **A person approves consequential actions** (OWASP ASI09, LLM03): pushes,
   commits, network fetches, anything irreversible.
2. **The agent cannot read what it does not need** (ASI03): key directories and
   `.env` files are denied even when a prompt injection asks for them.
3. **Commands run in a sandbox** (ASI05) with no automatic retry outside it.
4. **New tools are admitted on purpose** (ASI04): no blanket approval of a
   repository's `.mcp.json`.
5. **Transcripts are data at rest** (SAI-C-03): they hold prompts and tool output,
   so they are kept only as long as needed.
