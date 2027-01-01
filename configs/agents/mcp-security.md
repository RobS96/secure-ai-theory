# MCP server security

The Model Context Protocol connects agents to tools and data. Every MCP server is
code, or a remote service, that can act with the agent's privileges and put text into
its context. Treat each one as a supply-chain dependency (OWASP ASI04, SAI-C-12) and
each tool description as untrusted input (ASI01, SAI-O-01).

## Before admitting a server

- [ ] **Source**: a publisher you can identify, a public repository, a release
      history. Read the code or the provider's security documentation.
- [ ] **Least privilege**: the tool list matches the task, and write tools are
      separate from read tools. Prefer read-only servers.
- [ ] **Tool descriptions**: read every description and schema. Hidden instructions
      ("tool poisoning") and invisible characters both occur. Run
      `sait scan-text` on the tool list.
- [ ] **Authentication** (remote servers): OAuth 2.1 with tokens scoped to the
      server (audience-bound); the server must not forward your token to other
      services. No long-lived keys in configuration files.
- [ ] **Network**: a local (stdio) server needs no network unless its job is
      network access; remote servers use TLS 1.3. An agent's sandbox often does not
      cover the servers it starts: [`egress.md`](egress.md) limits the whole account.

## While running

- **Pin** each server by version and, for packages and images, by digest. A server
  that changes its tool list or descriptions after approval ("rug pull") should be
  re-reviewed. Record the pin in your AI bill of materials (SAI-C-01).
- **Isolate** local servers: run them in a container or under an OS sandbox with
  only the directories they need. Do not give a server your shell environment;
  pass the one credential it needs from a secrets manager.
- **Approve** consequential tool calls (SAI-C-09). Never let an MCP tool call
  approve itself.
- **Log** every tool call with its arguments and result size (SAI-C-10). Alert on
  new tools, unusual volumes, and calls that follow content retrieved from outside.
- **Separate** trusted and untrusted data: a server that reads email, web pages or
  tickets is a prompt-injection channel. Do not give the same agent session both that
  server and a tool that can send data out, unless a policy layer checks the flow
  (CaMeL-style designs, `docs/overlay/llm-agent-security.md`).

## Claude Code specifics

- `enableAllProjectMcpServers: false`: each project server is approved by name
  (`enabledMcpjsonServers`), or rejected (`disabledMcpjsonServers`).
- Organizations: `allowedMcpServers` / `deniedMcpServers` in managed settings, with
  `allowManagedMcpServersOnly: true` so that users cannot widen the list.

## Windows

Windows is adding operating-system controls for agent connectors
(`WindowsAI/AgentConnectorAccessPolicy`, Insider builds as of 2026-12-11). Review
them when they reach general availability.
