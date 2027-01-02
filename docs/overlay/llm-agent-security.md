<!-- locale: en-GB-oxendict -->
<!-- reasoning: inductive -->

# LLM and agent security

A language model cannot reliably tell instructions from data. Everything in its context
window is text, and any of that text can try to steer it. That single fact drives the
whole of this guide.

## The risks that matter most

| Risk | What happens | Main controls |
|---|---|---|
| Prompt injection, direct and indirect | Text from a user, web page, email, file or tool result changes what the model does | SAI-O-01, SAI-O-02, SAI-O-13 |
| Excessive agency | An agent has more tools, permissions or autonomy than its task needs, so one injection does real harm | SAI-O-04, SAI-C-09, SAI-O-14 |
| Improper output handling | Model output is run as code, SQL, HTML or a shell command without encoding or checks | SAI-O-03 |
| Sensitive information disclosure | Secrets, personal data or system prompts leak through answers or tool calls | SAI-O-11, SAI-C-07, SAI-O-14 |
| Memory and retrieval poisoning | Someone writes to the agent's memory or retrieval corpus, and the agent later trusts it | SAI-O-09 |
| Unbounded consumption | Loops, huge inputs or abuse run up cost and deny service | SAI-O-05 |
| Supply chain | A model, MCP server, plug-in or dataset is malicious or tampered with | SAI-C-12, SAI-C-08 |

The OWASP Top 10 for LLM Applications, the OWASP Top 10 for Agentic Applications and
MITRE ATLAS describe these risks in detail. The [crosswalk](../compliance/crosswalk.md)
maps each control to their identifiers.

## Design patterns that hold up

Filters that try to spot malicious prompts help, but attackers adapt to them. The
stronger defences limit what an injected instruction *can* do, whatever the model
decides:

- **Separate planning from untrusted data.** In the dual-LLM and CaMeL patterns, a
  privileged model plans using only the user's request. A quarantined model reads the
  untrusted content but cannot call tools. Data from untrusted sources carries
  capabilities that say where it may flow (SAI-O-01).
- **Action allow-lists and plan-then-execute.** Fix the sequence of tool calls before any
  untrusted content is read, so the content cannot add new actions.
- **Least privilege per task (SAI-O-04).** Give each agent the smallest set of tools,
  files, credentials and network destinations, and run it in a sandbox: a container,
  a virtual machine, or the operating system sandbox that tools such as Claude Code
  and Codex provide.
- **A human for consequential actions (SAI-C-09).** Require approval for anything
  irreversible, external or costly. Configure the agent so it cannot bypass the prompt;
  `configs/agents/` shows managed settings that disable bypass modes.
- **Treat output as hostile (SAI-O-03).** Encode model output for its destination, never
  pass it to `eval`, a shell or a database without parameterization, and render links
  and images only from allow-listed domains (rendered images are a common exfiltration
  channel).

## Network egress

Many attacks on agents end the same way: the agent sends something out. A tricked agent
can post a file, put data into a web address, or look up a name that spells the data. If
it cannot connect there, the trick fails, whatever the model believed (SAI-O-14).

- **Deny by default.** Allow the destinations that the task needs, by name, and nothing
  else. In August 2026 the UK's National Cyber Security Centre
  [recommended](https://www.ncsc.gov.uk/blogs/managing-the-cyber-risk-of-agentic-ai)
  denying all traffic to and from an agent's environment first and then allowing what
  is needed. It describes four levels, from unrestricted access to a model that runs
  locally with no network at all.
- **Enforce it outside the agent.** A setting of the agent's own is a good first layer,
  but it belongs to the program that has been tricked. A rule in the kernel, a proxy, or
  the wall of a container or virtual machine does not.
- **Remember names.** A name can carry data in the question alone. Refuse a name that is
  not on the list before anything looks it up.
- **Treat every allowed host as a way out.** A package registry, a code host or the
  model's own API also accepts data, and not only into your account.
- **Read the refusals.** Each one is either a destination that the task needs and the list
  lacks, or a sign that something has steered the agent.

`configs/agents/egress.md` does this on Linux with an account for the agent, a kernel
rule and a proxy. CI tests the result against real traffic.

## Invisible characters

Unicode includes characters that display as nothing at all. Tag characters
(U+E0000 to U+E007F) can spell out a complete hidden instruction that a person cannot see
but a model reads. Bidirectional controls can make code read differently from how it runs
(CVE-2021-42574, "Trojan Source"). Zero-width characters and variation selectors can
carry data.

`sait scan-text`, and "Check text for hidden characters" in the app, find these
characters, decode hidden tag-character messages and produce a cleaned copy (SAI-O-02).
Normalize untrusted text this way before a model reads it, and in code review.

## Model Context Protocol (MCP) servers

An MCP server gives an agent new tools, and its tool descriptions go straight into the
model's context. Treat every server as code that runs with the agent's privileges:

- install servers only from sources you have vetted, pin their versions, and review
  updates (SAI-C-12);
- keep the list of allowed servers in managed configuration that users cannot widen
  (SAI-C-08);
- authorize remote servers with OAuth 2.1 as the MCP authorization specification
  describes, and give each server its own narrowly scoped credentials (SAI-O-10);
- watch for tool descriptions that change after approval.

`configs/agents/mcp-security.md` has a checklist.

## Local models

A local inference server (Ollama, LM Studio, llama.cpp, vLLM) that listens on every
network interface lets anyone on the network use, and sometimes replace, its models.
Bind it to `127.0.0.1` (SAI-O-12). `sait check` reports any such server it finds
listening beyond loopback. `configs/linux/systemd/ollama.service.d/` shows the setting
together with systemd sandboxing, and a second file there keeps the server from
connecting out (SAI-O-14).

## Testing

Test each AI system against prompt injection, jailbreaks, data exfiltration and tool
misuse before release and after every significant change (SAI-O-13). NIST AI 100-2
gives a taxonomy of attacks to plan against. Include indirect injection through every
content source the system reads, not only through the chat box.
