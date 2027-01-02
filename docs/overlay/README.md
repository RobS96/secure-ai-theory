<!-- locale: en-GB-oxendict -->
<!-- reasoning: inductive -->

# Overlay

The overlay is the boundary where people, bots and AI agents meet a system. Three kinds
of traffic cross it:

- **Automated visitors**: search crawlers, AI training crawlers, AI assistants fetching a
  page for a user, scrapers and credential-stuffing bots.
- **Untrusted content**: web pages, emails, documents, tool results and memories that an
  AI model reads and might mistake for instructions.
- **Agent actions**: tool calls, code execution, messages and purchases that an AI agent
  makes on someone's behalf.

The overlay is written in Oxford English (-ize spellings with British vocabulary). It
draws mainly on international sources: the OWASP Top 10 lists for LLM and agentic
applications, MITRE ATLAS, ETSI EN 304 223 and the IETF.

## How the overlay reasons

The overlay reasons **inductively**: from attacks that were observed to the ones to expect
next. Nobody can derive that a guardrail holds. There is only the record of what has been
tried against it, and that record grows. Two habits follow:

- **Say how strong the evidence is.** A conclusion here is likely or usual, never certain,
  and each case behind it names a source that a reader can look up.
- **Say what would change it.** Every control names the evidence that should make us revise
  it. A PASS means that nothing bad was observed this time, so check again after a release
  and after a new attack is published.

[Why each control holds](arguments.md) has the cases, the generalization and the revision
rule for all 14 controls.

## Controls

| Control | In one line |
|---|---|
| SAI-O-01 | Untrusted content is data, never instructions |
| SAI-O-02 | Remove invisible characters before a model reads text |
| SAI-O-03 | Model output is untrusted input to whatever receives it |
| SAI-O-04 | Agents get only the tools and access their task needs, in a sandbox |
| SAI-O-05 | Bound requests, tokens, tool calls and spend |
| SAI-O-06 | Bot management at the edge, with verified bots authenticated |
| SAI-O-07 | Publish AI crawler and content-use preferences |
| SAI-O-08 | security.txt, HSTS and browser hardening headers |
| SAI-O-09 | Control who can write to memory, vector stores and retrieval corpora |
| SAI-O-10 | Authenticate agent-to-agent and agent-to-tool messages |
| SAI-O-11 | Assume hidden context leaks; keep secrets out of it |
| SAI-O-12 | Local model servers listen on loopback only |
| SAI-O-13 | Test against prompt injection and tool misuse before and after release |
| SAI-O-14 | Agents and model servers connect only where their task needs them to |

## Two guides

- [Bot protection](bot-protection.md): crawlers, verified bots, AI preferences and edge
  rules.
- [LLM and agent security](llm-agent-security.md): prompt injection, excessive agency,
  sandboxing and the design patterns that hold up.

## What `sait` checks

| Check | Where | Control |
|---|---|---|
| SAIT-OVL-01 | Local model servers (Ollama, LM Studio and others) bound to loopback | SAI-O-12 |
| SAIT-OVL-02 | Agent settings keep approval prompts and sandboxing | SAI-O-04 |
| SAIT-OVL-03 | Codex commands have no network; on Linux, the limits on the agents' account and on Ollama are in force | SAI-O-14 |
| SAIT-SITE-OVL-01 | A site's robots.txt groups for AI crawlers and its Content-Usage line | SAI-O-07 |
| SAIT-SITE-OVL-02 | A site's security.txt, with a current Expires field | SAI-O-08 |
| SAIT-SITE-OVL-03 | HSTS, Content-Security-Policy and the other hardening headers | SAI-O-08 |
| SAIT-SITE-OVL-04 | Whether a CDN or WAF that offers bot management fronts the site | SAI-O-06 |
| `sait scan-text` | Tag characters, bidirectional controls, zero-width and other invisible characters | SAI-O-02 |
