# Agent network egress: sources and measurements behind SAI-O-14

- Date: 2027-01-01
- Scope: the control SAI-O-14 "Agent network egress", new in catalogue 2027.01.01, and the
  Linux files that put it into practice ([guide](../../configs/agents/egress.md)).
- Method: the sources below were read on the date above. The files were installed on
  GitHub's Ubuntu 24.04 and 26.04 machines and tested against real traffic with
  `tests/egress/run.sh`.

Treat every fact here as true on the date above, and check it again before you rely on it.

## What the sources say

| Source | What it adds |
|---|---|
| NCSC, [Managing the cyber risk of agentic AI](https://www.ncsc.gov.uk/blogs/managing-the-cyber-risk-of-agentic-ai) (2026-08-20) | Deny all traffic to and from an agent's environment first, then allow what is needed. Four levels of network access, which the guide takes over. |
| Five Eyes, [Careful adoption of agentic AI services](https://www.cisa.gov/resources-tools/resources/careful-adoption-agentic-ai-services) (2026-05-01, revised 2026-12-11) | Limits on outgoing connections should cover the agent, its tools and the services between them. **This was read only in search results**: the publisher's page refuses automated readers. Whether the sentence is new in December is not known. |
| Anthropic, [secure deployment of agents](https://code.claude.com/docs/en/agent-sdk/secure-deployment) | The same pattern: no network for the agent, and a proxy outside its reach with a list of hosts. Squid is among the proxies it names. |
| Anthropic, [sandboxing in Claude Code](https://code.claude.com/docs/en/sandboxing) and [its reference](https://code.claude.com/docs/en/sandbox-reference) | The sandbox is not meant as a security boundary. It covers shell commands, not web tools, hooks or MCP servers. |
| [Codex source code](https://github.com/openai/codex) | A `default_permissions` profile replaces the setting `network_access`. |
| [Ollama's FAQ](https://github.com/ollama/ollama/blob/main/docs/faq.mdx) | `OLLAMA_NO_CLOUD=1` switches the cloud features off. |

## Why these ATLAS techniques

Checked against ATLAS release 2026.12.

| ID | Name | Why it is mapped |
|---|---|---|
| AML.T0025 | Exfiltration via Cyber Means | Stolen data leaves over an ordinary connection. |
| AML.T0072 | Cyber Communication Channel | A channel back to the attacker needs a connection out. |
| AML.T0086 | Exfiltration via AI Agent Tool Invocation | The tool that is made to send the data cannot reach the attacker's server. |
| AML.T0108 | AI Agent | The agent itself becomes the channel: it fetches its orders from outside. |

AML.T0096 "AI Service API" is not mapped. There the orders hide in the traffic of the
model's own API, and the list has to let that API through.

## What was measured

Before the limits, every destination answered the agent's account. With them, on both
versions of Ubuntu:

| Attempt | Result |
|---|---|
| Around the proxy: public, private and link-local addresses over IPv4 and IPv6, a ping, a DNS question | Refused. Nothing arrived. |
| A connection opened before the rule was loaded | Cut |
| The local resolver 127.0.0.53, and another program on the same machine | Refused |
| Through the proxy: a name that is not on the list | 403, and nobody looks the name up |
| Through the proxy: an address instead of a name, a listed name that points to a private address, another port, plain HTTP | 403 |
| A visitor from another machine to a server that the agent runs | No answer |
| `nftables.service` restarts or reloads | The rule is back |
| The model server connects out or asks a DNS question | Nothing arrives |
| A name asked of systemd-resolved over its own interface | **Gets out.** The guide says so, and the test checks it. |

**The test can fail.** Twenty changes to the files, one at a time and each on a fresh
machine, were noticed by the check meant for them. They include `-n` removed from the
proxy's list, `oif lo accept` in place of the two addresses, and `IPAddressAllow=localhost`.
The first version missed one of them: the kernel tracks connections only once a firewall
rule asks it to, so the older connection was cut for a different reason than the one under
test. The test machine now has a second firewall that accepts everything.

**Claude Code's sandbox.** Its library, `@anthropic-ai/sandbox-runtime` 0.0.84, ran under the
agent's account. Ubuntu's AppArmor limits on user namespaces were lifted for this.

- With its own proxy, commands have no network: the library passes their connections on to
  a port that changes, and the rule refuses it.
- With `httpProxyPort: 3128`, hosts on Squid's list answer, other hosts get a 403 from
  Squid, and a direct connection fails.
- A server and its visitor inside one command reach each other.

## Considered and left out

- **Closing the gap through systemd-resolved.** An access rule on `/run/systemd/resolve`
  would also hide `resolv.conf`, which programs read. A container without a network closes
  the gap and has no such side effect.
- **`IPAddressAllow=localhost` for Ollama.** It means 127.0.0.0/8, which includes the
  resolver.
- **A proxy that decrypts.** It would see domain fronting. It would also see every secret in
  every request, and each program would have to trust its certificate.
- **Packet Filter on macOS.** Apple says that it
  [is not an API](https://developer.apple.com/documentation/technotes/tn3165-packet-filter-is-not-api).

## Not verified

- Fedora, RHEL, Debian and WSL 2.
- Ollama, Claude Code and Codex themselves. The test has a stand-in for Ollama.
- Machines where ufw, firewalld or Docker manage rules of their own.

## Next review

- CI repeats the test every week.
- When the Five Eyes document can be read in full.
- When Anthropic or OpenAI change how their sandboxes reach the network.
