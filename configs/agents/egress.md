# Network limits for AI agents

An agent that reads the wrong web page, email or file can be talked into sending your
data to a stranger, and no filter catches every such text. What the agent can connect to
decides how much harm that does (SAI-O-14).

Coding agents have network settings of their own. Use them, but do not stop there: they
are part of the program you want to limit. Anthropic's documentation says that Claude
Code's command sandbox ["isn't a security boundary"](https://code.claude.com/docs/en/sandboxing)
and points to containers and virtual machines. The files in `configs/linux/` put the
limit into the kernel, for the account that the agent runs under, where the agent cannot
change it.

## Pick a level

The UK's National Cyber Security Centre describes
[four levels](https://www.ncsc.gov.uk/blogs/managing-the-cyber-risk-of-agentic-ai) of
network access for agents. Take the highest one that still lets the agent do its work.

| Level | The agent reaches | What to install |
|---|---|---|
| 1 | Anything | Nothing |
| 2 | The hosts on a list | The rule and the proxy, with your list |
| 3 | Only the API of its model | The same, with that one host on the list |
| 4 | Nothing outside the machine; the model runs on it | The rule without port 3128, and the limit on Ollama |

## In the agent's own settings

- **Claude Code**: `claude-code/managed-settings.json` lets commands reach only the
  hosts in `allowedDomains`. With `failIfUnavailable`, Claude Code stops when its sandbox
  cannot start; without it, commands then run outside the sandbox. The limit covers shell
  commands only: web tools, hooks and MCP servers
  [connect on their own](https://code.claude.com/docs/en/sandbox-reference).
- **Codex**: `codex/config.toml` sets `network_access = false`, so commands have no
  network. A `default_permissions` profile replaces that setting and has network rules
  of its own.

## On Linux: an account with no open network

Processes of the account `ai-agent` can then connect to two ports on the same machine:

- 3128, where the Squid proxy passes HTTPS on to the hosts on your list;
- 11434, where Ollama answers.

Everything else is refused and logged, whichever program tries. Other accounts are not
affected. CI installs the same files on Ubuntu 24.04 and 26.04 and tests them against
real traffic (`.github/workflows/egress.yml`). Start in the folder `configs/linux/`.

**1. The account.** Do not add it to the groups `sudo`, `wheel`, `docker`, `lxd` or
`libvirt`: each of them leads to root, and root can remove the rule. Do not give it
subordinate user IDs in `/etc/subuid` either, because the rule would not know them.

```sh
sudo useradd --system --create-home --shell /bin/bash ai-agent
```

**2. The rule.**

```sh
sudo install -D -m 0644 nftables/secure-ai-egress.nft /etc/nftables.d/secure-ai-egress.nft
sudo install -m 0644 systemd/secure-ai-egress.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now secure-ai-egress
```

**3. The proxy.** This replaces Squid's configuration, so do it only where Squid has no
other job.

```sh
sudo apt-get install squid    # Fedora, RHEL: sudo dnf install squid
sudo cp -p /etc/squid/squid.conf /etc/squid/squid.conf.before
sudo install -m 0644 squid/secure-ai-egress.conf /etc/squid/squid.conf
sudo install -m 0644 squid/secure-ai-allowed-hosts.txt /etc/squid/
sudo squid -k parse && sudo systemctl enable squid && sudo systemctl restart squid
```

**4. Try it.** `example.com` is on the list as a placeholder.

```sh
# On the list: 200
sudo -u ai-agent curl -sS -o /dev/null -w '%{http_code}\n' -x http://127.0.0.1:3128 https://example.com/
# Not on the list: the proxy answers 403
sudo -u ai-agent curl -sS -x http://127.0.0.1:3128 https://example.org/
# Around the proxy: no connection
sudo -u ai-agent curl -sS -m 10 https://example.com/
# SAIT-OVL-03
sait check --layer overlay
```

**5. The agent.** Start a shell as the account, tell programs about the proxy, and give
the account its own copy of your project.

```sh
sudo -iu ai-agent
export HTTPS_PROXY=http://127.0.0.1:3128 HTTP_PROXY=http://127.0.0.1:3128
export NO_PROXY=localhost,127.0.0.1,::1
```

- To keep the two `export` lines, add them to `~/.profile` in the account's home folder.
- A program that ignores them has no network. Git works over HTTPS, not over SSH.
- Claude Code's sandbox passes commands on through a proxy of its own, on a port that
  changes, and the rule refuses that port. Let it use Squid instead, so that one list
  decides for everything: `"sandbox": { "network": { "httpProxyPort": 3128 } }`, in the
  managed settings where those set `allowManagedDomainsOnly`.
- When the agent starts a server and then connects to it, for a test for example, add
  that port to `agent_ports`. Inside Claude Code's sandbox this is not needed: each
  command has a loopback of its own there.

**6. Your list.** Replace `example.com` in `/etc/squid/secure-ai-allowed-hosts.txt` with
the hosts your agent needs. After you add a host, run `sudo systemctl reload squid`. After
you remove one, run `sudo systemctl restart squid`: a reload keeps open connections.

**7. A local model.** Pull your models first. Then take Ollama off the network:

```sh
sudo mkdir -p /etc/systemd/system/ollama.service.d
sudo install -m 0644 systemd/ollama.service.d/*.conf /etc/systemd/system/ollama.service.d/
sudo systemctl daemon-reload && sudo systemctl restart ollama
```

## What you will see

- `sait check` (SAIT-OVL-03) reads Codex's setting, the limits on Ollama and whether the
  rule is in force. As root it also looks at the rule itself. It does not read Claude
  Code's network settings.
- The proxy's log names every host that was asked for:
  `sudo grep DENIED /var/log/squid/access.log`
- The kernel's log shows attempts to go around the proxy, at most ten a minute after the
  first twenty: `sudo journalctl -k -g 'sait-egress refused'`

A refusal you did not expect deserves a look. It can be a tool that needs another host,
or an agent that follows somebody else's instructions.

## What still gets out

- **Data sent to a host on the list**, also to an account there that is not yours. Keep
  the list short.
- **Requests behind a shared front.** The proxy sees the name that is asked for, not the
  encrypted request. Where one delivery network serves an allowed site and others, a
  request can name the first and reach another (domain fronting).
- **What other services do for the agent.** The rule goes by account, and they have
  their own. systemd-resolved looks up any name for any account that asks it directly,
  and a name can carry data. A mail server on the machine may send mail.
- **Anything, for root.**

A container or virtual machine that can reach only the proxy also closes the third gap.
The rule says nothing about files: the agent reads what its account may read.

## When the limit is not in force

- If an account in `agent_users` does not exist, loading fails and nobody is limited.
  `systemctl status secure-ai-egress` and `sait check` say so.
- `nft flush ruleset`, and the first start of `nftables.service`, remove the rule while
  the service still counts as active. `sudo systemctl reload-or-restart secure-ai-egress`
  loads it again.
- systemd ignores `IPAddressDeny` where the kernel or a container
  [does not support it](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html).
  The journal says so when Ollama starts.

## Taking it back

```sh
sudo systemctl disable --now secure-ai-egress
sudo rm /etc/systemd/system/secure-ai-egress.service /etc/nftables.d/secure-ai-egress.nft
sudo mv /etc/squid/squid.conf.before /etc/squid/squid.conf
sudo systemctl restart squid    # or remove the package
sudo rm /etc/systemd/system/ollama.service.d/60-no-egress.conf
sudo systemctl daemon-reload && sudo systemctl restart ollama
```

## macOS and Windows

- **macOS** has no supported way to do this for one account. Its firewall looks at
  incoming connections only, and Apple says that
  [Packet Filter is not an API](https://developer.apple.com/documentation/technotes/tn3165-packet-filter-is-not-api).
  Use the agent's own sandbox, or run the agent in a Linux virtual machine.
- **Windows**: run the agent in a Linux virtual machine. WSL 2 was not tested. There,
  Windows programs started from Linux are outside the rule; `enabled=false` under
  `[interop]` in [`/etc/wsl.conf`](https://learn.microsoft.com/en-us/windows/wsl/wsl-config)
  switches that off.
