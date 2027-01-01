# Linux reference configuration

Read-only evidence: `sait check` (LUKS, firewall, unattended upgrades, Secure Boot
and LSM, FIPS, local model listeners, network limits for agents, OpenSSL and SSH
post-quantum support).

| File | Install to | What it does | Controls |
|---|---|---|---|
| `openssl/secure-ai-pq.cnf` | included from the system `openssl.cnf` | TLS 1.2+ system default, hybrid ML-KEM groups first | SAI-U-02, SAI-U-10 |
| `openssl/secure-ai-pq-cnsa.cnf` | same, CNSA 2.0 systems only | TLS 1.3 only, `SecP384r1MLKEM1024:MLKEM1024:secp384r1`, AES-256-GCM | SAI-U-01, SAI-U-02 |
| `sshd_config.d/50-secure-ai.conf` | `/etc/ssh/sshd_config.d/` | ML-KEM hybrid key exchange, AEAD ciphers, keys only, no forwarding | SAI-U-03, SAI-O-04 |
| `ssh_config.d/50-secure-ai.conf` | `/etc/ssh/ssh_config.d/` or `~/.ssh/config` | The same algorithms for the client; no agent forwarding | SAI-U-03 |
| `sysctl.d/90-secure-ai.conf` | `/etc/sysctl.d/` | Kernel pointer and log hiding, no unprivileged eBPF, ptrace scope, network hardening | SAI-C-06 |
| `systemd/ollama.service.d/50-secure-ai.conf` | `/etc/systemd/system/ollama.service.d/` | Ollama on loopback only, plus systemd sandboxing | SAI-O-12, SAI-O-04 |
| `systemd/ollama.service.d/60-no-egress.conf` | same | Ollama connects to nothing outside the machine; `ollama pull` stops working while it is there | SAI-O-14 |
| `nftables/secure-ai-egress.nft` | `/etc/nftables.d/` | The account `ai-agent` reaches the proxy and Ollama on this machine, and nothing else | SAI-O-14 |
| `systemd/secure-ai-egress.service` | `/etc/systemd/system/` | Loads that rule before the network starts, and again when `nftables.service` restarts | SAI-O-14 |
| `squid/secure-ai-egress.conf` | `/etc/squid/squid.conf` | A proxy on loopback that passes HTTPS to the hosts on a list and refuses everything else | SAI-O-14 |
| `squid/secure-ai-allowed-hosts.txt` | `/etc/squid/` | That list, with a placeholder | SAI-O-14 |

## Tested

On 2026-12-11, with OpenSSL 4.1.1 and OpenSSH 10.6p2:

- `secure-ai-pq.cnf` negotiated `X25519MLKEM768` over TLS 1.3 with a public server.
- `secure-ai-pq-cnsa.cnf` negotiated TLS 1.3 with `TLS_AES_256_GCM_SHA384`. The path
  fell back to `secp384r1` because the server (behind a TLS-inspecting gateway)
  offered no ML-KEM-1024 group. Expect that fallback until servers add the CNSA groups.
- `sshd -t` accepted `50-secure-ai.conf`, and `ssh -G` resolved the client file.

CI installs the network limits for agents on Ubuntu 24.04 and 26.04 and tries to get past
them, whenever they change and every week (`.github/workflows/egress.yml`).

## Applying

```sh
# OpenSSL 3.5 or later only: older versions reject the ML-KEM group names.
openssl version
sudo install -m 0644 openssl/secure-ai-pq.cnf /etc/ssl/secure-ai-pq.cnf
# Add to the top of /etc/ssl/openssl.cnf (the path varies by distribution):
#   .include /etc/ssl/secure-ai-pq.cnf
openssl s_client -connect example.com:443 -brief </dev/null   # look for X25519MLKEM768

# OpenSSH 9.9 or later only.
ssh -V
sudo install -m 0644 sshd_config.d/50-secure-ai.conf /etc/ssh/sshd_config.d/
sudo sshd -t && sudo systemctl reload ssh   # the unit is sshd on some distributions

sudo install -m 0644 sysctl.d/90-secure-ai.conf /etc/sysctl.d/ && sudo sysctl --system
```

Run `sshd -t` before every reload. If the installed sshd does not know an
algorithm in the list, it refuses to start.

The files for SAI-O-14 belong together. [`../agents/egress.md`](../agents/egress.md) has
the steps, a test, the limits and the way back.

## Distribution notes

- **FIPS**: on RHEL-family systems, use `fips-mode-setup --enable` (or the
  installer's FIPS option) and the system crypto policy (`update-crypto-policies`)
  instead of hand-editing OpenSSL; FIPS mode replaces these algorithm lists. Ubuntu
  Pro provides FIPS-validated packages. `sait` reads `/proc/sys/crypto/fips_enabled`.
- **Crypto policies** (Fedora, RHEL): these distributions set TLS groups system-wide
  through `update-crypto-policies`. Enable ML-KEM with the policy or subpolicy your
  release documents, not with the OpenSSL include, which the policy would override.
- **AppArmor and SELinux**: keep them enforcing. Ubuntu's
  `kernel.apparmor_restrict_unprivileged_userns` also limits sandbox escapes
  through user namespaces.
- **Other model servers**: bind llama.cpp's server with `--host 127.0.0.1` and an
  `--api-key-file`; vLLM with `--host 127.0.0.1 --api-key`; LM Studio's server to
  localhost only. `sait check` flags known model ports listening on every interface.
