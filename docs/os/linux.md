# Linux guide

Distributions differ, so this guide names the common tools for the Debian/Ubuntu and
Fedora/RHEL families. The ready-made drop-in files are in `configs/linux/`, and the
[configuration README](../../configs/linux/README.md) says where each one goes and which
versions it needs.

## Check first

Run `sait check`. Some checks read files only root can read and show SKIP otherwise;
`sudo sait check` gives the complete answer.

## Settings to make

| Protection | How | Control |
|---|---|---|
| Disk encryption | Choose LUKS encryption when you install; it is hard to add later | SAI-C-03 |
| Firewall | `ufw enable` (Ubuntu) or `firewalld` (Fedora, RHEL), denying inbound by default | SAI-C-04 |
| Automatic security updates | `unattended-upgrades` (Debian, Ubuntu) or `dnf-automatic` (Fedora, RHEL) | SAI-C-05 |
| Secure Boot and mandatory access control | Leave Secure Boot on; keep AppArmor or SELinux enforcing | SAI-C-06 |
| Kernel hardening | `configs/linux/sysctl.d/90-secure-ai.conf` | SAI-C-06 |

## Post-quantum

- **TLS:** OpenSSL 3.5 and later support ML-KEM. Including
  `configs/linux/openssl/secure-ai-pq.cnf` from the system `openssl.cnf` puts the hybrid
  groups first for every program that uses the system defaults. Use
  `secure-ai-pq-cnsa.cnf` only on systems that must meet CNSA 2.0.
- **SSH:** OpenSSH 9.9 and later support `mlkem768x25519-sha256`, the default from 10.0.
  The drop-ins in `sshd_config.d/` and `ssh_config.d/` prefer it and remove weak
  algorithms. Run `sshd -t` before you restart the server.
- **System crypto policies:** Fedora and RHEL set TLS groups system-wide through
  `update-crypto-policies`. Use their post-quantum policy module rather than the OpenSSL
  include, so the two do not fight.

## AI tools

- **Keys and tokens (SAI-C-07).** Keep AI provider keys out of `~/.bashrc`,
  `~/.profile` and systemd unit `Environment=` lines. Use the desktop keyring, a
  credential file readable only by you, or `systemd-creds` for services.
- **Local models (SAI-O-12).** `configs/linux/systemd/ollama.service.d/50-secure-ai.conf`
  keeps Ollama on loopback and adds systemd sandboxing. Bind llama.cpp's server and vLLM
  to `127.0.0.1`, and put an authenticating proxy in front if other machines need them.
- **Agents (SAI-O-04).** Run coding agents with their sandbox on, or inside a container
  or virtual machine, and keep their configuration in `configs/agents/` form.
- **Network limits (SAI-O-14).** Give agents an account of their own that reaches only an
  allow-list proxy and the local model. `configs/agents/egress.md` has the steps, and
  `60-no-egress.conf` takes Ollama off the network once its models are pulled.
