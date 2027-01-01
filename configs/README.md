# Reference configurations

Settings for each platform that implement the catalogue's controls. **Nothing here
is applied automatically**: `sait` and the desktop app only read and report. Review
each file, change the placeholders (`example.com`, the identifier prefix
`com.github.robs96.secure-ai-theory`), test on one machine, then deploy through your
management tooling.

| Folder | Platform | Format | Automated evidence |
|---|---|---|---|
| [`macos/`](macos/) | macOS 15 and 26 | Configuration profile + declarative (DDM) JSON | `sait check` |
| [`ios/`](ios/) | iOS and iPadOS 18 and 26 | Configuration profile + DDM JSON | MDM inventory |
| [`windows/`](windows/) | Windows 11 24H2 and later | `.reg` (same keys as Intune and Group Policy) | `sait check` |
| [`linux/`](linux/) | Debian, Ubuntu, Fedora, RHEL | OpenSSL, OpenSSH, sysctl, systemd, nftables, Squid | `sait check` |
| [`android/`](android/) | Android 12 and later (some fields 15+) | Android Management API policy JSON | EMM compliance report |
| [`edge/`](edge/) | Websites and AI APIs | robots.txt, security.txt, nginx, Caddy, Cloudflare | `sait site` |
| [`agents/`](agents/) | Claude Code, Codex, MCP servers | JSON, TOML, checklist, network guide | `sait check` |

## Validation in CI

Every pull request checks that:

- the Apple profiles are well-formed property lists without XML comments, and every
  payload has `PayloadVersion` 1;
- every JSON and TOML file parses;
- `nginx -t` accepts the nginx file;
- the network limits for agents hold against real traffic, on Ubuntu 24.04 and 26.04
  (when they change, and weekly);
- each `.reg` file starts with the registry editor header.

The desktop app (`sait-gui`) embeds every file in this folder, and a test fails when a
file is added here but not to the app's list, so the app always shows the full set.

## Tiers

The files describe a **baseline**: settings almost every organization can adopt.
Where a stricter **high** tier exists (for example
`macos/ddm/intelligence.settings.high.json`, the CNSA OpenSSL profile, or the FIPS
`.reg`), the file name says so. These are design targets, not certifications: see
[`../docs/compliance/README.md`](../docs/compliance/README.md).
