//! Pure parsers for operating-system tool output.
//!
//! Every parser is platform-independent and unit-tested against recorded
//! output, so the Linux and Windows logic is exercised on every runner, not
//! only on the platform it describes. A parser returns `None` when it cannot
//! recognise its input: the caller turns that into SKIP, never into FAIL.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Where a listening socket accepts connections from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// Only this machine (127.0.0.0/8, ::1).
    Loopback,
    /// Every interface (0.0.0.0, ::, *).
    Wildcard,
    /// One specific non-loopback address (still reachable from the network).
    Specific,
}

/// A listening TCP socket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listener {
    /// Local address as printed.
    pub addr: String,
    /// Local port.
    pub port: u16,
    /// Reachability.
    pub scope: Scope,
}

/// Classify a printed local address.
#[must_use]
pub fn classify_addr(addr: &str) -> Scope {
    let a = addr.trim().trim_start_matches('[').trim_end_matches(']');
    let a = a.split('%').next().unwrap_or(a);
    match a {
        "*" | "0.0.0.0" | "::" | "0:0:0:0:0:0:0:0" => return Scope::Wildcard,
        "localhost" | "::1" => return Scope::Loopback,
        _ => {}
    }
    if let Ok(v4) = a.parse::<Ipv4Addr>() {
        return if v4.is_loopback() {
            Scope::Loopback
        } else if v4.is_unspecified() {
            Scope::Wildcard
        } else {
            Scope::Specific
        };
    }
    if let Ok(v6) = a.parse::<Ipv6Addr>() {
        if v6.is_loopback() {
            return Scope::Loopback;
        }
        if v6.is_unspecified() {
            return Scope::Wildcard;
        }
        if let Some(v4) = v6.to_ipv4_mapped() {
            return if v4.is_loopback() {
                Scope::Loopback
            } else {
                Scope::Specific
            };
        }
    }
    Scope::Specific
}

/// `netstat -an -p tcp` on macOS / BSD.
#[must_use]
pub fn macos_netstat(out: &str) -> Vec<Listener> {
    out.lines()
        .filter(|l| l.starts_with("tcp") && l.contains("LISTEN"))
        .filter_map(|l| {
            let local = l.split_whitespace().nth(3)?;
            let (addr, port) = local.rsplit_once('.')?;
            Some(Listener {
                addr: addr.to_owned(),
                port: port.parse().ok()?,
                scope: classify_addr(addr),
            })
        })
        .collect()
}

/// `netstat -an -p TCP` / `-p TCPv6` on Windows. Listening sockets are
/// recognised by their foreign address (`0.0.0.0:0` / `[::]:0`), which does
/// not depend on the display language.
#[must_use]
pub fn windows_netstat(out: &str) -> Vec<Listener> {
    out.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 3 || !f[0].eq_ignore_ascii_case("TCP") {
                return None;
            }
            if f[2] != "0.0.0.0:0" && f[2] != "[::]:0" {
                return None;
            }
            let (addr, port) = f[1].rsplit_once(':')?;
            let addr = addr.trim_start_matches('[').trim_end_matches(']');
            Some(Listener {
                addr: addr.to_owned(),
                port: port.parse().ok()?,
                scope: classify_addr(addr),
            })
        })
        .collect()
}

/// `/proc/net/tcp` or `/proc/net/tcp6` on Linux (little-endian hosts).
#[must_use]
pub fn proc_net_tcp(content: &str) -> Vec<Listener> {
    content
        .lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() < 4 || f[3] != "0A" {
                return None;
            }
            let (hex_addr, hex_port) = f[1].split_once(':')?;
            let port = u16::from_str_radix(hex_port, 16).ok()?;
            let addr = match hex_addr.len() {
                8 => {
                    let v = u32::from_str_radix(hex_addr, 16).ok()?.swap_bytes();
                    Ipv4Addr::from(v).to_string()
                }
                32 => {
                    let mut bytes = [0u8; 16];
                    for i in 0..4 {
                        let word = u32::from_str_radix(hex_addr.get(i * 8..i * 8 + 8)?, 16).ok()?;
                        bytes[i * 4..i * 4 + 4].copy_from_slice(&word.swap_bytes().to_be_bytes());
                    }
                    Ipv6Addr::from(bytes).to_string()
                }
                _ => return None,
            };
            let scope = classify_addr(&addr);
            Some(Listener { addr, port, scope })
        })
        .collect()
}

/// The device in `findmnt -no SOURCE /`. For a btrfs subvolume or a bind mount findmnt
/// adds the directory in brackets (`/dev/mapper/luks-1[/root]`), which is not part of the
/// device's name.
#[must_use]
pub fn findmnt_device(out: &str) -> &str {
    let source = out.trim();
    match source.split_once("[/") {
        Some((device, directory)) if directory.ends_with(']') => device,
        _ => source,
    }
}

/// `fdesetup status`.
#[must_use]
pub fn fdesetup(out: &str) -> Option<bool> {
    if out.contains("FileVault is On") {
        Some(true)
    } else if out.contains("FileVault is Off") {
        Some(false)
    } else {
        None
    }
}

/// `socketfilterfw --getglobalstate`.
#[must_use]
pub fn socketfilterfw(out: &str) -> Option<bool> {
    let o = out.to_ascii_lowercase();
    if o.contains("disabled") || o.contains("state = 0") {
        Some(false)
    } else if o.contains("enabled") {
        Some(true)
    } else {
        None
    }
}

/// `socketfilterfw --getstealthmode`. macOS 12 prints "Stealth mode enabled";
/// later releases print "Firewall stealth mode is on".
#[must_use]
pub fn socketfilterfw_stealth(out: &str) -> Option<bool> {
    let o = out.to_ascii_lowercase();
    if o.contains("disabled") || o.contains("is off") {
        Some(false)
    } else if o.contains("enabled") || o.contains("is on") {
        Some(true)
    } else {
        None
    }
}

/// `csrutil status`.
#[must_use]
pub fn csrutil(out: &str) -> Option<bool> {
    let line = out
        .lines()
        .find(|l| l.contains("System Integrity Protection status"))?;
    if line.contains("enabled") {
        Some(true)
    } else if line.contains("disabled") {
        Some(false)
    } else {
        None
    }
}

/// `spctl --status`.
#[must_use]
pub fn spctl(out: &str) -> Option<bool> {
    if out.contains("assessments enabled") {
        Some(true)
    } else if out.contains("assessments disabled") {
        Some(false)
    } else {
        None
    }
}

/// Major component of a dotted version (`26.1` → 26).
#[must_use]
pub fn major_version(s: &str) -> Option<u32> {
    s.trim().split('.').next()?.parse().ok()
}

/// A `defaults read` boolean (`1` / `0`, `true` / `false`).
#[must_use]
pub fn defaults_bool(out: &str) -> Option<bool> {
    match out.trim() {
        "1" | "true" | "YES" => Some(true),
        "0" | "false" | "NO" => Some(false),
        _ => None,
    }
}

/// Debian / Ubuntu `20auto-upgrades`.
#[must_use]
pub fn apt_unattended(content: &str) -> Option<bool> {
    for line in content.lines() {
        let l = line.trim();
        if l.starts_with("//") || l.starts_with('#') {
            continue;
        }
        if l.starts_with("APT::Periodic::Unattended-Upgrade") {
            let value = l.split('"').nth(1)?;
            return Some(value.trim() != "0" && !value.trim().is_empty());
        }
    }
    None
}

/// `/etc/ufw/ufw.conf`.
#[must_use]
pub fn ufw_enabled(content: &str) -> Option<bool> {
    content.lines().find_map(|l| {
        let l = l.trim();
        let v = l.strip_prefix("ENABLED=")?;
        Some(v.trim_matches('"').eq_ignore_ascii_case("yes"))
    })
}

/// The `SecureBoot` EFI variable: four attribute bytes, then the value.
#[must_use]
pub fn secure_boot_efivar(bytes: &[u8]) -> Option<bool> {
    bytes.get(4).map(|b| *b == 1)
}

/// One `REG_DWORD` value from `reg query … /v Name`.
#[must_use]
pub fn reg_dword(out: &str, name: &str) -> Option<u32> {
    out.lines().find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() >= 3 && f[0].eq_ignore_ascii_case(name) && f[1] == "REG_DWORD" {
            let hex = f[2].trim_start_matches("0x").trim_start_matches("0X");
            u32::from_str_radix(hex, 16).ok()
        } else {
            None
        }
    })
}

/// One `REG_SZ` value from `reg query … /v Name`.
#[must_use]
pub fn reg_sz(out: &str, name: &str) -> Option<String> {
    out.lines().find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() >= 3 && f[0].eq_ignore_ascii_case(name) && f[1] == "REG_SZ" {
            Some(f[2..].join(" "))
        } else {
            None
        }
    })
}

/// `netsh advfirewall show allprofiles state`: (profiles on, profiles off).
#[must_use]
pub fn netsh_firewall(out: &str) -> Option<(usize, usize)> {
    let (mut on, mut off) = (0, 0);
    for l in out.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() == 2 && f[0].eq_ignore_ascii_case("State") {
            match f[1] {
                "ON" => on += 1,
                "OFF" => off += 1,
                _ => {}
            }
        }
    }
    (on + off > 0).then_some((on, off))
}

/// `System.Volume.BitLockerProtection` from the Shell COM object.
#[must_use]
pub fn bitlocker_protection(out: &str) -> Option<u32> {
    out.trim().parse().ok()
}

/// Which TLS library `openssl version` reports, and its version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsLibrary {
    /// `OpenSSL`, `LibreSSL`, …
    pub name: String,
    /// Major version.
    pub major: u32,
    /// Minor version.
    pub minor: u32,
}

impl TlsLibrary {
    /// OpenSSL 3.5 added ML-KEM, ML-DSA and SLH-DSA and made the hybrid
    /// `X25519MLKEM768` group the TLS 1.3 default.
    #[must_use]
    pub fn has_mlkem(&self) -> bool {
        self.name == "OpenSSL" && (self.major, self.minor) >= (3, 5)
    }
}

/// `openssl version`.
#[must_use]
pub fn openssl_version(out: &str) -> Option<TlsLibrary> {
    let mut f = out.split_whitespace();
    let name = f.next()?.to_owned();
    let ver = f.next()?;
    let mut parts = ver.split(|c: char| !c.is_ascii_digit());
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().and_then(|m| m.parse().ok()).unwrap_or(0);
    Some(TlsLibrary { name, major, minor })
}

/// `ssh -Q kex`: one algorithm per line.
#[must_use]
pub fn ssh_kex(out: &str) -> Vec<String> {
    out.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.contains(' '))
        .map(str::to_owned)
        .collect()
}

/// The first string value of `"key"` in a JSON text. A deliberately small
/// scanner: it reads one known key from a settings file without parsing the
/// rest, so the tool never needs to hold a whole configuration in memory.
#[must_use]
pub fn json_string_field(content: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let mut rest = content;
    while let Some(pos) = rest.find(&needle) {
        let after = rest[pos + needle.len()..].trim_start();
        if let Some(after_colon) = after.strip_prefix(':') {
            let v = after_colon.trim_start();
            if let Some(body) = v.strip_prefix('"') {
                let end = body.find('"')?;
                return Some(body[..end].to_owned());
            }
            return None;
        }
        rest = &rest[pos + needle.len()..];
    }
    None
}

/// A top-level `key = "value"` from a TOML text (before any `[table]`).
#[must_use]
pub fn toml_top_level_string(content: &str, key: &str) -> Option<String> {
    for line in content.lines() {
        let l = line.trim();
        if l.starts_with('[') {
            return None;
        }
        if let Some(rest) = l.strip_prefix(key) {
            let rest = rest.trim_start();
            if let Some(v) = rest.strip_prefix('=') {
                let v = v.trim();
                let v = v.split('#').next().unwrap_or(v).trim();
                return Some(v.trim_matches('"').trim_matches('\'').to_owned());
            }
        }
    }
    None
}

/// The part of a TOML line before its comment.
fn before_comment(line: &str) -> &str {
    let mut quote = None;
    for (i, c) in line.char_indices() {
        match quote {
            None if c == '#' => return &line[..i],
            None if c == '"' || c == '\'' => quote = Some(c),
            Some(q) if q == c => quote = None,
            _ => {}
        }
    }
    line
}

/// A `key = true` or `key = false` of `[table]` in a TOML text, also when it is written
/// as `table.key = …` or `table = { key = … }` above the first table.
#[must_use]
pub fn toml_table_bool(content: &str, table: &str, key: &str) -> Option<bool> {
    let is = |written: &str, name: &str| written.trim().trim_matches(['"', '\'']) == name;
    let mut current: Option<&str> = None;
    let mut in_text = false;
    for line in content.lines() {
        // The lines of a multi-line string may look like settings; they are not.
        let marks = line.matches("\"\"\"").count() + line.matches("'''").count();
        if marks % 2 == 1 {
            in_text = !in_text;
            continue;
        }
        if in_text {
            continue;
        }
        let line = before_comment(line).trim();
        if let Some(header) = line.strip_prefix('[') {
            current = Some(header.trim_end_matches(']'));
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        let value = match current {
            Some(t) => (is(t, table) && is(name, key)).then_some(value),
            None if is(name, table) => value
                .trim()
                .trim_matches(['{', '}'])
                .split(',')
                .filter_map(|pair| pair.split_once('='))
                .find(|(k, _)| is(k, key))
                .map(|(_, v)| v),
            None => name
                .split_once('.')
                .filter(|(t, k)| is(t, table) && is(k, key))
                .map(|_| value),
        };
        match value.map(str::trim) {
            Some("true") => return Some(true),
            Some("false") => return Some(false),
            _ => {}
        }
    }
    None
}

/// One property in the output of `systemctl show`.
#[must_use]
pub fn systemd_property<'a>(out: &'a str, name: &str) -> Option<&'a str> {
    out.lines()
        .filter_map(|l| l.split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.trim())
}

/// Whether `nft list table …` found the table: `None` when it could not look, which
/// only root can.
#[must_use]
pub fn nft_table_present(succeeded: bool, stderr: &str) -> Option<bool> {
    if succeeded {
        Some(true)
    } else if stderr.contains("No such file or directory") {
        Some(false)
    } else {
        None
    }
}

/// Whether an address block, such as `127.0.0.1/32`, holds loopback addresses only.
#[must_use]
pub fn is_loopback_block(block: &str) -> bool {
    let (address, length) = block.split_once('/').unwrap_or((block, "128"));
    let Ok(length) = length.parse::<u8>() else {
        return false;
    };
    match address.parse() {
        Ok(IpAddr::V4(a)) => a.is_loopback() && length >= 8,
        Ok(IpAddr::V6(a)) => a.is_loopback() && length == 128,
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toml_booleans_in_a_table() {
        let get = |text: &str| toml_table_bool(text, "sandbox", "network");
        assert_eq!(get("a = 1\n[sandbox]\nnetwork = true\n"), Some(true));
        assert_eq!(
            get("[ \"sandbox\" ] # mine\nnetwork=false # off\n"),
            Some(false)
        );
        // The same setting in TOML's other two spellings.
        assert_eq!(get("sandbox.network = true\n[x]\n"), Some(true));
        assert_eq!(
            get("sandbox = { roots = [\"/a#b\", \"/c\"], network = true }\n"),
            Some(true)
        );
        // Another table, another key, a comment, or not a boolean.
        for text in [
            "",
            "network = true\n",
            "[other]\nnetwork = true\n",
            "[sandbox.sub]\nnetwork = true\n",
            "[[sandbox]]\nnetwork = true\n",
            "[sandbox]\nnetworks = true\n",
            "[sandbox]\n# network = true\n",
            "[sandbox]\nnetwork = \"true\"\n",
            "[x]\nsandbox.network = true\n",
        ] {
            assert_eq!(get(text), None, "{text}");
        }
        // Text that only looks like the setting.
        let text =
            "notes = \"\"\"\n[sandbox]\nnetwork = true\n\"\"\"\n[sandbox]\nnetwork = false\n";
        assert_eq!(get(text), Some(false));
    }

    #[test]
    fn systemctl_show_properties() {
        let out = "LoadState=loaded\nIPAddressAllow=127.0.0.1/32 ::1/128\nIPAddressDeny=\n";
        let get = |name| systemd_property(out, name);
        assert_eq!(get("LoadState"), Some("loaded"));
        assert_eq!(get("IPAddressAllow"), Some("127.0.0.1/32 ::1/128"));
        assert_eq!(get("IPAddressDeny"), Some(""));
        assert_eq!(get("IPAddress"), None);
    }

    #[test]
    fn nft_table_presence() {
        assert_eq!(nft_table_present(true, ""), Some(true));
        let missing = "Error: No such file or directory\nlist table inet secure_ai_egress\n                ^^^^^^^^^^^^^^^^\n";
        assert_eq!(nft_table_present(false, missing), Some(false));
        // Not root, no support in the kernel, or a message nobody has seen yet.
        for unsure in [
            "Operation not permitted (you must be root)\n",
            "Error: Could not process rule: Operation not supported\n",
            "",
        ] {
            assert_eq!(nft_table_present(false, unsure), None, "{unsure}");
        }
    }

    #[test]
    fn loopback_blocks() {
        for block in ["127.0.0.1/32", "127.0.0.0/8", "::1/128", "127.0.0.1", "::1"] {
            assert!(is_loopback_block(block), "{block}");
        }
        for block in [
            "0.0.0.0/0",
            "::/0",
            "126.0.0.0/7",
            "127.0.0.0/7",
            "::1/64",
            "192.168.1.1/32",
            "fe80::/64",
            "127.0.0.1/x",
            "localhost",
            "",
        ] {
            assert!(!is_loopback_block(block), "{block}");
        }
    }

    #[test]
    fn macos_netstat_listeners() {
        let out = "Active Internet connections (including servers)\n\
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)\n\
tcp4       0      0  *.11434                *.*                    LISTEN\n\
tcp4       0      0  127.0.0.1.1234         *.*                    LISTEN\n\
tcp6       0      0  ::1.8188               *.*                    LISTEN\n\
tcp46      0      0  *.7860                 *.*                    LISTEN\n\
tcp4       0      0  192.168.1.20.8080      *.*                    LISTEN\n\
tcp4       0      0  10.0.0.2.51515         17.1.1.1.443           ESTABLISHED\n";
        let l = macos_netstat(out);
        assert_eq!(l.len(), 5);
        assert_eq!((l[0].port, l[0].scope), (11434, Scope::Wildcard));
        assert_eq!((l[1].port, l[1].scope), (1234, Scope::Loopback));
        assert_eq!((l[2].port, l[2].scope), (8188, Scope::Loopback));
        assert_eq!((l[3].port, l[3].scope), (7860, Scope::Wildcard));
        assert_eq!((l[4].port, l[4].scope), (8080, Scope::Specific));
    }

    #[test]
    fn windows_netstat_listeners_any_language() {
        let out = "\r\nActive Connections\r\n\r\n  Proto  Local Address          Foreign Address        State\r\n\
  TCP    0.0.0.0:11434          0.0.0.0:0              LISTENING\r\n\
  TCP    127.0.0.1:1234         0.0.0.0:0              ABHÖREN\r\n\
  TCP    [::]:7860              [::]:0                 LISTENING\r\n\
  TCP    [::1]:8188             [::]:0                 LISTENING\r\n\
  TCP    10.0.0.5:50000         13.107.4.50:443        ESTABLISHED\r\n";
        let l = windows_netstat(out);
        assert_eq!(l.len(), 4);
        assert_eq!((l[0].port, l[0].scope), (11434, Scope::Wildcard));
        assert_eq!((l[1].port, l[1].scope), (1234, Scope::Loopback));
        assert_eq!((l[2].port, l[2].scope), (7860, Scope::Wildcard));
        assert_eq!((l[3].port, l[3].scope), (8188, Scope::Loopback));
    }

    #[test]
    fn proc_net_tcp_v4_and_v6() {
        let v4 = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 00000000:2CAA 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1 1 0 100 0 0 10 0\n\
   1: 0100007F:04D2 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 2 1 0 100 0 0 10 0\n\
   2: 1401A8C0:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 3 1 0 100 0 0 10 0\n\
   3: 0100007F:9C40 0100007F:2CAA 01 00000000:00000000 00:00000000 00000000  1000        0 4 1 0 100 0 0 10 0\n";
        let l = proc_net_tcp(v4);
        assert_eq!(l.len(), 3);
        assert_eq!((l[0].port, l[0].scope), (11434, Scope::Wildcard));
        assert_eq!(
            (l[1].addr.as_str(), l[1].port, l[1].scope),
            ("127.0.0.1", 1234, Scope::Loopback)
        );
        assert_eq!(
            (l[2].addr.as_str(), l[2].scope),
            ("192.168.1.20", Scope::Specific)
        );

        let v6 = "  sl  local_address                         remote_address                        st\n\
   0: 00000000000000000000000000000000:1EB4 00000000000000000000000000000000:0000 0A\n\
   1: 00000000000000000000000001000000:1FFC 00000000000000000000000000000000:0000 0A\n";
        let l = proc_net_tcp(v6);
        assert_eq!(l.len(), 2);
        assert_eq!((l[0].port, l[0].scope), (7860, Scope::Wildcard));
        assert_eq!(
            (l[1].addr.as_str(), l[1].port, l[1].scope),
            ("::1", 8188, Scope::Loopback)
        );
    }

    #[test]
    fn address_classification() {
        assert_eq!(classify_addr("*"), Scope::Wildcard);
        assert_eq!(classify_addr("[::]"), Scope::Wildcard);
        assert_eq!(classify_addr("127.0.0.53"), Scope::Loopback);
        assert_eq!(classify_addr("::ffff:127.0.0.1"), Scope::Loopback);
        assert_eq!(classify_addr("fe80::1%lo0"), Scope::Specific);
        assert_eq!(classify_addr("10.1.2.3"), Scope::Specific);
    }

    #[test]
    fn macos_tool_outputs() {
        assert_eq!(fdesetup("FileVault is On.\n"), Some(true));
        assert_eq!(fdesetup("FileVault is Off.\n"), Some(false));
        assert_eq!(fdesetup("Error: ..."), None);
        assert_eq!(
            socketfilterfw("Firewall is enabled. (State = 1)\n"),
            Some(true)
        );
        assert_eq!(
            socketfilterfw("Firewall is disabled. (State = 0)\n"),
            Some(false)
        );
        for (out, expected) in [
            ("Stealth mode enabled \n", Some(true)),
            ("Stealth mode disabled \n", Some(false)),
            ("Firewall stealth mode is on\n", Some(true)),
            ("Firewall stealth mode is off\n", Some(false)),
            ("unexpected\n", None),
        ] {
            assert_eq!(socketfilterfw_stealth(out), expected, "{out}");
        }
        assert_eq!(
            csrutil("System Integrity Protection status: enabled.\n"),
            Some(true)
        );
        assert_eq!(
            csrutil("System Integrity Protection status: disabled.\n"),
            Some(false)
        );
        assert_eq!(spctl("assessments enabled\n"), Some(true));
        assert_eq!(spctl("assessments disabled\n"), Some(false));
        assert_eq!(major_version("26.1.2\n"), Some(26));
        assert_eq!(defaults_bool("1\n"), Some(true));
        assert_eq!(defaults_bool("0"), Some(false));
        assert_eq!(
            defaults_bool("The domain/default pair does not exist"),
            None
        );
    }

    #[test]
    fn findmnt_names_the_root_device() {
        assert_eq!(findmnt_device("/dev/nvme0n1p2\n"), "/dev/nvme0n1p2");
        assert_eq!(findmnt_device("overlay\n"), "overlay");
        // On btrfs, findmnt adds the subvolume in brackets: Fedora, then openSUSE.
        assert_eq!(
            findmnt_device("/dev/mapper/luks-6f1c2a[/root]\n"),
            "/dev/mapper/luks-6f1c2a"
        );
        assert_eq!(
            findmnt_device("/dev/mapper/cr_root[/@/.snapshots/1/snapshot]\n"),
            "/dev/mapper/cr_root"
        );
        assert_eq!(findmnt_device("/dev/sda2[/@]\n"), "/dev/sda2");
    }

    #[test]
    fn linux_config_files() {
        let apt = "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n";
        assert_eq!(apt_unattended(apt), Some(true));
        assert_eq!(
            apt_unattended("APT::Periodic::Unattended-Upgrade \"0\";"),
            Some(false)
        );
        assert_eq!(apt_unattended("// nothing\n"), None);
        assert_eq!(
            ufw_enabled("# comment\nENABLED=yes\nLOGLEVEL=low\n"),
            Some(true)
        );
        assert_eq!(ufw_enabled("ENABLED=no\n"), Some(false));
        assert_eq!(secure_boot_efivar(&[6, 0, 0, 0, 1]), Some(true));
        assert_eq!(secure_boot_efivar(&[6, 0, 0, 0, 0]), Some(false));
        assert_eq!(secure_boot_efivar(&[6, 0]), None);
    }

    #[test]
    fn windows_tool_outputs() {
        let reg = "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State\r\n    UEFISecureBootEnabled    REG_DWORD    0x1\r\n";
        assert_eq!(reg_dword(reg, "UEFISecureBootEnabled"), Some(1));
        assert_eq!(reg_dword(reg, "Other"), None);
        let sz = "    CurrentBuild    REG_SZ    26100\r\n";
        assert_eq!(reg_sz(sz, "CurrentBuild").as_deref(), Some("26100"));
        let fw = "Domain Profile Settings:\r\n----\r\nState                                 ON\r\n\r\nPrivate Profile Settings:\r\nState                                 ON\r\n\r\nPublic Profile Settings:\r\nState                                 OFF\r\nOk.\r\n";
        assert_eq!(netsh_firewall(fw), Some((2, 1)));
        assert_eq!(netsh_firewall("nothing"), None);
        assert_eq!(bitlocker_protection("1\r\n"), Some(1));
        assert_eq!(bitlocker_protection(""), None);
    }

    #[test]
    fn tls_library_versions() {
        let o = openssl_version("OpenSSL 3.5.4 30 Sep 2025 (Library: OpenSSL 3.5.4 30 Sep 2025)\n")
            .unwrap();
        assert!(o.has_mlkem());
        assert!(
            openssl_version("OpenSSL 4.1.0 23 Oct 2026")
                .unwrap()
                .has_mlkem()
        );
        assert!(
            !openssl_version("OpenSSL 3.0.13 30 Jan 2024")
                .unwrap()
                .has_mlkem()
        );
        let l = openssl_version("LibreSSL 3.3.6\n").unwrap();
        assert_eq!((l.name.as_str(), l.major, l.minor), ("LibreSSL", 3, 3));
        assert!(!l.has_mlkem());
        assert_eq!(openssl_version(""), None);
    }

    #[test]
    fn ssh_kex_list() {
        let k = ssh_kex("curve25519-sha256\nmlkem768x25519-sha256\nsntrup761x25519-sha512\n");
        assert!(k.iter().any(|a| a == "mlkem768x25519-sha256"));
        assert_eq!(k.len(), 3);
    }

    #[test]
    fn small_config_readers() {
        let json = r#"{ "permissions": { "allow": [], "defaultMode" : "bypassPermissions" } }"#;
        assert_eq!(
            json_string_field(json, "defaultMode").as_deref(),
            Some("bypassPermissions")
        );
        assert_eq!(json_string_field(json, "missing"), None);
        // A key that appears as a value first is skipped.
        let tricky = r#"{"note": "defaultMode", "defaultMode": "default"}"#;
        assert_eq!(
            json_string_field(tricky, "defaultMode").as_deref(),
            Some("default")
        );
        let toml = "model = \"x\"\napproval_policy = \"never\" # yolo\nsandbox_mode = 'danger-full-access'\n[profiles.safe]\napproval_policy = \"on-request\"\n";
        assert_eq!(
            toml_top_level_string(toml, "approval_policy").as_deref(),
            Some("never")
        );
        assert_eq!(
            toml_top_level_string(toml, "sandbox_mode").as_deref(),
            Some("danger-full-access")
        );
        assert_eq!(
            toml_top_level_string("[t]\nsandbox_mode = \"x\"", "sandbox_mode"),
            None
        );
    }
}
