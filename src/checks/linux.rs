//! Linux probes: world-readable files under /proc, /sys and /etc first,
//! then unprivileged tools. Anything that needs root is reported as SKIP.

use std::path::Path;

use super::parse::{self, Listener};
use crate::model::{Outcome, Status};
use crate::probe::{self, DEFAULT_TIMEOUT};

fn read(path: &str) -> Option<String> {
    probe::read_text(Path::new(path), 1 << 20)
}

fn tool(name: &str, args: &[&str]) -> Option<String> {
    probe::run(name, args, DEFAULT_TIMEOUT)
        .ok()
        .map(|o| o.stdout)
}

pub fn disk_encryption() -> Outcome {
    let Some(source) = tool("findmnt", &["-no", "SOURCE", "/"]) else {
        return Outcome::skip("findmnt is not available");
    };
    let device = parse::findmnt_device(&source);
    if !device.starts_with("/dev/") {
        return Outcome::skip(format!(
            "root file system is {device}: a container or unusual layout"
        ));
    }
    let Some(chain) = tool("lsblk", &["-rno", "TYPE", "-s", device]) else {
        return Outcome::skip("lsblk is not available");
    };
    let all = tool("lsblk", &["-rno", "TYPE"]).unwrap_or_default();
    super::judge_root_encryption(device, &chain, &all)
}

fn systemctl(verb: &str, unit: &str) -> Option<String> {
    tool("systemctl", &[verb, unit]).map(|s| s.trim().to_owned())
}

pub fn firewall() -> Outcome {
    if let Some(enabled) = read("/etc/ufw/ufw.conf").and_then(|c| parse::ufw_enabled(&c)) {
        return if enabled {
            Outcome::pass("ufw is enabled")
        } else {
            Outcome::fail("ufw is installed but disabled")
        };
    }
    for unit in ["firewalld", "nftables"] {
        if systemctl("is-active", unit).as_deref() == Some("active") {
            return Outcome::pass(format!("{unit} is active"));
        }
    }
    if tool("systemctl", &["--version"]).is_some() {
        Outcome::warn("no active firewall service (ufw, firewalld, nftables) found")
            .detail("rules loaded another way (iptables scripts, a container host) are not visible without root")
    } else {
        Outcome::skip("no systemd: firewall state needs root to read")
    }
}

pub fn auto_updates() -> Outcome {
    if let Some(on) =
        read("/etc/apt/apt.conf.d/20auto-upgrades").and_then(|c| parse::apt_unattended(&c))
    {
        return if on {
            Outcome::pass("unattended-upgrades is enabled")
        } else {
            Outcome::fail("unattended-upgrades is disabled")
        };
    }
    for unit in [
        "dnf5-automatic.timer",
        "dnf-automatic.timer",
        "dnf-automatic-install.timer",
    ] {
        if systemctl("is-enabled", unit).as_deref() == Some("enabled") {
            return Outcome::pass(format!("{unit} is enabled"));
        }
    }
    Outcome::warn("no automatic security update mechanism detected")
        .detail("checked: unattended-upgrades, dnf-automatic / dnf5-automatic timers")
}

pub fn platform_integrity() -> Outcome {
    let efi = Path::new("/sys/firmware/efi").exists();
    let sb =
        std::fs::read("/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c")
            .ok()
            .and_then(|b| parse::secure_boot_efivar(&b));
    let selinux = read("/sys/fs/selinux/enforce").map(|s| s.trim() == "1");
    let apparmor = read("/sys/module/apparmor/parameters/enabled").map(|s| s.trim() == "Y");
    let mac = match (selinux, apparmor) {
        (Some(true), _) => Some("SELinux enforcing"),
        (_, Some(true)) => Some("AppArmor enabled"),
        _ => None,
    };
    let sb_line = match (efi, sb) {
        (false, _) => "UEFI: not booted with UEFI (no Secure Boot)".to_owned(),
        (true, Some(true)) => "UEFI Secure Boot: enabled".to_owned(),
        (true, Some(false)) => "UEFI Secure Boot: DISABLED".to_owned(),
        (true, None) => "UEFI Secure Boot: unknown".to_owned(),
    };
    let mac_line = format!(
        "mandatory access control: {}",
        mac.unwrap_or("none enforcing")
    );
    match (sb, mac) {
        (Some(true), Some(_)) => Outcome::pass("Secure Boot and mandatory access control are on")
            .details([sb_line, mac_line]),
        (Some(false), None) => {
            Outcome::fail("neither Secure Boot nor mandatory access control is on")
                .details([sb_line, mac_line])
        }
        _ => Outcome::warn("platform integrity is partial").details([sb_line, mac_line]),
    }
}

pub fn listeners() -> Result<Vec<Listener>, String> {
    let mut all = Vec::new();
    let mut read_any = false;
    for p in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Some(c) = read(p) {
            read_any = true;
            all.extend(parse::proc_net_tcp(&c));
        }
    }
    if read_any {
        Ok(all)
    } else {
        Err("/proc/net/tcp is not readable".into())
    }
}

/// The units that limit outgoing connections, as far as they are installed.
pub fn egress_units() -> Vec<(Status, String)> {
    let show = |properties, unit| tool("systemctl", &["show", properties, unit]);
    let agents = show(
        "--property=LoadState,ActiveState",
        "secure-ai-egress.service",
    )
    .and_then(|s| super::judge_egress_unit(&s, egress_rule(&s)));
    let ollama = show(
        "--property=LoadState,IPAddressDeny,IPAddressAllow",
        "ollama.service",
    )
    .and_then(|s| super::judge_ollama_unit(&s));
    agents.into_iter().chain(ollama).collect()
}

/// Whether the rule of secure-ai-egress.service is loaded; `None` when only root can
/// tell. Asks only where the unit is installed: `nft` can make the kernel load its
/// module, and `sait` changes nothing.
fn egress_rule(show: &str) -> Option<bool> {
    if parse::systemd_property(show, "LoadState") != Some("loaded") {
        return None;
    }
    let list = ["list", "table", "inet", "secure_ai_egress"];
    let out = probe::run_first(&["/usr/sbin/nft", "nft"], &list, DEFAULT_TIMEOUT).ok()?;
    parse::nft_table_present(out.ok(), &out.stderr)
}

pub fn fips_mode() -> Outcome {
    match read("/proc/sys/crypto/fips_enabled").map(|s| s.trim().to_owned()) {
        Some(v) if v == "1" => Outcome::pass("kernel FIPS mode is enabled"),
        Some(_) => Outcome::warn("kernel FIPS mode is off").detail(
            "required only where FIPS 140-3 validated cryptography is mandated (federal, NSS)",
        ),
        None => Outcome::skip("/proc/sys/crypto/fips_enabled is not present"),
    }
}

pub fn os_tls_pq() -> Outcome {
    Outcome::info(
        "Linux has no single system TLS stack: post-quantum TLS follows the library (see SAIT-UND-01)",
    )
}
