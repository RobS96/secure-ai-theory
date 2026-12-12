//! macOS probes (absolute tool paths; no privileges needed).

use super::parse::{self, Listener};
use crate::model::Outcome;
use crate::probe::{self, DEFAULT_TIMEOUT};

fn tool(path: &str, args: &[&str]) -> Result<String, String> {
    probe::run(path, args, DEFAULT_TIMEOUT)
        .map(|o| o.combined())
        .map_err(|e| format!("{path}: {e}"))
}

fn first_line(s: &str) -> String {
    s.lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim()
        .to_owned()
}

pub fn disk_encryption() -> Outcome {
    match tool("/usr/bin/fdesetup", &["status"]) {
        Ok(o) => match parse::fdesetup(&o) {
            Some(true) => Outcome::pass("FileVault is on"),
            Some(false) => Outcome::fail("FileVault is off"),
            None => Outcome::skip("could not read FileVault state")
                .detail(format!("fdesetup said: {}", first_line(&o)))
                .detail("inside an application sandbox fdesetup cannot see the boot volume; re-run outside it"),
        },
        Err(e) => Outcome::skip(e),
    }
}

/// `EnableFirewall` from an installed configuration profile, if any.
fn managed_firewall() -> Option<bool> {
    defaults_read(
        "/Library/Managed Preferences/com.apple.security.firewall",
        "EnableFirewall",
    )
}

pub fn firewall() -> Outcome {
    let path = "/usr/libexec/ApplicationFirewall/socketfilterfw";
    let managed = managed_firewall();
    let managed_line = match managed {
        Some(true) => "a configuration profile enforces the firewall (EnableFirewall = 1)",
        Some(false) => "a configuration profile sets EnableFirewall = 0",
        None => "no configuration profile manages the firewall",
    };
    match tool(path, &["--getglobalstate"]).map(|o| parse::socketfilterfw(&o)) {
        Ok(Some(true)) => {
            let stealth = tool(path, &["--getstealthmode"])
                .ok()
                .map(|o| o.to_ascii_lowercase().contains("is on"));
            Outcome::pass("application firewall is on")
                .detail(match stealth {
                    Some(true) => "stealth mode is on",
                    Some(false) => "stealth mode is off (consider turning it on)",
                    None => "stealth mode: unknown",
                })
                .detail(managed_line)
        }
        // A sandboxed caller cannot reach the firewall daemon and is told
        // "disabled". Conflicting evidence is indeterminate, not a failure.
        Ok(Some(false)) if managed == Some(true) => Outcome::skip(
            "socketfilterfw reports the firewall off, but a configuration profile enforces it",
        )
        .detail(
            "this usually means sait is running inside an application sandbox; re-run it outside",
        )
        .detail(managed_line),
        Ok(Some(false)) => Outcome::fail("application firewall is off").detail(managed_line),
        Ok(None) => Outcome::skip("unrecognised socketfilterfw output"),
        Err(e) => Outcome::skip(e),
    }
}

fn defaults_read(domain: &str, key: &str) -> Option<bool> {
    probe::run("/usr/bin/defaults", &["read", domain, key], DEFAULT_TIMEOUT)
        .ok()
        .filter(probe::Output::ok)
        .and_then(|o| parse::defaults_bool(&o.stdout))
}

pub fn auto_updates() -> Outcome {
    let managed = "/Library/Managed Preferences/com.apple.SoftwareUpdate";
    let local = "/Library/Preferences/com.apple.SoftwareUpdate";
    let critical = defaults_read(managed, "CriticalUpdateInstall")
        .map(|v| (v, "MDM"))
        .or_else(|| defaults_read(local, "CriticalUpdateInstall").map(|v| (v, "local setting")));
    let os = defaults_read(managed, "AutomaticallyInstallMacOSUpdates")
        .or_else(|| defaults_read(local, "AutomaticallyInstallMacOSUpdates"));
    let os_line = match os {
        Some(true) => "macOS updates install automatically",
        Some(false) => "macOS updates do not install automatically (security responses still can)",
        None => "automatic macOS update installation not set explicitly",
    };
    match critical {
        Some((true, src)) => Outcome::pass(format!(
            "security responses and system files install automatically ({src})"
        ))
        .detail(os_line),
        Some((false, src)) => Outcome::fail(format!(
            "automatic security responses are turned off ({src})"
        ))
        .detail(os_line),
        None => Outcome::pass(
            "security responses install automatically (macOS default; not overridden)",
        )
        .detail(os_line)
        .detail(
            "declarative software-update management can also enforce this; confirm in your MDM",
        ),
    }
}

pub fn platform_integrity() -> Outcome {
    let sip = tool("/usr/bin/csrutil", &["status"])
        .ok()
        .and_then(|o| parse::csrutil(&o));
    let gk = tool("/usr/sbin/spctl", &["--status"])
        .ok()
        .and_then(|o| parse::spctl(&o));
    let line = |name: &str, v: Option<bool>| match v {
        Some(true) => format!("{name}: enabled"),
        Some(false) => format!("{name}: DISABLED"),
        None => format!("{name}: unknown"),
    };
    let details = [
        line("System Integrity Protection", sip),
        line("Gatekeeper", gk),
    ];
    match (sip, gk) {
        (Some(true), Some(true)) => {
            Outcome::pass("SIP and Gatekeeper are enabled").details(details)
        }
        (Some(false), _) | (_, Some(false)) => {
            Outcome::fail("a platform integrity protection is disabled").details(details)
        }
        _ => Outcome::skip("could not read SIP or Gatekeeper state").details(details),
    }
}

pub fn listeners() -> Result<Vec<Listener>, String> {
    let out = tool("/usr/sbin/netstat", &["-an", "-p", "tcp"])?;
    Ok(parse::macos_netstat(&out))
}

pub fn fips_mode() -> Outcome {
    Outcome::info("macOS has no FIPS switch: Apple's corecrypto modules are FIPS 140-3 validated per OS release")
        .detail("confirm the validation status for this release on Apple's Platform Certifications pages")
}

pub fn os_tls_pq() -> Outcome {
    match tool("/usr/bin/sw_vers", &["-productVersion"]).map(|o| parse::major_version(&o)) {
        Ok(Some(v)) if v >= 26 => Outcome::pass(format!(
            "macOS {v}: URLSession and Network.framework offer X25519MLKEM768 in TLS 1.3 by default"
        )),
        Ok(Some(v)) => Outcome::warn(format!(
            "macOS {v}: system TLS has no hybrid ML-KEM (macOS 26 or later needed)"
        )),
        Ok(None) => Outcome::skip("unrecognised sw_vers output"),
        Err(e) => Outcome::skip(e),
    }
}
