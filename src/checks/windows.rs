//! Windows probes: built-in tools under %SystemRoot%\System32 and registry
//! reads that a standard user may perform.

use super::parse::{self, Listener};
use crate::model::Outcome;
use crate::probe::{self, DEFAULT_TIMEOUT};

fn system32(exe: &str) -> String {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_owned());
    format!("{root}\\System32\\{exe}")
}

fn run(exe: &str, args: &[&str]) -> Result<probe::Output, String> {
    probe::run(&system32(exe), args, DEFAULT_TIMEOUT).map_err(|e| format!("{exe}: {e}"))
}

fn reg_query(key: &str, value: &str) -> Option<String> {
    run("reg.exe", &["query", key, "/v", value])
        .ok()
        .filter(probe::Output::ok)
        .map(|o| o.stdout)
}

pub fn disk_encryption() -> Outcome {
    let ps = system32("WindowsPowerShell\\v1.0\\powershell.exe");
    let script = "(New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive).Self.ExtendedProperty('System.Volume.BitLockerProtection')";
    let out = probe::run(
        &ps,
        &["-NoProfile", "-NonInteractive", "-Command", script],
        DEFAULT_TIMEOUT,
    );
    match out
        .ok()
        .and_then(|o| parse::bitlocker_protection(&o.stdout))
    {
        Some(1 | 6) => Outcome::pass("BitLocker protection is on for the system drive"),
        Some(3) => Outcome::warn("BitLocker is still encrypting the system drive"),
        Some(5) => Outcome::warn("BitLocker protection is suspended on the system drive"),
        Some(0 | 2) => Outcome::fail("BitLocker is off for the system drive"),
        Some(other) => Outcome::skip(format!("unrecognised BitLocker protection state {other}")),
        None => Outcome::skip(
            "could not read BitLocker state (run as administrator: manage-bde -status)",
        ),
    }
}

pub fn firewall() -> Outcome {
    match run(
        "netsh.exe",
        &["advfirewall", "show", "allprofiles", "state"],
    )
    .map(|o| parse::netsh_firewall(&o.stdout))
    {
        Ok(Some((on, 0))) => Outcome::pass(format!(
            "Windows Defender Firewall is on for all {on} profiles"
        )),
        Ok(Some((on, off))) => {
            Outcome::fail(format!("firewall is off for {off} profile(s) ({on} on)"))
        }
        Ok(None) => Outcome::skip("unrecognised netsh output (non-English display language?)"),
        Err(e) => Outcome::skip(e),
    }
}

pub fn auto_updates() -> Outcome {
    let v = reg_query(
        "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU",
        "NoAutoUpdate",
    )
    .and_then(|o| parse::reg_dword(&o, "NoAutoUpdate"));
    match v {
        Some(1) => Outcome::fail("automatic updates are disabled by policy (NoAutoUpdate = 1)"),
        _ => Outcome::pass("automatic updates are not disabled by policy")
            .detail("manage rings and deadlines with Windows Update for Business or Intune"),
    }
}

pub fn platform_integrity() -> Outcome {
    let v = reg_query(
        "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",
        "UEFISecureBootEnabled",
    )
    .and_then(|o| parse::reg_dword(&o, "UEFISecureBootEnabled"));
    match v {
        Some(1) => Outcome::pass("UEFI Secure Boot is enabled"),
        Some(_) => Outcome::fail("UEFI Secure Boot is disabled"),
        None => Outcome::warn("Secure Boot state not found (legacy BIOS boot or virtual machine)"),
    }
}

pub fn listeners() -> Result<Vec<Listener>, String> {
    let mut all = Vec::new();
    for proto in ["TCP", "TCPv6"] {
        let out = run("NETSTAT.EXE", &["-an", "-p", proto])?;
        all.extend(parse::windows_netstat(&out.stdout));
    }
    Ok(all)
}

pub fn fips_mode() -> Outcome {
    let v = reg_query(
        "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\FipsAlgorithmPolicy",
        "Enabled",
    )
    .and_then(|o| parse::reg_dword(&o, "Enabled"));
    super::judge_windows_fips(v)
}

pub fn os_tls_pq() -> Outcome {
    const CURRENT_VERSION: &str = "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
    let build = reg_query(CURRENT_VERSION, "CurrentBuild")
        .and_then(|o| parse::reg_sz(&o, "CurrentBuild"))
        .and_then(|b| b.trim().parse::<u32>().ok());
    // The update revision: the part after the dot in a build such as 26100.8524.
    let revision = reg_query(CURRENT_VERSION, "UBR").and_then(|o| parse::reg_dword(&o, "UBR"));
    // "Client" on Windows 11; "Server" or "Server Core" on Windows Server.
    let server = reg_query(CURRENT_VERSION, "InstallationType")
        .and_then(|o| parse::reg_sz(&o, "InstallationType"))
        .map(|v| v.starts_with("Server"));
    super::judge_windows_tls_pq(build, revision, server)
}
