//! Host checks: read-only evidence for the catalogue's controls.
//!
//! A check never changes the machine. It reads files and runs fixed
//! operating-system tools through [`crate::probe`], and it reports an
//! indeterminate state (tool missing, privileges, unsupported platform) as
//! SKIP rather than as a failure.

pub mod parse;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
mod other;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
use linux as platform;
#[cfg(target_os = "macos")]
use macos as platform;
#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
use other as platform;
#[cfg(target_os = "windows")]
use windows as platform;

use std::path::{Path, PathBuf};

use crate::model::{Finding, Layer, Outcome, Status};
use crate::probe::{self, DEFAULT_TIMEOUT};
use parse::{Listener, Scope};

/// What checks may look at. Tests point `home` at a fixture directory.
#[derive(Clone, Debug, Default)]
pub struct Context {
    /// The user's home directory.
    pub home: Option<PathBuf>,
    /// Names (never values) of the environment variables in scope.
    pub env_names: Vec<String>,
}

impl Context {
    /// The running user's context.
    #[must_use]
    pub fn current() -> Self {
        let home =
            std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from);
        let env_names = std::env::vars_os()
            .filter_map(|(k, _)| k.into_string().ok())
            .collect();
        Self { home, env_names }
    }
}

/// A check definition.
pub struct Check {
    /// Identifier, such as `SAIT-CORE-01`.
    pub id: &'static str,
    /// Layer.
    pub layer: Layer,
    /// Title.
    pub title: &'static str,
    /// Catalogue controls this check gives evidence for.
    pub controls: &'static [&'static str],
    /// What to do when it does not pass.
    pub remediation: &'static str,
    /// The check itself.
    pub run: fn(&Context) -> Outcome,
}

/// Every host check, in report order.
pub static CHECKS: &[Check] = &[
    Check {
        id: "SAIT-CORE-01",
        layer: Layer::Core,
        title: "Full-disk encryption",
        controls: &["SAI-C-03"],
        remediation: "Turn on FileVault (macOS), BitLocker (Windows) or LUKS for the root file system (Linux); escrow the recovery key with your MDM.",
        run: |_| platform::disk_encryption(),
    },
    Check {
        id: "SAIT-CORE-02",
        layer: Layer::Core,
        title: "Host firewall",
        controls: &["SAI-C-04"],
        remediation: "Enable the application firewall (macOS), Windows Defender Firewall on every profile, or firewalld / nftables / ufw (Linux).",
        run: |_| platform::firewall(),
    },
    Check {
        id: "SAIT-CORE-03",
        layer: Layer::Core,
        title: "Automatic security updates",
        controls: &["SAI-C-05"],
        remediation: "Enable automatic installation of security responses and OS updates (MDM software-update policy, unattended-upgrades or dnf-automatic, Windows Update for Business).",
        run: |_| platform::auto_updates(),
    },
    Check {
        id: "SAIT-CORE-04",
        layer: Layer::Core,
        title: "Platform integrity (secure boot, code integrity)",
        controls: &["SAI-C-06"],
        remediation: "Keep SIP and Gatekeeper on (macOS); enable UEFI Secure Boot and an enforcing SELinux or AppArmor policy (Linux); enable Secure Boot (Windows).",
        run: |_| platform::platform_integrity(),
    },
    Check {
        id: "SAIT-CORE-05",
        layer: Layer::Core,
        title: "AI provider credentials not exported in the environment",
        controls: &["SAI-C-07"],
        remediation: "Remove API keys from shell profiles; have tools fetch them at use from the OS keychain, a secrets manager or a credential helper, so child processes and process-audit logs never see them.",
        run: env_credentials,
    },
    Check {
        id: "SAIT-CORE-06",
        layer: Layer::Core,
        title: "AI agent and MCP configuration files are private",
        controls: &["SAI-C-08"],
        remediation: "chmod 600 each listed file (and 700 its directory). A writable agent config lets another local user add an MCP server, which is code execution as you.",
        run: agent_config_permissions,
    },
    Check {
        id: "SAIT-OVL-01",
        layer: Layer::Overlay,
        title: "Local model servers bound to loopback only",
        controls: &["SAI-O-12"],
        remediation: "Bind local inference servers to 127.0.0.1 (for example OLLAMA_HOST=127.0.0.1:11434) and put an authenticating reverse proxy in front if remote access is needed.",
        run: |_| model_servers(platform::listeners()),
    },
    Check {
        id: "SAIT-OVL-02",
        layer: Layer::Overlay,
        title: "AI agents keep human approval and sandboxing",
        controls: &["SAI-O-04", "SAI-C-09"],
        remediation: "Do not make bypassed approvals, full-access sandboxes or automated approval (Claude Code's auto mode, Codex's automated reviewer) the default; set approvals_reviewer = \"user\" for Codex, and grant broader rights per task, inside a disposable VM or container.",
        run: agent_approval_mode,
    },
    Check {
        id: "SAIT-OVL-03",
        layer: Layer::Overlay,
        title: "Agents and model servers have no open network access",
        controls: &["SAI-O-14"],
        remediation: "Keep network_access = false for Codex; run agents under an account of their own, limited by the secure-ai-egress rule and an allow-list proxy; and take Ollama off the network with 60-no-egress.conf (configs/agents/egress.md).",
        run: agent_egress,
    },
    Check {
        id: "SAIT-UND-01",
        layer: Layer::Underlay,
        title: "OpenSSL on PATH supports ML-KEM",
        controls: &["SAI-U-02"],
        remediation: "Use OpenSSL 3.5 or later (the 3.5 LTS is supported to 2030-04-08); it negotiates X25519MLKEM768 by default in TLS 1.3.",
        run: |_| openssl_pq(),
    },
    Check {
        id: "SAIT-UND-02",
        layer: Layer::Underlay,
        title: "SSH client offers hybrid post-quantum key exchange",
        controls: &["SAI-U-03"],
        remediation: "Upgrade to OpenSSH 10.0 or later, where mlkem768x25519-sha256 is the default key exchange.",
        run: |_| ssh_pq(),
    },
    Check {
        id: "SAIT-UND-03",
        layer: Layer::Underlay,
        title: "Validated cryptographic module / FIPS mode",
        controls: &["SAI-U-04"],
        remediation: "Where FIPS 140-3 is required: enable the distribution's FIPS mode (Linux); rely on Windows' validated CNG modules, and turn on the legacy FIPS algorithm policy only where a rule names it, because it turns off post-quantum TLS (Windows); or rely on Apple's validated corecrypto (macOS).",
        run: |_| platform::fips_mode(),
    },
    Check {
        id: "SAIT-UND-04",
        layer: Layer::Underlay,
        title: "CNSA 2.0 algorithms self-test",
        controls: &["SAI-U-01"],
        remediation: "Rebuild from a clean, locked source tree; a failure here means the binary or its crypto module is damaged.",
        run: |_| crate::selftest::outcome(),
    },
    Check {
        id: "SAIT-UND-05",
        layer: Layer::Underlay,
        title: "Operating-system TLS stack offers hybrid ML-KEM",
        controls: &["SAI-U-02"],
        remediation: "macOS/iOS 26 offer X25519MLKEM768 by default; on Windows 11 24H2 / Server 2025 install the 2026 update that adds hybrid ML-KEM to Schannel, then turn the groups on (configs/windows/README.md); on Linux see SAIT-UND-01.",
        run: |_| platform::os_tls_pq(),
    },
];

/// Run the checks, optionally limited to one layer, skipping the given ids.
#[must_use]
pub fn run(ctx: &Context, layer: Option<Layer>, skip: &[String]) -> Vec<Finding> {
    CHECKS
        .iter()
        .filter(|c| layer.is_none_or(|l| c.layer == l))
        .map(|c| {
            let outcome = if skip.iter().any(|s| s.eq_ignore_ascii_case(c.id)) {
                Outcome::skip("skipped at the operator's request (--skip)")
            } else {
                (c.run)(ctx)
            };
            Finding {
                id: c.id,
                layer: c.layer,
                title: c.title,
                controls: c.controls,
                remediation: c.remediation,
                outcome,
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Cross-platform checks
// ---------------------------------------------------------------------------

/// Environment variables that carry credentials for AI providers and model
/// hubs. Only the *names* are ever reported.
pub const AI_CREDENTIAL_VARS: &[&str] = &[
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "OPENAI_API_KEY",
    "AZURE_OPENAI_API_KEY",
    "GOOGLE_API_KEY",
    "GEMINI_API_KEY",
    "MISTRAL_API_KEY",
    "COHERE_API_KEY",
    "CO_API_KEY",
    "GROQ_API_KEY",
    "XAI_API_KEY",
    "DEEPSEEK_API_KEY",
    "PERPLEXITY_API_KEY",
    "PPLX_API_KEY",
    "TOGETHER_API_KEY",
    "FIREWORKS_API_KEY",
    "OPENROUTER_API_KEY",
    "REPLICATE_API_TOKEN",
    "HF_TOKEN",
    "HUGGING_FACE_HUB_TOKEN",
    "AWS_BEARER_TOKEN_BEDROCK",
    "VOYAGE_API_KEY",
    "LANGSMITH_API_KEY",
    "PINECONE_API_KEY",
];

fn env_credentials(ctx: &Context) -> Outcome {
    let mut found: Vec<&str> = ctx
        .env_names
        .iter()
        .filter_map(|n| {
            AI_CREDENTIAL_VARS
                .iter()
                .find(|v| v.eq_ignore_ascii_case(n))
                .copied()
        })
        .collect();
    found.sort_unstable();
    found.dedup();
    if found.is_empty() {
        Outcome::pass("no AI provider credential variables in this process environment")
    } else {
        Outcome::warn(format!(
            "{} AI credential variable(s) exported: every child process inherits them",
            found.len()
        ))
        .details(found.iter().map(|n| format!("set: {n} (value not read)")))
    }
}

/// Agent and MCP client configuration files, relative to the home directory.
pub const AGENT_CONFIGS: &[&str] = &[
    ".claude.json",
    ".claude/settings.json",
    ".cursor/mcp.json",
    ".codeium/windsurf/mcp_config.json",
    ".codex/config.toml",
    ".gemini/settings.json",
    ".continue/config.yaml",
    ".continue/config.json",
    ".config/goose/config.yaml",
    ".config/Claude/claude_desktop_config.json",
    ".config/Code/User/mcp.json",
    "Library/Application Support/Claude/claude_desktop_config.json",
    "Library/Application Support/Code/User/mcp.json",
    "AppData/Roaming/Claude/claude_desktop_config.json",
    "AppData/Roaming/Code/User/mcp.json",
];

fn existing_configs(home: &Path) -> Vec<PathBuf> {
    AGENT_CONFIGS
        .iter()
        .map(|rel| home.join(rel))
        .filter(|p| p.is_file())
        .collect()
}

/// Who owns a file or folder, and its mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Access {
    /// Permission bits, with the sticky bit.
    pub mode: u32,
    /// Owner.
    pub uid: u32,
    /// Group.
    pub gid: u32,
}

impl Access {
    /// The permission bits that other accounts can use. A group with the owner's own
    /// number is the owner's private group, which most Linux distributions create for
    /// every user: nobody else is in it, so its bits do not count.
    #[must_use]
    pub fn shared(self) -> u32 {
        self.mode & if self.uid == self.gid { 0o007 } else { 0o077 }
    }

    /// Whether another account can put its own file in the place of one in this folder.
    /// That takes write and search permission on the folder and none on the file; the
    /// sticky bit prevents it.
    #[must_use]
    pub fn lets_others_replace(self) -> bool {
        let s = self.shared();
        self.mode & 0o1000 == 0 && (s & 0o030 == 0o030 || s & 0o003 == 0o003)
    }

    /// Whether another account can get to what is in this folder.
    #[must_use]
    pub fn lets_others_in(self) -> bool {
        self.shared() & 0o011 != 0
    }
}

#[cfg(unix)]
fn access_of(path: &Path) -> Option<Access> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|m| Access {
        mode: m.mode() & 0o1777,
        uid: m.uid(),
        gid: m.gid(),
    })
}

/// The folders on the way to `file`, from the home directory down.
#[cfg(unix)]
fn folders_to<'a>(home: &Path, file: &'a Path) -> Vec<&'a Path> {
    let mut up: Vec<&Path> = file
        .ancestors()
        .skip(1)
        .take_while(|p| p.starts_with(home))
        .collect();
    up.reverse();
    up
}

/// Judge the encryption of the root file system on Linux from `lsblk`'s TYPE column:
/// `chain` lists the root device and every device it sits on, `all` every block device.
/// `lsblk` prints nothing about a device it does not know, such as the host's disk seen
/// from a container; that says nothing about encryption.
#[must_use]
pub fn judge_root_encryption(device: &str, chain: &str, all: &str) -> Outcome {
    let crypt = |types: &str| types.lines().any(|t| t.trim() == "crypt");
    if chain.trim().is_empty() {
        Outcome::skip(format!("lsblk has no information about {device}"))
    } else if crypt(chain) {
        Outcome::pass(format!(
            "root file system ({device}) is on a dm-crypt / LUKS device"
        ))
    } else if crypt(all) {
        Outcome::warn("encrypted block devices exist, but the root file system is not on one")
    } else {
        Outcome::fail("no dm-crypt / LUKS encryption found for the root file system")
    }
}

/// Judge one Unix permission mode for a file that may hold tokens and
/// decides which programs an agent launches.
#[must_use]
pub fn judge_mode(mode: u32) -> Status {
    if mode & 0o022 != 0 {
        Status::Fail
    } else if mode & 0o044 != 0 {
        Status::Warn
    } else {
        Status::Pass
    }
}

fn agent_config_permissions(ctx: &Context) -> Outcome {
    let Some(home) = ctx.home.as_deref() else {
        return Outcome::skip("home directory unknown");
    };
    let files = existing_configs(home);
    if files.is_empty() {
        return Outcome::info("no known AI agent or MCP client configuration found");
    }
    #[cfg(unix)]
    {
        let mut worst = Status::Pass;
        let mut lines = Vec::new();
        for f in &files {
            let mut reachable = true;
            for folder in folders_to(home, f) {
                let Some(a) = access_of(folder) else {
                    continue;
                };
                if reachable && a.lets_others_replace() {
                    worst = Status::Fail;
                    let shown = match folder.strip_prefix(home) {
                        Ok(rel) if !rel.as_os_str().is_empty() => format!("~/{}", rel.display()),
                        _ => "~".to_owned(),
                    };
                    let line = format!(
                        "FAIL {shown} mode {:03o}: others can replace the files in this folder",
                        a.mode
                    );
                    if !lines.contains(&line) {
                        lines.push(line);
                    }
                }
                reachable &= a.lets_others_in();
            }
            let rel = f.strip_prefix(home).unwrap_or(f).display().to_string();
            match access_of(f) {
                Some(a) => {
                    let (s, note) = if reachable {
                        (judge_mode(a.shared()), "")
                    } else {
                        (Status::Pass, ", in a private folder")
                    };
                    worst = worst.max(s);
                    lines.push(format!("{} ~/{rel} mode {:03o}{note}", s.as_str(), a.mode));
                }
                None => lines.push(format!("SKIP ~/{rel} (unreadable metadata)")),
            }
        }
        let summary = match worst {
            Status::Pass => format!(
                "{} agent configuration file(s), none readable by others",
                files.len()
            ),
            Status::Warn => "agent configuration readable by other local users".to_owned(),
            _ => "other local users can change agent configuration".to_owned(),
        };
        Outcome::new(worst, summary).details(lines)
    }
    #[cfg(not(unix))]
    {
        Outcome::skip("Windows ACLs are not evaluated; review with `icacls`")
            .details(files.iter().map(|f| format!("present: {}", f.display())))
    }
}

/// Local inference servers by default port. `true` marks a port that is
/// specific to an AI server, `false` a common default shared with other
/// software (reported as WARN rather than FAIL).
pub const AI_PORTS: &[(u16, &str, bool)] = &[
    (11434, "Ollama", true),
    (1234, "LM Studio", true),
    (7860, "Gradio / text-generation-webui", true),
    (8188, "ComfyUI", true),
    (4891, "GPT4All API server", true),
    (39281, "Jan", true),
    (1337, "Jan (older releases)", true),
    (5001, "KoboldCpp", true),
    (30000, "SGLang", true),
    (8000, "vLLM (also a common web default)", false),
    (
        8080,
        "llama.cpp server / LocalAI (also a common web default)",
        false,
    ),
];

/// Judge a set of listening sockets against [`AI_PORTS`].
#[must_use]
pub fn judge_listeners(listeners: &[Listener]) -> Outcome {
    let mut worst = Status::Pass;
    let mut lines = Vec::new();
    for l in listeners {
        let Some((_, label, specific)) = AI_PORTS.iter().find(|(p, _, _)| *p == l.port) else {
            continue;
        };
        let s = match (l.scope, specific) {
            (Scope::Loopback, _) => Status::Pass,
            (_, true) => Status::Fail,
            (_, false) => Status::Warn,
        };
        worst = worst.max(s);
        let reach = match l.scope {
            Scope::Loopback => "loopback only",
            Scope::Wildcard => "ALL interfaces",
            Scope::Specific => "a network interface",
        };
        lines.push(format!(
            "{} port {} ({label}) on {} — {reach}",
            s.as_str(),
            l.port,
            l.addr
        ));
    }
    lines.sort();
    lines.dedup();
    let summary = match worst {
        Status::Pass if lines.is_empty() => "no known local model server is listening".to_owned(),
        Status::Pass => "local model servers listen on loopback only".to_owned(),
        Status::Warn => {
            "a common model-server port is reachable from the network: confirm what it is"
                .to_owned()
        }
        _ => "a local model server is reachable from the network without authentication".to_owned(),
    };
    Outcome::new(worst, summary).details(lines)
}

fn model_servers(listeners: Result<Vec<Listener>, String>) -> Outcome {
    match listeners {
        Ok(l) => judge_listeners(&l),
        Err(e) => Outcome::skip(format!("could not list listening sockets: {e}")),
    }
}

/// The value [`judge_agent_settings`] receives for a setting the user's file leaves out.
pub const NOT_SET: &str = "(not set)";

/// Judge Windows' legacy FIPS switch (`FipsAlgorithmPolicy\Enabled`).
///
/// Microsoft no longer recommends the switch: its validated CNG modules do not need
/// it to operate with FIPS approval, and it turns off Schannel's hybrid ML-KEM
/// groups and X25519 (Microsoft Learn, "TLS Supported Groups", updated 2026-12-17).
/// So "off" is information, not a warning.
#[must_use]
pub fn judge_windows_fips(enabled: Option<u32>) -> Outcome {
    match enabled {
        Some(1) => Outcome::pass("the legacy FIPS algorithm policy is enabled").detail(
            "it also turns off Schannel's hybrid ML-KEM key exchange and X25519 for TLS; \
             Microsoft no longer recommends the switch, so keep it only where a regulation names it",
        ),
        Some(_) | None => Outcome::info("the legacy FIPS algorithm policy is off").detail(
            "Windows' validated CNG modules operate with FIPS approval without it, and \
             Microsoft no longer recommends it; it would turn off post-quantum TLS in Schannel",
        ),
    }
}

/// The first update that adds hybrid ML-KEM key exchange to Schannel, per build:
/// (build, Windows Server, first update revision, update). From Microsoft's "Windows,
/// TLS 1.3 and Post Quantum Crypto FAQ" (version 2.0, 2026-09-28). Windows Server 2025
/// shares build 26100 with Windows 11 24H2 but numbers its update revisions separately.
const SCHANNEL_MLKEM_UPDATES: &[(u32, bool, u32, &str)] = &[
    (26100, false, 8524, "KB5089573"),
    (26200, false, 8524, "KB5089573"),
    (28000, false, 2340, "KB5095091"),
    (26100, true, 33158, "KB5099536"),
];

/// Judge whether a Windows build has Schannel's hybrid ML-KEM groups: the build
/// number, its update revision (`UBR`), and whether it is Windows Server (`None` when
/// the installation type could not be read).
#[must_use]
pub fn judge_windows_tls_pq(
    build: Option<u32>,
    revision: Option<u32>,
    server: Option<bool>,
) -> Outcome {
    const TURN_ON: &str = "the groups ship off by default; turn them on as configs/windows/README.md \
                           shows, then check with `sait site` against a server you control";
    let Some(b) = build else {
        return Outcome::skip("could not read the Windows build number");
    };
    if b < 26100 {
        return Outcome::warn(format!(
            "build {b}: this Windows release has no ML-KEM in Schannel"
        ));
    }
    let rows: Vec<&(u32, bool, u32, &str)> = SCHANNEL_MLKEM_UPDATES
        .iter()
        .filter(|row| row.0 == b && server.is_none_or(|s| s == row.1))
        .collect();
    let [row] = rows.as_slice() else {
        if rows.is_empty() {
            return Outcome::info(format!(
                "build {b}: not in Microsoft's list of updates that add hybrid ML-KEM to Schannel"
            ))
            .detail(
                "configs/windows/README.md lists those updates and shows how to turn the groups on",
            );
        }
        return Outcome::info(format!(
            "build {b}: whether Schannel has hybrid ML-KEM depends on the edition, which could not be read"
        ))
        .detail("Windows 11 has it from build 26100.8524 (KB5089573), Windows Server 2025 from 26100.33158 (KB5099536)");
    };
    let (first, update) = (row.2, row.3);
    match revision {
        Some(r) if r >= first => {
            Outcome::info(format!("build {b}.{r}: Schannel has the hybrid ML-KEM groups ({update} or later)"))
                .detail(TURN_ON)
        }
        Some(r) => Outcome::warn(format!(
            "build {b}.{r}: Schannel gains hybrid ML-KEM with {update} (build {b}.{first})"
        ))
        .detail("install the latest cumulative update; the groups then ship off by default"),
        None => Outcome::info(format!(
            "build {b}: Schannel has hybrid ML-KEM from {update} (build {b}.{first}); the update revision could not be read"
        ))
        .detail(TURN_ON),
    }
}

/// Judge agent settings: (file label, setting, value) triples.
#[must_use]
pub fn judge_agent_settings(found: &[(&str, &str, String)]) -> Outcome {
    let mut worst = Status::Pass;
    let mut lines = Vec::new();
    for (file, key, value) in found {
        let s = match (*key, value.as_str()) {
            ("defaultMode", "bypassPermissions") => Status::Fail,
            ("sandbox_mode", "danger-full-access") => Status::Fail,
            ("approval_policy", "never") => Status::Warn,
            // Claude Code's auto mode, and Codex's automated reviewers, approve
            // requests without a person.
            ("defaultMode", "auto") => Status::Warn,
            ("approvals_reviewer", "auto_review" | "guardian_subagent") => Status::Warn,
            // Codex: eligible OpenAI sessions default to the automated reviewer.
            ("approvals_reviewer", v) if v == NOT_SET => Status::Info,
            _ => Status::Pass,
        };
        worst = worst.max(s);
        lines.push(format!("{} {file}: {key} = {value}", s.as_str()));
    }
    let summary = match worst {
        Status::Pass if lines.is_empty() => {
            "no agent approval or sandbox overrides in user settings".to_owned()
        }
        Status::Pass => "agents keep approvals and sandboxing".to_owned(),
        Status::Info => "Codex may send approvals to its automated reviewer: \
                         approvals_reviewer is not set"
            .to_owned(),
        Status::Warn => "an agent acts without asking a person".to_owned(),
        _ => "an agent runs with approvals bypassed or without a sandbox by default".to_owned(),
    };
    Outcome::new(worst, summary).details(lines)
}

fn agent_approval_mode(ctx: &Context) -> Outcome {
    let Some(home) = ctx.home.as_deref() else {
        return Outcome::skip("home directory unknown");
    };
    let mut found = Vec::new();
    if let Some(t) = probe::read_text(&home.join(".claude/settings.json"), 1 << 20)
        && let Some(v) = parse::json_string_field(&t, "defaultMode")
    {
        found.push(("~/.claude/settings.json", "defaultMode", v));
    }
    if let Some(t) = probe::read_text(&home.join(".codex/config.toml"), 1 << 20) {
        for key in ["approval_policy", "sandbox_mode"] {
            if let Some(v) = parse::toml_top_level_string(&t, key) {
                found.push(("~/.codex/config.toml", key, v));
            }
        }
        let reviewer = parse::toml_top_level_string(&t, "approvals_reviewer")
            .unwrap_or_else(|| NOT_SET.to_owned());
        found.push(("~/.codex/config.toml", "approvals_reviewer", reviewer));
    }
    judge_agent_settings(&found)
}

/// Judge whether the commands that Codex runs may use the network, from its
/// `config.toml`. Codex switches it off unless a setting says otherwise.
#[must_use]
pub fn judge_codex_network(config: &str) -> (Status, String) {
    // An explicit permissions profile replaces [sandbox_workspace_write] and brings
    // network rules of its own.
    if let Some(profile) = parse::toml_top_level_string(config, "default_permissions") {
        return (
            Status::Info,
            format!(
                "Codex: the permissions profile \"{profile}\" decides; its network rules are not read here"
            ),
        );
    }
    let mode = parse::toml_top_level_string(config, "sandbox_mode");
    let access = parse::toml_table_bool(config, "sandbox_workspace_write", "network_access");
    let (status, text) = match (mode.as_deref(), access) {
        (Some("danger-full-access"), _) => (
            Status::Warn,
            "Codex: commands run without a sandbox and connect anywhere (see SAIT-OVL-02)",
        ),
        (Some("read-only"), _) => (
            Status::Pass,
            "Codex: commands have no network in the read-only sandbox",
        ),
        (_, Some(true)) => (
            Status::Warn,
            "Codex: network_access = true, so commands connect anywhere",
        ),
        (_, Some(false)) => (Status::Pass, "Codex: network_access = false"),
        (_, None) => (
            Status::Pass,
            "Codex: network_access is not set, and off by default",
        ),
    };
    (status, text.to_owned())
}

/// Judge the limits of Ollama's systemd unit from `systemctl show` (`LoadState`,
/// `IPAddressDeny`, `IPAddressAllow`). `None` when there is no such unit.
///
/// An open unit is information, not a warning: Ollama needs the network to fetch models.
#[must_use]
pub fn judge_ollama_unit(show: &str) -> Option<(Status, String)> {
    let property = |name| parse::systemd_property(show, name);
    if property("LoadState") != Some("loaded") {
        return None;
    }
    let blocks = |name| property(name).unwrap_or_default().split_whitespace();
    let denied: Vec<&str> = blocks("IPAddressDeny").collect();
    if !(denied.contains(&"0.0.0.0/0") && denied.contains(&"::/0")) {
        return Some((
            Status::Info,
            "ollama.service: may connect anywhere, which it needs only to fetch models and for its cloud features".to_owned(),
        ));
    }
    let beyond: Vec<&str> = blocks("IPAddressAllow")
        .filter(|b| !parse::is_loopback_block(b))
        .collect();
    if !beyond.is_empty() {
        return Some((
            Status::Info,
            format!("ollama.service: may connect to {}", beyond.join(" ")),
        ));
    }
    // 127.0.0.0/8, which systemd also calls `localhost`, includes 127.0.0.53.
    let resolver = blocks("IPAddressAllow").any(|b| b.starts_with("127.") && b != "127.0.0.1/32");
    let note = if resolver {
        ", which includes the local resolver: names can still carry data out"
    } else {
        ""
    };
    Some((
        Status::Pass,
        format!("ollama.service: reaches loopback only{note}"),
    ))
}

/// Judge the unit that limits the agents' account
/// (`configs/linux/systemd/secure-ai-egress.service`) from `systemctl show`
/// (`LoadState`, `ActiveState`) and from whether its rule is loaded (`None` when only
/// root can tell). `None` when the unit is not installed.
#[must_use]
pub fn judge_egress_unit(show: &str, rule: Option<bool>) -> Option<(Status, String)> {
    let property = |name| parse::systemd_property(show, name);
    if property("LoadState") != Some("loaded") {
        return None;
    }
    let (status, text) = match (property("ActiveState"), rule) {
        // systemd does not notice when somebody empties the rule set.
        (Some("active" | "reloading"), Some(false)) => (
            Status::Fail,
            "secure-ai-egress.service: active, but its rule is gone, so the agents' account connects anywhere (`sudo systemctl reload-or-restart secure-ai-egress` loads it again)",
        ),
        (Some("active" | "reloading"), Some(true)) => (
            Status::Pass,
            "secure-ai-egress.service: active, and its rule is loaded",
        ),
        (Some("active" | "reloading"), None) => (
            Status::Pass,
            "secure-ai-egress.service: active (`sudo sait check` also looks at the rule itself)",
        ),
        (Some("failed"), _) => (
            Status::Fail,
            "secure-ai-egress.service: failed, so the agents' account connects anywhere (`systemctl status secure-ai-egress` says why)",
        ),
        _ => (
            Status::Warn,
            "secure-ai-egress.service: installed but not active, so the agents' account connects anywhere",
        ),
    };
    Some((status, text.to_owned()))
}

/// Combine what was found about outgoing connections; the worst finding decides.
#[must_use]
pub fn judge_egress(found: &[(Status, String)]) -> Outcome {
    let Some(worst) = found.iter().map(|(status, _)| *status).max() else {
        return Outcome::info(
            "nothing to read: no Codex settings, Ollama service or secure-ai-egress unit",
        );
    };
    let summary = match worst {
        Status::Pass => "outgoing connections are limited everywhere this check can read",
        Status::Info | Status::Skip => "not every outgoing connection is limited or readable",
        Status::Warn => "an agent can connect anywhere",
        Status::Fail => "the limit on the agents' account is not in force",
    };
    Outcome::new(worst, summary).details(
        found
            .iter()
            .map(|(status, line)| format!("{} {line}", status.as_str())),
    )
}

fn agent_egress(ctx: &Context) -> Outcome {
    let mut found = Vec::new();
    if let Some(home) = ctx.home.as_deref()
        && let Some(config) = probe::read_text(&home.join(".codex/config.toml"), 1 << 20)
    {
        found.push(judge_codex_network(&config));
    }
    #[cfg(target_os = "linux")]
    found.extend(linux::egress_units());
    judge_egress(&found)
}

fn openssl_pq() -> Outcome {
    match probe::run("openssl", &["version"], DEFAULT_TIMEOUT) {
        Err(probe::ProbeError::NotFound) => Outcome::skip("no `openssl` on PATH"),
        Err(e) => Outcome::skip(format!("openssl: {e}")),
        Ok(out) => match parse::openssl_version(&out.stdout) {
            None => Outcome::skip("unrecognised `openssl version` output"),
            Some(lib) if lib.has_mlkem() => Outcome::pass(format!(
                "{} {}.{} provides ML-KEM and prefers X25519MLKEM768",
                lib.name, lib.major, lib.minor
            )),
            Some(lib) => Outcome::warn(format!(
                "{} {}.{} on PATH has no ML-KEM (OpenSSL 3.5+ needed)",
                lib.name, lib.major, lib.minor
            ))
            .detail("applications linked to this library negotiate classical key exchange only"),
        },
    }
}

fn ssh_pq() -> Outcome {
    match probe::run("ssh", &["-Q", "kex"], DEFAULT_TIMEOUT) {
        Err(probe::ProbeError::NotFound) => Outcome::skip("no `ssh` on PATH"),
        Err(e) => Outcome::skip(format!("ssh: {e}")),
        Ok(out) => judge_ssh_kex(&parse::ssh_kex(&out.stdout)),
    }
}

/// Judge the key-exchange list of an SSH client.
#[must_use]
pub fn judge_ssh_kex(kex: &[String]) -> Outcome {
    let has = |name: &str| kex.iter().any(|k| k == name);
    if kex.is_empty() {
        return Outcome::skip("`ssh -Q kex` listed nothing");
    }
    let mut o = if has("mlkem768x25519-sha256") {
        Outcome::pass("ML-KEM hybrid key exchange available (mlkem768x25519-sha256)")
    } else if has("sntrup761x25519-sha512") || has("sntrup761x25519-sha512@openssh.com") {
        Outcome::warn("only the older sntrup761 hybrid is available; no ML-KEM (OpenSSH < 9.9)")
    } else {
        Outcome::fail(
            "no post-quantum key exchange: recorded sessions are exposed to later decryption",
        )
    };
    if has("mlkem1024nistp384-sha384") {
        o = o.detail("mlkem1024nistp384-sha384 is available: the CNSA 2.0 parameter set");
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_are_unique_and_prefixed() {
        let mut ids: Vec<_> = CHECKS.iter().map(|c| c.id).collect();
        ids.sort_unstable();
        let before = ids.len();
        ids.dedup();
        assert_eq!(before, ids.len());
        for c in CHECKS {
            let prefix = match c.layer {
                Layer::Core => "SAIT-CORE-",
                Layer::Overlay => "SAIT-OVL-",
                Layer::Underlay => "SAIT-UND-",
            };
            assert!(c.id.starts_with(prefix), "{}", c.id);
        }
    }

    #[test]
    fn credential_names_only() {
        let ctx = Context {
            home: None,
            env_names: vec!["PATH".into(), "OPENAI_API_KEY".into(), "HF_TOKEN".into()],
        };
        let o = env_credentials(&ctx);
        assert_eq!(o.status, Status::Warn);
        assert_eq!(o.details.len(), 2);
        assert!(o.details.iter().all(|d| d.contains("value not read")));
        let clean = Context {
            home: None,
            env_names: vec!["PATH".into()],
        };
        assert_eq!(env_credentials(&clean).status, Status::Pass);
    }

    #[test]
    fn permission_modes() {
        assert_eq!(judge_mode(0o600), Status::Pass);
        assert_eq!(judge_mode(0o644), Status::Warn);
        assert_eq!(judge_mode(0o640), Status::Warn);
        assert_eq!(judge_mode(0o664), Status::Fail);
        assert_eq!(judge_mode(0o606), Status::Fail);
    }

    #[test]
    fn root_encryption_judgement() {
        let j = |chain, all| judge_root_encryption("/dev/x", chain, all).status;
        // LUKS on a partition, then LVM on LUKS.
        assert_eq!(
            j("crypt\npart\ndisk\n", "disk\npart\ncrypt\n"),
            Status::Pass
        );
        assert_eq!(
            j("lvm\ncrypt\npart\ndisk\n", "disk\npart\ncrypt\nlvm\n"),
            Status::Pass
        );
        assert_eq!(j("part\ndisk\n", "disk\npart\npart\ncrypt\n"), Status::Warn);
        assert_eq!(j("part\ndisk\n", "disk\npart\n"), Status::Fail);
        // `lsblk` prints nothing about a device it does not know, as in a container that
        // shows the host's disk: no evidence either way.
        assert_eq!(j("", "disk\npart\ncrypt\n"), Status::Skip);
        assert_eq!(j("", ""), Status::Skip);
    }

    #[test]
    fn listener_judgement() {
        let l = |port, scope| Listener {
            addr: "x".into(),
            port,
            scope,
        };
        assert_eq!(judge_listeners(&[]).status, Status::Pass);
        assert_eq!(
            judge_listeners(&[l(11434, Scope::Loopback)]).status,
            Status::Pass
        );
        assert_eq!(
            judge_listeners(&[l(11434, Scope::Wildcard)]).status,
            Status::Fail
        );
        assert_eq!(
            judge_listeners(&[l(8080, Scope::Wildcard)]).status,
            Status::Warn
        );
        assert_eq!(
            judge_listeners(&[l(22, Scope::Wildcard)]).status,
            Status::Pass
        );
    }

    #[test]
    fn agent_settings_judgement() {
        let s = |k: &'static str, v: &str| ("f", k, v.to_owned());
        assert_eq!(judge_agent_settings(&[]).status, Status::Pass);
        assert_eq!(
            judge_agent_settings(&[s("defaultMode", "default")]).status,
            Status::Pass
        );
        assert_eq!(
            judge_agent_settings(&[s("defaultMode", "bypassPermissions")]).status,
            Status::Fail
        );
        assert_eq!(
            judge_agent_settings(&[s("approval_policy", "never")]).status,
            Status::Warn
        );
        assert_eq!(
            judge_agent_settings(&[s("sandbox_mode", "danger-full-access")]).status,
            Status::Fail
        );
    }

    #[cfg(unix)]
    #[test]
    fn agent_files_in_a_fixture_home() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("sait-test-{}", std::process::id()));
        let claude = dir.join(".claude");
        std::fs::create_dir_all(&claude).unwrap();
        let settings = claude.join("settings.json");
        std::fs::write(
            &settings,
            r#"{"permissions":{"defaultMode":"bypassPermissions"}}"#,
        )
        .unwrap();
        // The folders' modes count too, so they must not depend on the umask.
        for (path, mode) in [(&dir, 0o755), (&claude, 0o755), (&settings, 0o644)] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        let ctx = Context {
            home: Some(dir.clone()),
            env_names: vec![],
        };
        assert_eq!(agent_config_permissions(&ctx).status, Status::Warn);
        assert_eq!(agent_approval_mode(&ctx).status, Status::Fail);
        std::fs::set_permissions(&settings, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(agent_config_permissions(&ctx).status, Status::Pass);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The folders on the way decide who gets to a file, not only the file's own mode.
    #[cfg(unix)]
    #[test]
    fn folders_decide_who_reaches_an_agent_file() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let home = std::env::temp_dir().join(format!("sait-test-folders-{}", std::process::id()));
        let claude = home.join(".claude");
        std::fs::create_dir_all(&claude).unwrap();
        let settings = claude.join("settings.json");
        std::fs::write(&settings, "{}").unwrap();
        let ctx = Context {
            home: Some(home.clone()),
            env_names: vec![],
        };
        let set = |path: &Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let check = |home_mode, folder_mode, file_mode| {
            set(&home, home_mode);
            set(&claude, folder_mode);
            set(&settings, file_mode);
            agent_config_permissions(&ctx)
        };

        assert_eq!(check(0o755, 0o755, 0o600).status, Status::Pass);
        // Whoever may write to a folder can put another file in the place of this one.
        let open = check(0o755, 0o777, 0o600);
        assert_eq!(open.status, Status::Fail);
        assert!(
            open.details
                .iter()
                .any(|d| d.contains("~/.claude ") && d.contains("777")),
            "{:?}",
            open.details
        );
        let open_home = check(0o777, 0o755, 0o600);
        assert_eq!(open_home.status, Status::Fail);
        assert!(
            open_home.details.iter().any(|d| d.contains("~ ")),
            "{:?}",
            open_home.details
        );
        // The sticky bit keeps other accounts away from files that are not theirs.
        assert_eq!(check(0o755, 0o1777, 0o600).status, Status::Pass);
        // Nobody else gets past a private folder, so the modes behind it do not matter.
        assert_eq!(check(0o700, 0o755, 0o644).status, Status::Pass);
        assert_eq!(check(0o755, 0o700, 0o666).status, Status::Pass);
        assert_eq!(check(0o700, 0o777, 0o600).status, Status::Pass);
        // The group counts, unless it is the owner's private one (same number as the
        // owner), which most Linux distributions create for every user.
        let owner = std::fs::metadata(&claude).unwrap();
        let shared_group = owner.uid() != owner.gid();
        assert_eq!(
            check(0o755, 0o775, 0o600).status == Status::Fail,
            shared_group
        );
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn agent_settings_flag_automated_approval() {
        let s = |k: &'static str, v: &str| ("f", k, v.to_owned());
        // Claude Code's auto mode approves tool calls with background checks, not a person.
        assert_eq!(
            judge_agent_settings(&[s("defaultMode", "auto")]).status,
            Status::Warn
        );
        // Codex can route escalated approvals to an automated reviewer.
        for v in ["auto_review", "guardian_subagent"] {
            assert_eq!(
                judge_agent_settings(&[s("approvals_reviewer", v)]).status,
                Status::Warn,
                "{v}"
            );
        }
        assert_eq!(
            judge_agent_settings(&[s("approvals_reviewer", "user")]).status,
            Status::Pass
        );
        // Not set: eligible OpenAI sessions default to the automated reviewer.
        let unset = judge_agent_settings(&[s("approvals_reviewer", NOT_SET)]);
        assert_eq!(unset.status, Status::Info);
        assert!(
            unset.summary.contains("automated reviewer"),
            "{}",
            unset.summary
        );
        // Modes that ask, deny or only read stay PASS.
        for m in ["default", "manual", "acceptEdits", "plan", "dontAsk"] {
            assert_eq!(
                judge_agent_settings(&[s("defaultMode", m)]).status,
                Status::Pass,
                "{m}"
            );
        }
        // The worst setting decides.
        assert_eq!(
            judge_agent_settings(&[
                s("approvals_reviewer", NOT_SET),
                s("defaultMode", "bypassPermissions")
            ])
            .status,
            Status::Fail
        );
    }

    #[test]
    fn codex_reviewer_in_a_fixture_home() {
        let dir = std::env::temp_dir().join(format!("sait-test-codex-{}", std::process::id()));
        let codex = dir.join(".codex");
        std::fs::create_dir_all(&codex).unwrap();
        let config = codex.join("config.toml");
        let ctx = Context {
            home: Some(dir.clone()),
            env_names: vec![],
        };
        let base = "approval_policy = \"on-request\"\nsandbox_mode = \"workspace-write\"\n";
        std::fs::write(
            &config,
            format!("{base}approvals_reviewer = \"auto_review\"\n"),
        )
        .unwrap();
        assert_eq!(agent_approval_mode(&ctx).status, Status::Warn);
        std::fs::write(&config, format!("{base}approvals_reviewer = \"user\"\n")).unwrap();
        assert_eq!(agent_approval_mode(&ctx).status, Status::Pass);
        std::fs::write(&config, base).unwrap();
        let unset = agent_approval_mode(&ctx);
        assert_eq!(unset.status, Status::Info);
        assert!(
            unset
                .details
                .iter()
                .any(|d| d.contains("approvals_reviewer")),
            "{:?}",
            unset.details
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn codex_network_judgement() {
        let status = |config: &str| judge_codex_network(config).0;
        // Off by default, and off when it says so.
        assert_eq!(status(""), Status::Pass);
        assert_eq!(status("sandbox_mode = \"workspace-write\"\n"), Status::Pass);
        assert_eq!(
            status("[sandbox_workspace_write]\nnetwork_access = false\n"),
            Status::Pass
        );
        assert_eq!(
            status("[sandbox_workspace_write]\nnetwork_access = true\n"),
            Status::Warn
        );
        // The setting belongs to the workspace-write sandbox only.
        let text =
            "sandbox_mode = \"read-only\"\n[sandbox_workspace_write]\nnetwork_access = true\n";
        assert_eq!(status(text), Status::Pass);
        assert_eq!(
            status("sandbox_mode = \"danger-full-access\"\n"),
            Status::Warn
        );
        // A permissions profile replaces that setting, and has network rules of its own.
        let text =
            "default_permissions = \"mine\"\n[sandbox_workspace_write]\nnetwork_access = true\n";
        let (found, line) = judge_codex_network(text);
        assert_eq!(found, Status::Info);
        assert!(line.contains("\"mine\""), "{line}");
    }

    #[test]
    fn model_server_unit_judgement() {
        let judge = |load: &str, deny: &str, allow: &str| {
            judge_ollama_unit(&format!(
                "LoadState={load}\nIPAddressAllow={allow}\nIPAddressDeny={deny}\n"
            ))
        };
        let status = |deny, allow| judge("loaded", deny, allow).map(|(s, _)| s);
        let (all, local) = ("::/0 0.0.0.0/0", "127.0.0.1/32 ::1/128");
        assert_eq!(status(all, local), Some(Status::Pass));
        assert_eq!(status(all, ""), Some(Status::Pass));
        assert_eq!(status("", ""), Some(Status::Info));
        // One address family left open is open.
        assert_eq!(status("0.0.0.0/0", local), Some(Status::Info));
        let (found, line) = judge("loaded", all, "127.0.0.1/32 192.168.0.0/16").unwrap();
        assert_eq!(found, Status::Info);
        assert!(
            line.contains("192.168.0.0/16") && !line.contains("127.0.0.1"),
            "{line}"
        );
        // All of 127.0.0.0/8 includes the resolver, so names can still carry data out.
        let (found, line) = judge("loaded", all, "127.0.0.0/8 ::1/128").unwrap();
        assert_eq!(found, Status::Pass);
        assert!(line.contains("resolver"), "{line}");
        assert!(!judge("loaded", all, local).unwrap().1.contains("resolver"));
        // No such service, or systemd is not running.
        assert_eq!(judge("not-found", "", ""), None);
        assert_eq!(judge_ollama_unit(""), None);
    }

    #[test]
    fn egress_unit_judgement() {
        let judge = |state: &str, rule| {
            judge_egress_unit(&format!("LoadState=loaded\nActiveState={state}\n"), rule)
                .map(|(status, _)| status)
        };
        for state in ["active", "reloading"] {
            assert_eq!(judge(state, Some(true)), Some(Status::Pass));
            // Only root can look at the rule itself.
            assert_eq!(judge(state, None), Some(Status::Pass));
            // Someone emptied the rule set, and systemd does not know.
            assert_eq!(judge(state, Some(false)), Some(Status::Fail));
        }
        // Installed, and not limiting anything: this must not go unnoticed.
        for rule in [None, Some(false)] {
            assert_eq!(judge("failed", rule), Some(Status::Fail));
            assert_eq!(judge("inactive", rule), Some(Status::Warn));
        }
        let absent = "LoadState=not-found\nActiveState=inactive\n";
        assert_eq!(judge_egress_unit(absent, Some(false)), None);
        assert_eq!(judge_egress_unit("", None), None);
    }

    #[test]
    fn egress_judgement_takes_the_worst() {
        let line = |s: Status| (s, format!("line {s}"));
        assert_eq!(judge_egress(&[]).status, Status::Info);
        for (found, expected) in [
            (vec![Status::Pass, Status::Pass], Status::Pass),
            (vec![Status::Pass, Status::Info], Status::Info),
            (vec![Status::Warn, Status::Info], Status::Warn),
            (vec![Status::Fail, Status::Warn], Status::Fail),
        ] {
            let lines: Vec<_> = found.iter().copied().map(line).collect();
            let outcome = judge_egress(&lines);
            assert_eq!(outcome.status, expected);
            assert_eq!(outcome.details.len(), found.len());
            assert!(outcome.details[0].starts_with(found[0].as_str()));
        }
    }

    #[test]
    fn codex_network_in_a_fixture_home() {
        let dir = std::env::temp_dir().join(format!("sait-test-egress-{}", std::process::id()));
        let codex = dir.join(".codex");
        std::fs::create_dir_all(&codex).unwrap();
        let ctx = Context {
            home: Some(dir.clone()),
            env_names: vec![],
        };
        let config = codex.join("config.toml");
        std::fs::write(
            &config,
            "[sandbox_workspace_write]\nnetwork_access = true\n",
        )
        .unwrap();
        // At least WARN: on Linux this machine's own units count as well.
        let open = agent_egress(&ctx);
        assert!(open.status >= Status::Warn, "{open:?}");
        std::fs::write(
            &config,
            include_str!("../../configs/agents/codex/config.toml"),
        )
        .unwrap();
        let shipped = agent_egress(&ctx);
        assert!(
            shipped
                .details
                .iter()
                .any(|d| d.starts_with("PASS") && d.contains("Codex")),
            "{:?}",
            shipped.details
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn windows_tls_pq_judgement() {
        let j = judge_windows_tls_pq;
        assert_eq!(j(None, None, None).status, Status::Skip);
        // Windows 11 23H2 and Windows Server 2022 have no ML-KEM in Schannel.
        assert_eq!(j(Some(22631), Some(6000), Some(false)).status, Status::Warn);
        assert_eq!(j(Some(20348), Some(4000), Some(true)).status, Status::Warn);
        // Windows 11 24H2 and 25H2: from KB5089573 (26100.8524 and 26200.8524).
        for b in [26100, 26200] {
            let has = j(Some(b), Some(8524), Some(false));
            assert_eq!(has.status, Status::Info, "{b}");
            assert!(has.summary.contains("KB5089573"), "{}", has.summary);
            assert!(
                has.details.iter().any(|d| d.contains("off by default")),
                "{:?}",
                has.details
            );
            let before = j(Some(b), Some(8523), Some(false));
            assert_eq!(before.status, Status::Warn, "{b}");
            assert!(
                before.summary.contains(&format!("{b}.8524")),
                "{}",
                before.summary
            );
        }
        // Windows 11 26H1: from KB5095091 (28000.2340).
        assert_eq!(j(Some(28000), Some(2340), Some(false)).status, Status::Info);
        assert_eq!(j(Some(28000), Some(2339), Some(false)).status, Status::Warn);
        // Windows Server 2025 numbers its revisions separately: 26100.9000 is not enough.
        assert_eq!(j(Some(26100), Some(9000), Some(true)).status, Status::Warn);
        let server = j(Some(26100), Some(33158), Some(true));
        assert_eq!(server.status, Status::Info);
        assert!(server.summary.contains("KB5099536"), "{}", server.summary);
        // Edition unknown on build 26100: say so rather than guess.
        let unknown = j(Some(26100), Some(9000), None);
        assert_eq!(unknown.status, Status::Info);
        assert!(unknown.summary.contains("edition"), "{}", unknown.summary);
        // Edition unknown is not ambiguous where only one edition is listed.
        assert_eq!(j(Some(28000), Some(2000), None).status, Status::Warn);
        // A build Microsoft's list does not cover, and an unreadable revision.
        let other = j(Some(26300), Some(1), Some(false));
        assert_eq!(other.status, Status::Info);
        assert!(
            other.summary.contains("not in Microsoft's list"),
            "{}",
            other.summary
        );
        let no_rev = j(Some(26100), None, Some(false));
        assert_eq!(no_rev.status, Status::Info);
        assert!(
            no_rev.summary.contains("could not be read"),
            "{}",
            no_rev.summary
        );
    }

    #[test]
    fn windows_fips_judgement() {
        // Microsoft no longer recommends the legacy switch, and it turns off
        // Schannel's post-quantum groups: off is INFO, not WARN.
        assert_eq!(judge_windows_fips(Some(0)).status, Status::Info);
        assert_eq!(judge_windows_fips(None).status, Status::Info);
        let on = judge_windows_fips(Some(1));
        assert_eq!(on.status, Status::Pass);
        assert!(
            on.details.iter().any(|d| d.contains("ML-KEM")),
            "{:?}",
            on.details
        );
    }

    #[test]
    fn ssh_judgement() {
        let v = |s: &[&str]| s.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            judge_ssh_kex(&v(&["mlkem768x25519-sha256"])).status,
            Status::Pass
        );
        assert_eq!(
            judge_ssh_kex(&v(&["sntrup761x25519-sha512"])).status,
            Status::Warn
        );
        assert_eq!(
            judge_ssh_kex(&v(&["curve25519-sha256"])).status,
            Status::Fail
        );
        assert_eq!(judge_ssh_kex(&[]).status, Status::Skip);
    }
}
