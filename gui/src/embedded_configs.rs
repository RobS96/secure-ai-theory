//! Everything the app shows that lives in the repository: the reference
//! configurations and the documentation, compiled in so the app works
//! offline and shows exactly the files of the release it came from.
//!
//! `configs_are_complete` fails when a file is added under `configs/` but not
//! here, so the app always carries the full set.

/// One embedded configuration file.
pub struct ConfigFile {
    /// Platform group shown in the app.
    pub platform: &'static str,
    /// Path relative to `configs/`.
    pub path: &'static str,
    /// File contents.
    pub text: &'static str,
}

/// Platform groups, in display order.
pub const PLATFORMS: &[&str] = &[
    "Overview",
    "macOS",
    "iOS and iPadOS",
    "Windows",
    "Linux",
    "Android",
    "Web edge",
    "AI agents",
];

macro_rules! config {
    ($platform:expr, $path:literal) => {
        ConfigFile {
            platform: $platform,
            path: $path,
            text: include_str!(concat!("../../configs/", $path)),
        }
    };
}

/// Every file under `configs/`.
pub static CONFIGS: &[ConfigFile] = &[
    config!("Overview", "README.md"),
    config!("macOS", "macos/README.md"),
    config!("macOS", "macos/ddm/external-intelligence.settings.json"),
    config!("macOS", "macos/ddm/intelligence.settings.high.json"),
    config!("macOS", "macos/secure-ai-macos.mobileconfig"),
    config!("iOS and iPadOS", "ios/README.md"),
    config!(
        "iOS and iPadOS",
        "ios/ddm/external-intelligence.settings.json"
    ),
    config!("iOS and iPadOS", "ios/ddm/intelligence.settings.high.json"),
    config!("iOS and iPadOS", "ios/ddm/siri.settings.json"),
    config!("iOS and iPadOS", "ios/secure-ai-ios.mobileconfig"),
    config!("Windows", "windows/README.md"),
    config!("Windows", "windows/secure-ai-windows-fips-optional.reg"),
    config!("Windows", "windows/secure-ai-windows.reg"),
    config!("Linux", "linux/README.md"),
    config!("Linux", "linux/nftables/secure-ai-egress.nft"),
    config!("Linux", "linux/openssl/secure-ai-pq-cnsa.cnf"),
    config!("Linux", "linux/openssl/secure-ai-pq.cnf"),
    config!("Linux", "linux/squid/secure-ai-allowed-hosts.txt"),
    config!("Linux", "linux/squid/secure-ai-egress.conf"),
    config!("Linux", "linux/ssh_config.d/50-secure-ai.conf"),
    config!("Linux", "linux/sshd_config.d/50-secure-ai.conf"),
    config!("Linux", "linux/sysctl.d/90-secure-ai.conf"),
    config!("Linux", "linux/systemd/ollama.service.d/50-secure-ai.conf"),
    config!("Linux", "linux/systemd/ollama.service.d/60-no-egress.conf"),
    config!("Linux", "linux/systemd/secure-ai-egress.service"),
    config!("Android", "android/README.md"),
    config!("Android", "android/amapi-policy.json"),
    config!("Web edge", "edge/README.md"),
    config!("Web edge", "edge/caddy/Caddyfile"),
    config!("Web edge", "edge/cloudflare.md"),
    config!("Web edge", "edge/nginx/secure-ai.conf"),
    config!("Web edge", "edge/robots.txt"),
    config!("Web edge", "edge/security.txt"),
    config!("AI agents", "agents/README.md"),
    config!("AI agents", "agents/claude-code/managed-settings.json"),
    config!("AI agents", "agents/claude-code/settings.json"),
    config!("AI agents", "agents/codex/config.toml"),
    config!("AI agents", "agents/egress.md"),
    config!("AI agents", "agents/mcp-security.md"),
];

/// One embedded document.
pub struct Doc {
    /// Title shown in the app.
    pub title: &'static str,
    /// Path relative to the repository root.
    pub path: &'static str,
    /// Markdown source.
    pub text: &'static str,
}

macro_rules! doc {
    ($title:literal, $path:literal) => {
        Doc {
            title: $title,
            path: $path,
            text: include_str!(concat!("../../", $path)),
        }
    };
}

/// Documents shown under "Learn", in reading order.
pub static DOCS: &[Doc] = &[
    doc!("The theory", "docs/theory/README.md"),
    doc!("Core layer", "docs/core/README.md"),
    doc!("Core: why each control holds", "docs/core/arguments.md"),
    doc!("Overlay layer", "docs/overlay/README.md"),
    doc!(
        "Overlay: why each control holds",
        "docs/overlay/arguments.md"
    ),
    doc!("Bot protection", "docs/overlay/bot-protection.md"),
    doc!(
        "LLM and agent security",
        "docs/overlay/llm-agent-security.md"
    ),
    doc!("Underlay layer", "docs/underlay/README.md"),
    doc!(
        "Underlay: why each control holds",
        "docs/underlay/arguments.md"
    ),
    doc!("Post-quantum cryptography", "docs/underlay/post-quantum.md"),
    doc!("The mathematics", "docs/underlay/mathematics.md"),
    doc!("macOS guide", "docs/os/macos.md"),
    doc!("iPhone and iPad guide", "docs/os/ios-ipados.md"),
    doc!("Windows guide", "docs/os/windows.md"),
    doc!("Linux guide", "docs/os/linux.md"),
    doc!("Android guide", "docs/os/android.md"),
    doc!("Reading and accessibility", "docs/accessibility.md"),
    doc!("Verify your download", "docs/verify-downloads.md"),
    doc!("Compliance and its limits", "docs/compliance/README.md"),
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    fn walk(dir: &Path, root: &Path, out: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let p = entry.unwrap().path();
            if p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with('.'))
            {
                continue;
            }
            if p.is_dir() {
                walk(&p, root, out);
            } else {
                out.push(
                    p.strip_prefix(root)
                        .unwrap()
                        .to_string_lossy()
                        .replace('\\', "/"),
                );
            }
        }
    }

    #[test]
    fn configs_are_complete() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../configs");
        let mut on_disk = Vec::new();
        walk(&root, &root, &mut on_disk);
        on_disk.sort();
        let mut embedded: Vec<String> = CONFIGS.iter().map(|c| c.path.to_owned()).collect();
        embedded.sort();
        assert_eq!(embedded, on_disk, "update gui/src/embedded_configs.rs");
        for c in CONFIGS {
            assert!(PLATFORMS.contains(&c.platform), "{}", c.path);
            assert!(!c.text.is_empty(), "{}", c.path);
        }
    }

    #[test]
    fn docs_are_present() {
        for d in DOCS {
            assert!(
                d.text.starts_with("<!--") || d.text.starts_with('#'),
                "{}",
                d.path
            );
        }
    }
}
