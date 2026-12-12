//! Saving copies of configurations and reports.
//!
//! Everything goes under one folder the reader can find: `Documents/Secure AI
//! Theory` (or `Secure AI Theory` in the home folder when there is no
//! Documents folder). No file dialog: the app has no reason to write anywhere
//! else, and a fixed place is easier to find again.
//!
//! Files are written to a temporary name and renamed into place, so a crash
//! never leaves half a file, and an existing symbolic link at the destination
//! is replaced rather than followed.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

use secure_ai_theory::report;

use crate::embedded_configs::CONFIGS;
use crate::verify;

const FOLDER: &str = "Secure AI Theory";

/// The export folder (not created until something is saved).
pub fn folder() -> Option<PathBuf> {
    let home =
        std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from)?;
    let documents = home.join("Documents");
    Some(if documents.is_dir() {
        documents.join(FOLDER)
    } else {
        home.join(FOLDER)
    })
}

fn no_home() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, "no home folder is set")
}

/// Save `bytes` as `rel` under the export folder.
pub fn write(rel: &str, bytes: &[u8]) -> io::Result<PathBuf> {
    write_under(&folder().ok_or_else(no_home)?, rel, bytes)
}

/// Save `bytes` as `rel` under `base`. `rel` must be a plain relative path:
/// no `..`, no root, no drive.
pub fn write_under(base: &Path, rel: &str, bytes: &[u8]) -> io::Result<PathBuf> {
    let rel_path = Path::new(rel);
    if rel.is_empty()
        || rel_path
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing a path outside the export folder",
        ));
    }
    let dest = base.join(rel_path);
    let parent = dest.parent().ok_or_else(no_home)?;
    fs::create_dir_all(parent)?;
    let name = dest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = parent.join(format!(".{name}.{}.tmp", std::process::id()));
    let written = (|| {
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::rename(&tmp, &dest)
    })();
    if written.is_err() {
        // Best effort: the temporary file may not exist.
        let _ = fs::remove_file(&tmp);
    }
    written.map(|()| dest)
}

/// Save every configuration under `configs/`, plus a `SHA256SUMS` file in
/// the format `sha256sum --check` and `shasum -a 256 --check` read.
pub fn export_configs() -> io::Result<(PathBuf, usize)> {
    export_configs_under(&folder().ok_or_else(no_home)?)
}

/// [`export_configs`] into an explicit folder.
pub fn export_configs_under(base: &Path) -> io::Result<(PathBuf, usize)> {
    let mut sums = String::new();
    for c in CONFIGS {
        write_under(base, &format!("configs/{}", c.path), c.text.as_bytes())?;
        sums.push_str(&format!(
            "{}  {}\n",
            verify::sha256_hex(c.text.as_bytes()),
            c.path
        ));
    }
    write_under(base, "configs/SHA256SUMS", sums.as_bytes())?;
    Ok((base.join("configs"), CONFIGS.len()))
}

/// Save a report as text and JSON. Returns the text file's path.
pub fn save_report(command: &str, text: &str, json: &str) -> io::Result<PathBuf> {
    let stamp = report::now_rfc3339().replace(':', "-");
    let base = folder().ok_or_else(no_home)?;
    write_under(
        &base,
        &format!("reports/{command}-{stamp}.json"),
        json.as_bytes(),
    )?;
    write_under(
        &base,
        &format!("reports/{command}-{stamp}.txt"),
        text.as_bytes(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("sait-gui-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        p
    }

    #[test]
    fn writes_and_overwrites_atomically() {
        let base = scratch("write");
        let p = write_under(&base, "a/b.txt", b"one").unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"one");
        write_under(&base, "a/b.txt", b"two").unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"two");
        let leftovers: Vec<_> = fs::read_dir(base.join("a"))
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty());
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn refuses_paths_that_escape() {
        let base = scratch("escape");
        for bad in ["../x", "/etc/x", "a/../../x", "", "./x"] {
            assert!(write_under(&base, bad, b"x").is_err(), "{bad}");
        }
    }

    #[test]
    fn exports_every_config_with_matching_sums() {
        let base = scratch("configs");
        let (dir, n) = export_configs_under(&base).unwrap();
        assert_eq!(n, CONFIGS.len());
        let sums = fs::read_to_string(dir.join("SHA256SUMS")).unwrap();
        assert_eq!(sums.lines().count(), CONFIGS.len());
        for line in sums.lines() {
            let (hex, path) = line.split_once("  ").unwrap();
            let bytes = fs::read(dir.join(path)).unwrap();
            assert_eq!(verify::sha256_hex(&bytes), hex, "{path}");
        }
        fs::remove_dir_all(&base).unwrap();
    }
}
