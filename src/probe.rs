//! Running operating-system tools safely and read-only.
//!
//! Every probe:
//! * runs a fixed program with fixed arguments (no shell, no interpolation);
//! * gets a minimal environment, so no secret in the caller's environment
//!   (API keys, tokens) is inherited by a child process or recorded by
//!   endpoint process-auditing tools;
//! * has a hard timeout, after which the child is killed;
//! * reports a missing tool or a timeout as indeterminate, never as a failure.

use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Default timeout for a probe.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// Captured output of a finished probe.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Output {
    /// Exit code, if the process exited normally.
    pub code: Option<i32>,
    /// Standard output (lossy UTF-8).
    pub stdout: String,
    /// Standard error (lossy UTF-8).
    pub stderr: String,
}

impl Output {
    /// Standard output and standard error together (some tools print their
    /// answer on stderr).
    #[must_use]
    pub fn combined(&self) -> String {
        let mut s = self.stdout.clone();
        if !self.stderr.is_empty() {
            if !s.is_empty() && !s.ends_with('\n') {
                s.push('\n');
            }
            s.push_str(&self.stderr);
        }
        s
    }

    /// Whether the process exited with status 0.
    #[must_use]
    pub fn ok(&self) -> bool {
        self.code == Some(0)
    }
}

/// Why a probe produced no output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProbeError {
    /// The program is not installed (or not on the minimal PATH).
    NotFound,
    /// The program did not finish within the timeout and was killed.
    TimedOut,
    /// Any other I/O error.
    Io(String),
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProbeError::NotFound => f.write_str("tool not found"),
            ProbeError::TimedOut => f.write_str("timed out"),
            ProbeError::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

/// Environment variables a child may inherit: locations and locale only,
/// never credentials.
const ENV_ALLOW: &[&str] = &[
    "PATH",
    "SystemRoot",
    "SystemDrive",
    "windir",
    "ComSpec",
    "PATHEXT",
    "TEMP",
    "TMP",
    "ProgramData",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "PSModulePath",
];

/// Run `program` with `args`, a minimal environment and a timeout.
///
/// # Errors
/// [`ProbeError::NotFound`] when the program does not exist,
/// [`ProbeError::TimedOut`] after `timeout`, [`ProbeError::Io`] otherwise.
pub fn run(program: &str, args: &[&str], timeout: Duration) -> Result<Output, ProbeError> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for key in ENV_ALLOW {
        if let Some(v) = std::env::var_os(key) {
            cmd.env(key, v);
        }
    }
    if cfg!(unix) && std::env::var_os("PATH").is_none() {
        cmd.env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin");
    }
    // Stable, parseable output regardless of the operator's locale.
    cmd.env("LC_ALL", "C").env("LANG", "C");

    let mut child = cmd.spawn().map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => ProbeError::NotFound,
        _ => ProbeError::Io(e.to_string()),
    })?;

    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| ProbeError::Io("no stdout pipe".into()))?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| ProbeError::Io("no stderr pipe".into()))?;
    // Read both pipes on their own threads so a chatty tool cannot block on
    // a full pipe while we wait for it.
    let out_t = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.read_to_end(&mut buf);
        buf
    });
    let err_t = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr.read_to_end(&mut buf);
        buf
    });

    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() >= timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(ProbeError::TimedOut);
            }
            Ok(None) => thread::sleep(Duration::from_millis(15)),
            Err(e) => return Err(ProbeError::Io(e.to_string())),
        }
    };
    let out = out_t.join().unwrap_or_default();
    let err = err_t.join().unwrap_or_default();
    Ok(Output {
        code: status.code(),
        stdout: String::from_utf8_lossy(&out).into_owned(),
        stderr: String::from_utf8_lossy(&err).into_owned(),
    })
}

/// Run the first program in `candidates` that exists on disk (absolute
/// paths), falling back to the bare name on the minimal `PATH`.
///
/// # Errors
/// As [`run`].
pub fn run_first(
    candidates: &[&str],
    args: &[&str],
    timeout: Duration,
) -> Result<Output, ProbeError> {
    for c in candidates {
        if Path::new(c).is_absolute() {
            if Path::new(c).exists() {
                return run(c, args, timeout);
            }
        } else {
            match run(c, args, timeout) {
                Err(ProbeError::NotFound) => continue,
                other => return other,
            }
        }
    }
    Err(ProbeError::NotFound)
}

/// Read a small text file, `None` when it is missing or unreadable.
#[must_use]
pub fn read_text(path: &Path, limit: u64) -> Option<String> {
    let f = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    f.take(limit).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_program_is_not_found() {
        assert_eq!(
            run("sait-definitely-not-a-real-program", &[], DEFAULT_TIMEOUT),
            Err(ProbeError::NotFound)
        );
    }

    #[cfg(unix)]
    #[test]
    fn child_environment_carries_no_secrets() {
        // The test process may hold anything; the probe must not pass it on.
        let out = run("/usr/bin/env", &[], DEFAULT_TIMEOUT).expect("env runs");
        for line in out.stdout.lines() {
            let key = line.split('=').next().unwrap_or_default();
            assert!(
                ENV_ALLOW.contains(&key) || key == "LC_ALL" || key == "LANG",
                "unexpected variable leaked to child: {key}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn timeout_kills_the_child() {
        let started = Instant::now();
        let r = run("/bin/sleep", &["5"], Duration::from_millis(200));
        assert_eq!(r, Err(ProbeError::TimedOut));
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn combined_joins_both_streams() {
        let o = Output {
            code: Some(0),
            stdout: "a".into(),
            stderr: "b".into(),
        };
        assert_eq!(o.combined(), "a\nb");
        assert!(o.ok());
    }
}
