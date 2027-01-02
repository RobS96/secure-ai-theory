//! End-to-end tests of the `sait` binary: arguments, exit codes, output
//! formats and input limits, as a user or a script sees them.

mod common;

use std::io::Read;
use std::process::{Command, Stdio};

use common::{json, sait, scratch};

const STATUSES: [&str; 5] = ["PASS", "INFO", "SKIP", "WARN", "FAIL"];

#[test]
fn help_and_version() {
    for args in [&[][..], &["help"], &["--help"], &["-h"]] {
        let r = sait(args, None);
        assert_eq!(r.code, Some(0), "{args:?}");
        assert!(r.stdout.starts_with("sait - Secure AI Theory"), "{args:?}");
        assert!(r.stdout.contains("EXIT CODES:"));
    }
    for args in [["version"], ["--version"], ["-V"]] {
        let r = sait(&args, None);
        assert_eq!(r.code, Some(0));
        let expected = format!("sait {} (", env!("CARGO_PKG_VERSION"));
        assert!(r.stdout.starts_with(&expected), "{}", r.stdout);
    }
}

#[test]
fn usage_errors_exit_2_with_a_message() {
    let cases: &[(&[&str], &str)] = &[
        (&["frobnicate"], "unknown command"),
        (&["check", "extra"], "no positional arguments"),
        (&["check", "--frobnicate"], "unknown option --frobnicate"),
        (&["check", "--layer", "bogus"], "unknown layer"),
        // A mistyped ID must not leave the check running unnoticed.
        (
            &["check", "--skip", "SAIT-UND-3"],
            "unknown check \"SAIT-UND-3\"",
        ),
        (&["check", "--layer"], "--layer needs a value"),
        (
            &["check", "--layer", "core", "--layer", "overlay"],
            "more than once",
        ),
        (&["controls", "--json", "--oscal"], "choose one of"),
        (
            &["controls", "--layer", "core", "--json"],
            "plain listing and --arguments only",
        ),
        (&["controls", "--arguments"], "--arguments needs --layer"),
        (
            &["controls", "--arguments", "--json", "--layer", "core"],
            "choose one of",
        ),
        (&["site"], "exactly one https:// URL"),
        (&["site", "http://example.com"], "only https://"),
        (&["site", "https://user:pw@example.com"], "credentials"),
        (
            &["site", "https://example.com", "--timeout", "0"],
            "1 to 120",
        ),
        (
            &["site", "https://example.com", "--timeout", "121"],
            "1 to 120",
        ),
        (&["scan-text"], "one FILE"),
        (
            &["scan-text", "--json", "--strip", "-"],
            "cannot be combined",
        ),
        (&["self-test", "extra"], "no positional arguments"),
    ];
    for (args, message) in cases {
        let r = sait(args, None);
        assert_eq!(r.code, Some(2), "{args:?}: {}", r.stderr);
        assert!(r.stderr.contains(message), "{args:?}: {}", r.stderr);
        assert!(r.stderr.contains("sait help"), "{args:?}");
        assert!(r.stdout.is_empty(), "{args:?} printed to stdout");
    }
}

#[cfg(unix)]
#[test]
fn non_unicode_arguments_are_refused() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    let out = Command::new(env!("CARGO_BIN_EXE_sait"))
        .args([
            OsString::from("scan-text"),
            OsString::from_vec(vec![0xff, 0xfe]),
        ])
        .output()
        .expect("sait runs");
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("valid Unicode"));
}

#[test]
fn controls_outputs_match_the_committed_files() {
    let root = env!("CARGO_MANIFEST_DIR");
    for (flag, file) in [
        ("--json", "controls/catalogue.json"),
        ("--oscal", "controls/oscal-catalog.json"),
        ("--markdown", "docs/compliance/crosswalk.md"),
    ] {
        let r = sait(&["controls", flag], None);
        assert_eq!(r.code, Some(0), "{flag}");
        let committed = std::fs::read_to_string(format!("{root}/{file}")).expect("committed file");
        // Git may check text out with CRLF on Windows.
        assert_eq!(
            r.stdout,
            committed.replace("\r\n", "\n"),
            "{flag} differs from {file}"
        );
        if flag != "--markdown" {
            json(&r.stdout);
        }
    }
    for layer in ["core", "overlay", "underlay"] {
        let r = sait(&["controls", "--arguments", "--layer", layer], None);
        assert_eq!(r.code, Some(0), "{layer}");
        let file = format!("docs/{layer}/arguments.md");
        let committed = std::fs::read_to_string(format!("{root}/{file}")).expect("committed file");
        assert_eq!(r.stdout, committed.replace("\r\n", "\n"), "{file}");
    }
    let oscal = json(&sait(&["controls", "--oscal"], None).stdout);
    assert_eq!(
        oscal.at(&["catalog", "metadata", "oscal-version"]).as_str(),
        "1.1.3"
    );
    let groups = oscal.at(&["catalog", "groups"]).as_arr();
    let ids: Vec<&str> = groups.iter().map(|g| g.at(&["id"]).as_str()).collect();
    assert_eq!(ids, ["core", "overlay", "underlay"]);
    let controls: usize = groups
        .iter()
        .map(|g| g.at(&["controls"]).as_arr().len())
        .sum();

    let plain = sait(&["controls"], None).stdout;
    assert!(plain.contains(&format!("({controls} controls)")), "{plain}");
    let core = sait(&["controls", "--layer", "core"], None).stdout;
    assert!(core.contains("\nSecure AI core ("), "{core}");
    assert!(!core.contains("\nSecure AI overlay") && !core.contains("\nSecure AI underlay"));
}

#[test]
fn self_test_passes_and_reports_json() {
    let r = sait(&["self-test"], None);
    assert_eq!(r.code, Some(0), "{}", r.stdout);
    assert!(r.stdout.contains("CNSA 2.0 self-test passed"));
    let j = json(&sait(&["self-test", "--json"], None).stdout);
    assert_eq!(j.at(&["command"]).as_str(), "self-test");
    assert!(j.at(&["ok"]).as_bool());
    let results = j.at(&["results"]).as_arr();
    let algorithms: Vec<&str> = results
        .iter()
        .map(|r| r.at(&["algorithm"]).as_str())
        .collect();
    for alg in ["ML-KEM-1024", "ML-DSA-87"] {
        assert!(
            algorithms.contains(&alg),
            "{alg} missing from {algorithms:?}"
        );
    }
    assert!(results.iter().all(|r| r.at(&["ok"]).as_bool()));
}

#[test]
fn check_reports_every_finding_consistently() {
    let r = sait(&["check", "--json"], None);
    assert!(
        matches!(r.code, Some(0 | 1)),
        "exit {:?}: {}",
        r.code,
        r.stderr
    );
    let j = json(&r.stdout);
    assert_eq!(j.at(&["tool"]).as_str(), "sait");
    assert_eq!(j.at(&["report_format"]).as_int(), 1);
    assert_eq!(j.at(&["command"]).as_str(), "check");
    let findings = j.at(&["findings"]).as_arr();
    assert!(!findings.is_empty());
    let mut counted = 0;
    for status in STATUSES {
        let n = findings
            .iter()
            .filter(|f| f.at(&["status"]).as_str() == status)
            .count();
        assert_eq!(
            j.at(&["summary", &status.to_ascii_lowercase()]).as_int(),
            i64::try_from(n).expect("count")
        );
        counted += n;
    }
    assert_eq!(counted, findings.len(), "a finding has an unknown status");
    // A FAIL means exit 1; no FAIL means exit 0 (without --strict).
    let failed = findings
        .iter()
        .any(|f| f.at(&["status"]).as_str() == "FAIL");
    assert_eq!(r.code, Some(i32::from(failed)));
    for f in findings {
        for key in ["id", "layer", "title", "summary", "remediation"] {
            assert!(!f.at(&[key]).as_str().is_empty(), "empty {key}");
        }
        assert!(!f.at(&["controls"]).as_arr().is_empty());
    }

    // --layer filters; --skip (any letter case) keeps the named check in
    // the report as a SKIP, so the record shows it was not run.
    let j = json(&sait(&["check", "--layer", "core", "--json"], None).stdout);
    let core = j.at(&["findings"]).as_arr();
    assert!(core.iter().all(|f| f.at(&["layer"]).as_str() == "core"));
    let first = core
        .first()
        .expect("a core check")
        .at(&["id"])
        .as_str()
        .to_owned();
    let j = json(
        &sait(
            &[
                "check",
                "--layer",
                "core",
                "--skip",
                &first.to_ascii_lowercase(),
                "--json",
            ],
            None,
        )
        .stdout,
    );
    let skipped = j
        .at(&["findings"])
        .as_arr()
        .iter()
        .find(|f| f.at(&["id"]).as_str() == first)
        .expect("the skipped check is still listed");
    assert_eq!(skipped.at(&["status"]).as_str(), "SKIP");
    assert!(skipped.at(&["summary"]).as_str().contains("--skip"));
}

#[test]
fn scan_text_from_files_and_stdin() {
    let dir = scratch("scan_text_from_files_and_stdin");
    let clean = dir.join("clean.txt");
    std::fs::write(&clean, "Nothing hidden here.\n").expect("write");
    let r = sait(&["scan-text", clean.to_str().expect("utf-8 path")], None);
    assert_eq!(r.code, Some(0));
    assert!(r.stdout.contains("clean"));

    // A zero-width space at 1:5 and "Hi" in tag characters on line 2.
    let dirty = "pass\u{200B}word\nok\u{E0048}\u{E0069}\n";
    let r = sait(&["scan-text", "-"], Some(dirty.as_bytes()));
    assert_eq!(r.code, Some(1));
    assert!(r.stdout.contains("1:5  U+200B  zero-width"), "{}", r.stdout);
    assert!(
        r.stdout.contains("hidden text at line 2: Hi"),
        "{}",
        r.stdout
    );

    let j = json(&sait(&["scan-text", "--json", "-"], Some(dirty.as_bytes())).stdout);
    assert!(!j.at(&["clean"]).as_bool());
    assert_eq!(j.at(&["source"]).as_str(), "-");
    let hits = j.at(&["hits"]).as_arr();
    assert_eq!(hits.len(), 3);
    assert_eq!(hits[0].at(&["code_point"]).as_str(), "U+200B");
    assert_eq!(
        (
            hits[0].at(&["line"]).as_int(),
            hits[0].at(&["column"]).as_int()
        ),
        (1, 5)
    );
    assert_eq!(
        j.at(&["hidden_text"]).as_arr()[0].at(&["text"]).as_str(),
        "Hi"
    );

    let r = sait(&["scan-text", "--strip", "-"], Some(dirty.as_bytes()));
    assert_eq!(r.code, Some(0));
    assert_eq!(r.stdout, "password\nok\n");
    assert!(r.stderr.contains("removed 3 invisible character(s)"));
}

// A file name is text from the system as well: the reports must not carry its
// bidirectional controls to whoever reads them.
#[test]
fn scan_text_reports_escape_the_file_name() {
    let dir = scratch("scan_text_reports_escape_the_file_name");
    let file = dir.join("a\u{202E}txt.exe");
    std::fs::write(&file, "pass\u{200B}word\n").expect("write");
    let path = file.to_str().expect("utf-8 path");

    let r = sait(&["scan-text", "--json", path], None);
    assert_eq!(r.code, Some(1));
    assert!(!r.stdout.contains('\u{202E}'), "{}", r.stdout);
    let source = json(&r.stdout).at(&["source"]).as_str().to_owned();
    assert!(source.ends_with("a\\u{202e}txt.exe"), "{source}");

    let r = sait(&["scan-text", "--sarif", path], None);
    assert_eq!(r.code, Some(1));
    assert!(!r.stdout.contains('\u{202E}'), "{}", r.stdout);
}

#[test]
fn scan_text_input_errors() {
    let dir = scratch("scan_text_input_errors");
    let missing = dir.join("missing.txt");
    let r = sait(&["scan-text", missing.to_str().expect("utf-8 path")], None);
    assert_eq!(r.code, Some(2));
    assert!(r.stderr.contains("cannot read"));

    let latin1 = dir.join("latin1.txt");
    std::fs::write(&latin1, b"r\xe9sum\xe9\n").expect("write");
    let r = sait(&["scan-text", latin1.to_str().expect("utf-8 path")], None);
    assert_eq!(r.code, Some(2));
    assert!(
        r.stderr
            .contains("not valid UTF-8 (first bad byte at offset 1)"),
        "{}",
        r.stderr
    );

    // The 16 MiB limit holds for files and for standard input.
    let big = vec![b'a'; 16 * 1024 * 1024 + 1];
    let huge = dir.join("huge.txt");
    std::fs::write(&huge, &big).expect("write");
    let r = sait(&["scan-text", huge.to_str().expect("utf-8 path")], None);
    assert_eq!(r.code, Some(2));
    assert!(r.stderr.contains("larger than 16 MiB"), "{}", r.stderr);
    let r = sait(&["scan-text", "-"], Some(&big));
    assert_eq!(r.code, Some(2));
    assert!(r.stderr.contains("larger than 16 MiB"), "{}", r.stderr);
}

#[cfg(unix)]
#[test]
fn hostile_file_names_cannot_drive_the_terminal() {
    let dir = scratch("hostile_file_names_cannot_drive_the_terminal");
    let name = dir.join("x\u{1b}[31mred\u{202E}.txt");
    std::fs::write(&name, "a\u{200B}b\n").expect("write");
    let r = sait(&["scan-text", name.to_str().expect("utf-8 path")], None);
    assert_eq!(r.code, Some(1));
    assert!(
        !r.stdout.contains('\u{1b}') && !r.stdout.contains('\u{202E}'),
        "{:?}",
        r.stdout
    );
    assert!(
        r.stdout.contains("x\\u{1b}[31mred\\u{202e}.txt"),
        "{:?}",
        r.stdout
    );
}

#[test]
fn a_closed_pipe_is_not_an_error() {
    // `sait controls --markdown | head -1`: the reader goes away early.
    let mut child = Command::new(env!("CARGO_BIN_EXE_sait"))
        .args(["controls", "--markdown"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("sait starts");
    let mut first = [0u8; 16];
    let _ = child.stdout.take().expect("stdout pipe").read(&mut first);
    // The read end is dropped here.
    let mut err = String::new();
    let _ = child
        .stderr
        .take()
        .expect("stderr pipe")
        .read_to_string(&mut err);
    let status = child.wait().expect("sait exits");
    assert_eq!(status.code(), Some(0), "{err}");
    assert!(!err.contains("panicked"), "{err}");
}

#[test]
fn sarif_output_for_check_and_scan_text() {
    // check: one result per finding; a level only on kind "fail"; an
    // "error" result exactly when the exit code says a FAIL was found.
    let r = sait(&["check", "--sarif"], None);
    assert!(matches!(r.code, Some(0 | 1)), "{}", r.stderr);
    let doc = json(&r.stdout);
    assert_eq!(doc.at(&["version"]).as_str(), "2.1.0");
    let run = &doc.at(&["runs"]).as_arr()[0];
    assert_eq!(run.at(&["tool", "driver", "name"]).as_str(), "sait");
    let results = run.at(&["results"]).as_arr();
    assert!(!results.is_empty());
    let mut errors = 0;
    for res in results {
        let kind = res.at(&["kind"]).as_str();
        assert!(
            ["fail", "pass", "informational", "open"].contains(&kind),
            "{kind}"
        );
        match res.get("level") {
            Some(level) => {
                assert_eq!(kind, "fail");
                errors += usize::from(level.as_str() == "error");
            }
            None => assert_ne!(kind, "fail"),
        }
    }
    assert_eq!(r.code, Some(i32::from(errors > 0)));

    // scan-text: a located result per character, plus the hidden text.
    let dir = scratch("sarif_output_for_check_and_scan_text");
    let file = dir.join("notes two.txt");
    std::fs::write(&file, "ok\nab\u{200B}c\u{E0048}\u{E0069}\n").expect("write");
    let path = file.to_str().expect("utf-8 path");
    let r = sait(&["scan-text", "--sarif", path], None);
    assert_eq!(r.code, Some(1));
    let doc = json(&r.stdout);
    let run = &doc.at(&["runs"]).as_arr()[0];
    assert_eq!(run.at(&["columnKind"]).as_str(), "unicodeCodePoints");
    let results = run.at(&["results"]).as_arr();
    assert_eq!(results.len(), 4, "3 characters and 1 hidden-text run");
    let first = &results[0].at(&["locations"]).as_arr()[0];
    let uri = first
        .at(&["physicalLocation", "artifactLocation", "uri"])
        .as_str();
    assert!(uri.ends_with("/notes%20two.txt"), "{uri}");
    let region = first.at(&["physicalLocation", "region"]);
    assert_eq!(
        (
            region.at(&["startLine"]).as_int(),
            region.at(&["startColumn"]).as_int()
        ),
        (2, 3)
    );
    assert_eq!(results[3].at(&["ruleId"]).as_str(), "hidden-text");

    // From standard input there is no file to point at.
    let r = sait(
        &["scan-text", "--sarif", "-"],
        Some("a\u{200B}b".as_bytes()),
    );
    assert_eq!(r.code, Some(1));
    let doc = json(&r.stdout);
    let results = doc.at(&["runs"]).as_arr()[0].at(&["results"]).as_arr();
    assert_eq!(results.len(), 1);
    assert!(results[0].get("locations").is_none());
}
