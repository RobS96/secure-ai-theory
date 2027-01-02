//! Human and JSON reports.
//!
//! Text that came from outside the program (HTTP headers, robots.txt, file
//! contents) is escaped in every report (human, JSON and SARIF), so a hostile
//! server cannot smuggle terminal escape sequences or bidirectional overrides
//! onto a screen: JSON and SARIF reports end up in tickets and dashboards that
//! people read.

use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::json::{Value, obj};
use crate::model::{Finding, Layer, Status, Tally};
use crate::textscan;

/// Version of the JSON report layout. Bumped on any breaking change.
pub const REPORT_FORMAT: i64 = 1;

/// Whether a character must not reach a terminal unescaped: C0/C1 controls,
/// line and paragraph separators, and everything a display shows nothing for
/// (bidirectional controls, zero-width and tag characters, …) but the
/// selectors that choose how the character before them is drawn.
fn needs_escape(c: char) -> bool {
    let selector = ('\u{FE00}'..='\u{FE0F}').contains(&c);
    c.is_control()
        || matches!(c, '\u{2028}' | '\u{2029}')
        || (textscan::is_candidate(c) && !selector)
}

/// Escape anything that could control or disguise terminal output.
#[must_use]
pub fn sanitize(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if needs_escape(c) {
            let _ = write!(out, "\\u{{{:x}}}", c as u32);
        } else {
            out.push(c);
        }
    }
    out
}

/// `os/arch` of the running binary.
#[must_use]
pub fn platform() -> String {
    format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH)
}

/// One-line summary of a tally.
#[must_use]
pub fn summary_line(t: &Tally) -> String {
    let total = t.pass + t.info + t.skip + t.warn + t.fail;
    format!(
        "{total} checks: {} PASS, {} INFO, {} SKIP, {} WARN, {} FAIL",
        t.pass, t.info, t.skip, t.warn, t.fail
    )
}

/// The human-readable report.
#[must_use]
pub fn human(heading: &str, findings: &[Finding]) -> String {
    let mut s = String::new();
    let _ = writeln!(
        s,
        "sait {} | {heading} | {}",
        env!("CARGO_PKG_VERSION"),
        platform()
    );
    for layer in Layer::ALL {
        let in_layer: Vec<&Finding> = findings.iter().filter(|f| f.layer == layer).collect();
        if in_layer.is_empty() {
            continue;
        }
        let _ = writeln!(
            s,
            "\n{} ({}, {})\n  {}",
            layer.title(),
            layer.locale(),
            layer.reasoning(),
            layer.pass_means()
        );
        for f in in_layer {
            let _ = writeln!(
                s,
                "  {:<4}  {:<17} {}",
                f.outcome.status.as_str(),
                f.id,
                f.title
            );
            let _ = writeln!(s, "{:25}{}", "", sanitize(&f.outcome.summary));
            for d in &f.outcome.details {
                let _ = writeln!(s, "{:25}- {}", "", sanitize(d));
            }
            if matches!(f.outcome.status, Status::Warn | Status::Fail) {
                let _ = writeln!(s, "{:25}fix: {}", "", f.remediation);
                let _ = writeln!(s, "{:25}controls: {}", "", f.controls.join(", "));
            }
        }
    }
    let _ = writeln!(s, "\n{}", summary_line(&Tally::of(findings)));
    s
}

/// One finding as JSON.
#[must_use]
pub fn finding_json(f: &Finding) -> Value {
    obj([
        ("id", Value::str(f.id)),
        ("layer", Value::str(f.layer.as_str())),
        ("title", Value::str(f.title)),
        ("status", Value::str(f.outcome.status.as_str())),
        ("summary", Value::str(sanitize(&f.outcome.summary))),
        (
            "details",
            Value::strs(f.outcome.details.iter().map(|d| sanitize(d))),
        ),
        ("controls", Value::strs(f.controls.iter().copied())),
        ("remediation", Value::str(f.remediation)),
    ])
}

fn tally_json(t: &Tally) -> Value {
    let n = |v: usize| Value::Int(i64::try_from(v).unwrap_or(i64::MAX));
    obj([
        ("pass", n(t.pass)),
        ("info", n(t.info)),
        ("skip", n(t.skip)),
        ("warn", n(t.warn)),
        ("fail", n(t.fail)),
    ])
}

/// The JSON report for `check` or `site`.
#[must_use]
pub fn json(command: &str, target: Option<&str>, findings: &[Finding]) -> String {
    obj([
        ("tool", Value::str("sait")),
        ("version", Value::str(env!("CARGO_PKG_VERSION"))),
        ("report_format", Value::Int(REPORT_FORMAT)),
        ("command", Value::str(command)),
        ("generated", Value::str(now_rfc3339())),
        (
            "platform",
            obj([
                ("os", Value::str(std::env::consts::OS)),
                ("arch", Value::str(std::env::consts::ARCH)),
            ]),
        ),
        (
            "target",
            target.map_or(Value::Null, |t| Value::str(sanitize(t))),
        ),
        ("summary", tally_json(&Tally::of(findings))),
        (
            "findings",
            Value::Arr(findings.iter().map(finding_json).collect()),
        ),
    ])
    .to_pretty()
}

/// Proleptic Gregorian date from days since 1970-01-01 (Howard Hinnant's
/// `civil_from_days`).
#[must_use]
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (
        y,
        u32::try_from(m).unwrap_or(1),
        u32::try_from(d).unwrap_or(1),
    )
}

/// RFC 3339 UTC timestamp for seconds since the Unix epoch.
#[must_use]
pub fn rfc3339(secs: u64) -> String {
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// The current time as an RFC 3339 UTC timestamp.
#[must_use]
pub fn now_rfc3339() -> String {
    rfc3339(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Outcome;
    use crate::site::days_from_civil;

    fn finding(status: Status, summary: &str) -> Finding {
        Finding {
            id: "SAIT-TEST-01",
            layer: Layer::Overlay,
            title: "Test",
            controls: &["SAI-O-01"],
            remediation: "do the thing",
            outcome: Outcome::new(status, summary).detail("a detail"),
        }
    }

    #[test]
    fn terminal_text_is_escaped() {
        assert_eq!(sanitize("ok\u{1b}[31mred"), "ok\\u{1b}[31mred");
        assert_eq!(sanitize("a\u{202E}b\u{E0041}"), "a\\u{202e}b\\u{e0041}");
        assert_eq!(sanitize("colour, défense"), "colour, défense");
    }

    #[test]
    fn invisible_characters_are_shown_as_codes() {
        for c in [
            '\u{AD}',
            '\u{34F}',
            '\u{61C}',
            '\u{115F}',
            '\u{180B}',
            '\u{2028}',
            '\u{2029}',
            '\u{3164}',
            '\u{FFF9}',
            '\u{1D173}',
            '\u{E0080}',
            '\u{E0100}',
            '\u{E0FFF}',
        ] {
            let code = c as u32;
            assert_eq!(sanitize(&c.to_string()), format!("\\u{{{code:x}}}"));
        }
        // Which form of a visible character is drawn is not hidden text.
        assert_eq!(sanitize("\u{2764}\u{FE0F}"), "\u{2764}\u{FE0F}");
    }

    #[test]
    fn human_report_shows_fixes_only_for_problems() {
        let pass = human("t", &[finding(Status::Pass, "fine")]);
        assert!(!pass.contains("fix:"));
        let fail = human("t", &[finding(Status::Fail, "bad\u{1b}")]);
        assert!(fail.contains("fix: do the thing"));
        assert!(fail.contains("bad\\u{1b}"));
        assert!(fail.contains("1 checks: 0 PASS, 0 INFO, 0 SKIP, 0 WARN, 1 FAIL"));
    }

    #[test]
    fn json_report_carries_every_field() {
        let j = json(
            "site",
            Some("https://example.com"),
            &[finding(Status::Warn, "meh")],
        );
        for key in [
            "\"report_format\": 1",
            "\"status\": \"WARN\"",
            "\"target\": \"https://example.com\"",
            "\"warn\": 1",
        ] {
            assert!(j.contains(key), "{key} missing from {j}");
        }
        assert!(json("check", None, &[]).contains("\"target\": null"));
    }

    // usage.md: text taken from the system is escaped in JSON reports too,
    // which end up in tickets and dashboards that people read.
    #[test]
    fn json_report_escapes_untrusted_text() {
        let f = Finding {
            outcome: Outcome::warn("Contact: a\u{202E}b").detail("x\u{1b}[31m"),
            ..finding(Status::Warn, "unused")
        };
        let doc = json("site", Some("https://example.org/\u{2066}"), &[f]);
        for raw in ["\u{202E}", "\u{2066}", "\\u001b"] {
            assert!(!doc.contains(raw), "{raw:?} reached the report:\n{doc}");
        }
        for needle in [
            r#""summary": "Contact: a\\u{202e}b""#,
            r#""x\\u{1b}[31m""#,
            r#""target": "https://example.org/\\u{2066}""#,
        ] {
            assert!(doc.contains(needle), "{needle} missing:\n{doc}");
        }
    }

    #[test]
    fn dates_round_trip() {
        for (y, m, d) in [(1970, 1, 1), (2000, 2, 29), (2026, 12, 11), (2035, 12, 31)] {
            assert_eq!(civil_from_days(days_from_civil(y, m, d)), (y, m, d));
        }
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_796_947_200 + 3_723), "2026-12-11T01:02:03Z");
    }
}
