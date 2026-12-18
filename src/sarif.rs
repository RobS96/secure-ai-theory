//! SARIF 2.1.0 output (OASIS Static Analysis Results Interchange Format),
//! for code-scanning dashboards and other tools that read it.
//!
//! - `check` and `site`: one rule per check and one result per finding.
//!   WARN and FAIL are `kind: fail` at level `warning` and `error`; PASS is
//!   `pass`, INFO `informational`, and SKIP `open` (SARIF's word for "could
//!   not tell"). A host or a site has no file, so these results carry no
//!   location; GitHub code scanning, for one, displays only results that
//!   have a location.
//! - `scan-text`: one rule per kind of invisible character, one result per
//!   character with its file, line and column (in Unicode code points, as
//!   `columnKind` says), and one per decoded hidden-text run.
//! - Text from outside the program (a site's robots.txt or security.txt, a
//!   decoded hidden-text run) is escaped as in the human report, because a
//!   dashboard shows these messages to people. Every message also writes
//!   `{` and `}` as `{{` and `}}` (SARIF 2.1.0 section 3.11.5), so a brace
//!   never reads as a placeholder such as `{0}` with no argument behind it.
//!
//! Every document is checked against the official schema in CI.

use crate::json::{Value, obj};
use crate::model::{Finding, Status};
use crate::report::sanitize;
use crate::textscan::{Kind, Scan};

/// The schema URL written into every document.
pub const SCHEMA: &str =
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";

const INFORMATION_URI: &str = "https://github.com/RobS96/secure-ai-theory";

/// A message object. Its text must already be safe to display: braces are
/// the only thing escaped here.
fn text(s: impl Into<String>) -> Value {
    let s = s.into().replace('{', "{{").replace('}', "}}");
    obj([("text", Value::str(s))])
}

fn int(v: usize) -> Value {
    Value::Int(i64::try_from(v).unwrap_or(i64::MAX))
}

fn driver(rules: Vec<Value>) -> Value {
    obj([(
        "driver",
        obj([
            ("name", Value::str("sait")),
            ("version", Value::str(env!("CARGO_PKG_VERSION"))),
            ("semanticVersion", Value::str(env!("CARGO_PKG_VERSION"))),
            ("informationUri", Value::str(INFORMATION_URI)),
            ("rules", Value::Arr(rules)),
        ]),
    )])
}

fn document(run: Value) -> String {
    obj([
        ("$schema", Value::str(SCHEMA)),
        ("version", Value::str("2.1.0")),
        ("runs", Value::Arr(vec![run])),
    ])
    .to_pretty()
}

fn invocation(notes: &[String]) -> Value {
    let mut fields = vec![("executionSuccessful".to_owned(), Value::Bool(true))];
    if !notes.is_empty() {
        let notes = notes
            .iter()
            .map(|n| {
                obj([
                    ("level", Value::str("warning")),
                    ("message", text(sanitize(n))),
                ])
            })
            .collect();
        fields.push(("toolExecutionNotifications".to_owned(), Value::Arr(notes)));
    }
    Value::Arr(vec![Value::Obj(fields)])
}

/// SARIF `kind` and `level` for a status. A level is only written for
/// `kind: fail`: the standard makes every other kind's level `none`.
fn kind_and_level(status: Status) -> (&'static str, Option<&'static str>) {
    match status {
        Status::Fail => ("fail", Some("error")),
        Status::Warn => ("fail", Some("warning")),
        Status::Pass => ("pass", None),
        Status::Info => ("informational", None),
        Status::Skip => ("open", None),
    }
}

/// The findings of `check` or `site` as a SARIF document. `notes` become
/// tool notifications (for example, a site that could not be reached).
#[must_use]
pub fn findings(findings: &[Finding], notes: &[String]) -> String {
    let mut rule_ids: Vec<&str> = Vec::new();
    let mut rules = Vec::new();
    for f in findings {
        if rule_ids.contains(&f.id) {
            continue;
        }
        rule_ids.push(f.id);
        rules.push(obj([
            ("id", Value::str(f.id)),
            ("shortDescription", text(f.title)),
            ("help", text(f.remediation)),
            (
                "properties",
                obj([
                    ("layer", Value::str(f.layer.as_str())),
                    ("tags", Value::strs(f.controls.iter().copied())),
                ]),
            ),
        ]));
    }
    let results = findings
        .iter()
        .map(|f| {
            let (kind, level) = kind_and_level(f.outcome.status);
            // Escaped part by part, so the line breaks between them stay.
            let mut message = sanitize(&f.outcome.summary);
            for d in &f.outcome.details {
                message.push_str("\n- ");
                message.push_str(&sanitize(d));
            }
            let index = rule_ids.iter().position(|id| *id == f.id).unwrap_or(0);
            let mut fields = vec![
                ("ruleId".to_owned(), Value::str(f.id)),
                ("ruleIndex".to_owned(), int(index)),
                ("kind".to_owned(), Value::str(kind)),
            ];
            if let Some(level) = level {
                fields.push(("level".to_owned(), Value::str(level)));
            }
            fields.push(("message".to_owned(), text(message)));
            fields.push((
                "properties".to_owned(),
                obj([("status", Value::str(f.outcome.status.as_str()))]),
            ));
            Value::Obj(fields)
        })
        .collect();
    document(obj([
        ("tool", driver(rules)),
        ("invocations", invocation(notes)),
        ("results", Value::Arr(results)),
    ]))
}

const TEXT_RULES: [(Kind, &str); 6] = [
    (
        Kind::TagCharacter,
        "Unicode tag character outside an emoji flag: can carry hidden text a model reads",
    ),
    (
        Kind::BidiControl,
        "Bidirectional control: can make text display in a different order than it is read",
    ),
    (
        Kind::ZeroWidth,
        "Zero-width character outside a legitimate sequence",
    ),
    (
        Kind::VariationSelector,
        "Variation selector used to carry data rather than choose a glyph",
    ),
    (
        Kind::InvisibleFiller,
        "Character that renders as blank space",
    ),
    (
        Kind::FormatControl,
        "Deprecated or invisible format control",
    ),
];
const HIDDEN_TEXT_RULE: &str = "hidden-text";

/// A file path as a SARIF URI reference: forward slashes, `file://` for an
/// absolute path, and percent-encoding for anything outside the characters
/// a URI path may carry as they are.
#[must_use]
pub fn path_to_uri(path: &str) -> String {
    let unix = path.replace('\\', "/");
    let bytes = unix.as_bytes();
    let drive =
        bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/';
    let prefix = if unix.starts_with('/') {
        "file://"
    } else if drive {
        "file:///"
    } else {
        ""
    };
    let mut out = String::from(prefix);
    for (i, b) in unix.bytes().enumerate() {
        // The drive letter's colon is kept; any other colon is encoded (in a
        // relative path's first segment it would read as a URI scheme).
        let keep = b.is_ascii_alphanumeric()
            || b"-._~!$&'()*+,;=@/".contains(&b)
            || (b == b':' && drive && i == 1);
        if keep {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn text_rules() -> Vec<Value> {
    let mut rules: Vec<Value> = TEXT_RULES
        .iter()
        .map(|(kind, desc)| {
            obj([
                ("id", Value::str(kind.as_str())),
                ("shortDescription", text(*desc)),
                (
                    "help",
                    text("Remove it (sait scan-text --strip), or confirm it is meant to be there."),
                ),
            ])
        })
        .collect();
    rules.push(obj([
        ("id", Value::str(HIDDEN_TEXT_RULE)),
        (
            "shortDescription",
            text("Text hidden in tag characters, decoded so a reviewer can read it"),
        ),
        (
            "help",
            text(
                "Treat it as an attempted prompt injection: remove it and find where it came from.",
            ),
        ),
    ]));
    rules
}

/// One location in `source` (`None` for standard input, which has no URI).
fn location(source: &str, line: usize, column: Option<usize>) -> Option<Value> {
    if source == "-" {
        return None;
    }
    let mut region = vec![("startLine".to_owned(), int(line))];
    if let Some(c) = column {
        region.push(("startColumn".to_owned(), int(c)));
        region.push(("endColumn".to_owned(), int(c + 1)));
    }
    Some(Value::Arr(vec![obj([(
        "physicalLocation",
        obj([
            (
                "artifactLocation",
                obj([("uri", Value::str(path_to_uri(source)))]),
            ),
            ("region", Value::Obj(region)),
        ]),
    )])]))
}

fn text_result(rule: &str, index: usize, message: String, loc: Option<Value>) -> Value {
    let mut fields = vec![
        ("ruleId".to_owned(), Value::str(rule)),
        ("ruleIndex".to_owned(), int(index)),
        ("kind".to_owned(), Value::str("fail")),
        ("level".to_owned(), Value::str("error")),
        ("message".to_owned(), text(message)),
    ];
    if let Some(loc) = loc {
        fields.push(("locations".to_owned(), loc));
    }
    Value::Obj(fields)
}

/// The result of `scan-text` as a SARIF document. `source` is the path
/// given on the command line, or `-` for standard input (no location).
#[must_use]
pub fn text_scan(source: &str, scan: &Scan) -> String {
    let mut results: Vec<Value> = scan
        .hits
        .iter()
        .map(|h| {
            let index = TEXT_RULES
                .iter()
                .position(|(k, _)| *k == h.kind)
                .unwrap_or(0);
            text_result(
                h.kind.as_str(),
                index,
                format!("U+{:04X} ({})", h.code_point, h.kind.as_str()),
                location(source, h.line, Some(h.column)),
            )
        })
        .collect();
    results.extend(scan.hidden.iter().map(|h| {
        text_result(
            HIDDEN_TEXT_RULE,
            TEXT_RULES.len(),
            format!("hidden text: {}", sanitize(&h.text)),
            location(source, h.line, None),
        )
    }));
    let mut run = vec![
        ("tool".to_owned(), driver(text_rules())),
        ("invocations".to_owned(), invocation(&[])),
        ("columnKind".to_owned(), Value::str("unicodeCodePoints")),
    ];
    if source != "-" {
        run.push((
            "artifacts".to_owned(),
            Value::Arr(vec![obj([(
                "location",
                obj([("uri", Value::str(path_to_uri(source)))]),
            )])]),
        ));
    }
    run.push(("results".to_owned(), Value::Arr(results)));
    document(Value::Obj(run))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Layer, Outcome};
    use crate::textscan;

    fn finding(id: &'static str, outcome: Outcome) -> Finding {
        Finding {
            id,
            layer: Layer::Underlay,
            title: "Title",
            controls: &["SAI-U-01", "SAI-U-02"],
            remediation: "fix it",
            outcome,
        }
    }

    #[test]
    fn statuses_map_to_sarif_kinds_and_levels() {
        assert_eq!(kind_and_level(Status::Fail), ("fail", Some("error")));
        assert_eq!(kind_and_level(Status::Warn), ("fail", Some("warning")));
        assert_eq!(kind_and_level(Status::Pass), ("pass", None));
        assert_eq!(kind_and_level(Status::Info), ("informational", None));
        assert_eq!(kind_and_level(Status::Skip), ("open", None));
    }

    #[test]
    fn findings_document_has_rules_results_and_no_levels_on_passes() {
        let doc = findings(
            &[
                finding("SAIT-A", Outcome::fail("bad").detail("evidence")),
                finding("SAIT-B", Outcome::pass("good")),
            ],
            &["note".to_owned()],
        );
        for needle in [
            "\"version\": \"2.1.0\"",
            SCHEMA,
            "\"ruleId\": \"SAIT-A\"",
            "\"ruleIndex\": 1",
            "\"level\": \"error\"",
            "\"text\": \"bad\\n- evidence\"",
            "\"SAI-U-02\"",
            "\"layer\": \"underlay\"",
            "\"toolExecutionNotifications\"",
        ] {
            assert!(doc.contains(needle), "{needle} missing:\n{doc}");
        }
        assert_eq!(doc.matches("\"level\": \"error\"").count(), 1);
        assert_eq!(doc.matches("\"kind\": \"pass\"").count(), 1);
    }

    #[test]
    fn text_scan_document_locates_each_character() {
        let scan = textscan::scan("ok\nab\u{200B}c\u{E0048}\u{E0069}\n");
        let doc = text_scan("dir/a b.txt", &scan);
        for needle in [
            "\"columnKind\": \"unicodeCodePoints\"",
            "\"uri\": \"dir/a%20b.txt\"",
            "\"startLine\": 2",
            "\"startColumn\": 3",
            "\"ruleId\": \"zero-width\"",
            "\"text\": \"hidden text: Hi\"",
        ] {
            assert!(doc.contains(needle), "{needle} missing:\n{doc}");
        }
        // Standard input has no location.
        let doc = text_scan("-", &scan);
        assert!(!doc.contains("physicalLocation") && !doc.contains("artifacts"));
    }

    #[test]
    fn paths_become_uri_references() {
        assert_eq!(path_to_uri("notes.txt"), "notes.txt");
        assert_eq!(path_to_uri("a dir/50%.md"), "a%20dir/50%25.md");
        assert_eq!(path_to_uri("/tmp/x y"), "file:///tmp/x%20y");
        assert_eq!(
            path_to_uri("C:\\Users\\me\\n.txt"),
            "file:///C:/Users/me/n.txt"
        );
        assert_eq!(
            path_to_uri("r\u{e9}sum\u{e9}#1?.txt"),
            "r%C3%A9sum%C3%A9%231%3F.txt"
        );
        // A colon in a relative path's first segment would read as a scheme.
        assert_eq!(path_to_uri("c:d"), "c%3Ad");
    }

    // A site's robots.txt and security.txt, and a file given to scan-text,
    // control these strings: a code-scanning dashboard shows them to people.
    #[test]
    fn messages_escape_untrusted_text_and_double_braces() {
        let doc = findings(
            &[finding(
                "SAIT-A",
                Outcome::warn("Content-Signal: a\u{202E}b").detail("Contact: x\u{1b}[31m {0}"),
            )],
            &["could not reach x: \u{2066}{1}".to_owned()],
        );
        for raw in ["\u{202E}", "\u{2066}", "\\u001b"] {
            assert!(!doc.contains(raw), "{raw:?} reached the document:\n{doc}");
        }
        for needle in [
            // Each part is escaped on its own, so the line breaks stay real.
            r#""text": "Content-Signal: a\\u{{202e}}b\n- Contact: x\\u{{1b}}[31m {{0}}""#,
            // SARIF 2.1.0 section 3.11.5: "{" and "}" are written "{{" and "}}"
            // in every message, or "{1}" reads as a placeholder with no argument.
            r#""text": "could not reach x: \\u{{2066}}{{1}}""#,
        ] {
            assert!(doc.contains(needle), "{needle} missing:\n{doc}");
        }
    }

    #[test]
    fn hidden_text_messages_double_braces() {
        // Smuggled "{0}" and a smuggled BEL, which the decoder writes as \u{7}.
        let smuggled: String = "{0}\u{7}"
            .bytes()
            .map(|b| char::from_u32(0xE0000 + u32::from(b)).unwrap_or('?'))
            .collect();
        let scan = textscan::scan(&format!("x{smuggled}"));
        assert_eq!(scan.hidden.len(), 1);
        let doc = text_scan("notes.txt", &scan);
        let needle = r#""text": "hidden text: {{0}}\\u{{7}}""#;
        assert!(doc.contains(needle), "{needle} missing:\n{doc}");
    }

    #[test]
    fn fixed_texts_double_braces_too() {
        assert_eq!(
            text("a {0} b }").to_pretty(),
            obj([("text", Value::str("a {{0}} b }}"))]).to_pretty()
        );
    }
}
