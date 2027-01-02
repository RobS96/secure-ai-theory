//! `sait`: the Secure AI Theory command-line tool.
//!
//! Exit codes: 0 = nothing failed; 1 = a FAIL (or a WARN under `--strict`),
//! or hidden characters found by `scan-text`; 2 = usage or input error;
//! 101 = internal error (a panic: a bug to report).

#![forbid(unsafe_code)]

use std::io::{self, Read, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use secure_ai_theory::checks::{self, Context};
use secure_ai_theory::json::{Value, obj};
use secure_ai_theory::model::{Layer, Tally};
use secure_ai_theory::site::{self, Groups};
use secure_ai_theory::{catalogue, report, sarif, selftest, textscan};

const USAGE: &str = "\
sait - Secure AI Theory posture checker (read-only)

USAGE:
    sait check     [--layer core|overlay|underlay] [--skip ID]... [--json | --sarif] [--strict]
    sait site      <https://host[/path]> [--cnsa] [--timeout SECS] [--json | --sarif] [--strict]
    sait scan-text [--json | --sarif | --strip] <FILE | ->
    sait self-test [--json]
    sait controls  [--layer L] [--json | --oscal | --markdown | --arguments]
    sait version
    sait help

COMMANDS:
    check      Audit this host against the core, overlay and underlay checks.
    site       Audit a public web property: AI-crawler preferences, security.txt,
               browser security headers, edge, TLS 1.3 and hybrid post-quantum
               key exchange. Three GET requests, HTTPS redirects followed; no
               cookies or credentials.
    scan-text  Find invisible characters (Unicode tags, bidi controls, zero-width,
               variation-selector runs) and decode hidden tag-character text.
    self-test  Known-answer and round-trip tests of ML-KEM-1024, ML-DSA-87,
               AES-256-GCM, SHA-384 and SHA-512 in this binary's AWS-LC module.
    controls   Print the control catalogue and its framework crosswalk. With
               --arguments and --layer, print why each control holds and what
               would show that it does not.

OUTPUT:
    --json     sait's own report format (report_format 1).
    --sarif    SARIF 2.1.0, for code-scanning tools. Exit codes are the same.

EXIT CODES:
    0  nothing failed          1  FAIL found (or WARN with --strict; hidden text found)
    2  usage or input error    101  internal error (a bug: please report it)

sait never changes settings, never reads secret values, and never sends data
anywhere except the three requests `sait site` makes to the URL you give it
(and to where that site redirects them).
";

/// Largest input `scan-text` reads.
const SCAN_LIMIT: u64 = 16 * 1024 * 1024;

struct UsageError(String);

type CmdResult = Result<ExitCode, UsageError>;

fn usage_err(msg: impl Into<String>) -> UsageError {
    UsageError(msg.into())
}

fn exit(code: i32) -> ExitCode {
    ExitCode::from(u8::try_from(code).unwrap_or(2))
}

fn out(text: &str) {
    let mut stdout = io::stdout().lock();
    // A closed pipe (`sait ... | head`) is not an error worth reporting.
    let _ = stdout.write_all(text.as_bytes());
    let _ = stdout.flush();
}

/// Simple flag cursor: flags may appear in any order after the command.
struct Args {
    items: Vec<String>,
}

impl Args {
    fn flag(&mut self, name: &str) -> bool {
        let before = self.items.len();
        self.items.retain(|a| a != name);
        self.items.len() != before
    }

    fn values(&mut self, name: &str) -> Result<Vec<String>, UsageError> {
        let mut found = Vec::new();
        let mut i = 0;
        while i < self.items.len() {
            if self.items[i] == name {
                if i + 1 >= self.items.len() {
                    return Err(usage_err(format!("{name} needs a value")));
                }
                found.push(self.items.remove(i + 1));
                self.items.remove(i);
            } else if let Some(v) = self.items[i].strip_prefix(&format!("{name}=")) {
                found.push(v.to_owned());
                self.items.remove(i);
            } else {
                i += 1;
            }
        }
        Ok(found)
    }

    fn value(&mut self, name: &str) -> Result<Option<String>, UsageError> {
        let mut v = self.values(name)?;
        if v.len() > 1 {
            return Err(usage_err(format!("{name} given more than once")));
        }
        Ok(v.pop())
    }

    fn positional(&mut self) -> Result<Vec<String>, UsageError> {
        if let Some(bad) = self
            .items
            .iter()
            .find(|a| a.starts_with("--") || (a.starts_with('-') && a.len() > 1))
        {
            return Err(usage_err(format!("unknown option {bad}")));
        }
        Ok(std::mem::take(&mut self.items))
    }
}

fn parse_layer(v: Option<String>) -> Result<Option<Layer>, UsageError> {
    v.map(|s| Layer::parse(&s).ok_or_else(|| usage_err(format!("unknown layer {s:?}"))))
        .transpose()
}

/// `--json` and `--sarif` are two answers to one question.
fn output_format(a: &mut Args) -> Result<(bool, bool), UsageError> {
    let json = a.flag("--json");
    let sarif = a.flag("--sarif");
    if json && sarif {
        return Err(usage_err("--json and --sarif cannot be combined"));
    }
    Ok((json, sarif))
}

fn cmd_check(mut a: Args) -> CmdResult {
    let (json, sarif) = output_format(&mut a)?;
    let strict = a.flag("--strict");
    let layer = parse_layer(a.value("--layer")?)?;
    let skip = a.values("--skip")?;
    if !a.positional()?.is_empty() {
        return Err(usage_err("check takes no positional arguments"));
    }
    // A mistyped ID would otherwise leave the check running unnoticed.
    if let Some(s) = skip
        .iter()
        .find(|s| !checks::CHECKS.iter().any(|c| c.id.eq_ignore_ascii_case(s)))
    {
        return Err(usage_err(format!(
            "unknown check {s:?} for --skip (the IDs are listed in the report, e.g. SAIT-UND-03)"
        )));
    }
    let findings = checks::run(&Context::current(), layer, &skip);
    if json {
        out(&report::json("check", None, &findings));
    } else if sarif {
        out(&sarif::findings(&findings, &[]));
    } else {
        out(&report::human("host check", &findings));
    }
    Ok(exit(Tally::of(&findings).exit_code(strict)))
}

fn cmd_site(mut a: Args) -> CmdResult {
    let (json, sarif) = output_format(&mut a)?;
    let strict = a.flag("--strict");
    let groups = if a.flag("--cnsa") {
        Groups::Cnsa
    } else {
        Groups::Default
    };
    let timeout = match a.value("--timeout")? {
        None => Duration::from_secs(15),
        Some(s) => match s.parse::<u64>() {
            Ok(n @ 1..=120) => Duration::from_secs(n),
            _ => return Err(usage_err("--timeout takes whole seconds from 1 to 120")),
        },
    };
    let pos = a.positional()?;
    let [url] = pos.as_slice() else {
        return Err(usage_err("site needs exactly one https:// URL"));
    };
    site::parse_url(url).map_err(usage_err)?;
    match site::audit(url, groups, timeout) {
        Ok(findings) => {
            if json {
                out(&report::json("site", Some(url), &findings));
            } else if sarif {
                out(&sarif::findings(&findings, &[]));
            } else {
                out(&report::human(
                    &format!("site audit of {}", report::sanitize(url)),
                    &findings,
                ));
            }
            Ok(exit(Tally::of(&findings).exit_code(strict)))
        }
        Err(e) => {
            // Unreachable is indeterminate, not a failure of the site.
            let msg = format!(
                "SKIP: could not reach {}: {}",
                report::sanitize(url),
                report::sanitize(&e)
            );
            if json {
                out(&obj([
                    ("tool", Value::str("sait")),
                    ("version", Value::str(env!("CARGO_PKG_VERSION"))),
                    ("report_format", Value::Int(report::REPORT_FORMAT)),
                    ("command", Value::str("site")),
                    ("target", Value::str(report::sanitize(url))),
                    ("skipped", Value::str(report::sanitize(&e))),
                    ("findings", Value::Arr(Vec::new())),
                ])
                .to_pretty());
            } else if sarif {
                out(&sarif::findings(
                    &[],
                    &[format!("could not reach {url}: {e}")],
                ));
            } else {
                out(&format!("{msg}\n"));
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn read_input(src: &str) -> Result<String, UsageError> {
    let mut bytes = Vec::new();
    let res = if src == "-" {
        io::stdin()
            .lock()
            .take(SCAN_LIMIT + 1)
            .read_to_end(&mut bytes)
    } else {
        std::fs::File::open(Path::new(src))
            .and_then(|f| f.take(SCAN_LIMIT + 1).read_to_end(&mut bytes))
    };
    res.map_err(|e| usage_err(format!("cannot read {src}: {e}")))?;
    if bytes.len() as u64 > SCAN_LIMIT {
        return Err(usage_err(format!(
            "{src} is larger than {} MiB",
            SCAN_LIMIT >> 20
        )));
    }
    String::from_utf8(bytes).map_err(|e| {
        usage_err(format!(
            "{src} is not valid UTF-8 (first bad byte at offset {})",
            e.utf8_error().valid_up_to()
        ))
    })
}

fn cmd_scan_text(mut a: Args) -> CmdResult {
    let (json, sarif) = output_format(&mut a)?;
    let strip = a.flag("--strip");
    if (json || sarif) && strip {
        return Err(usage_err(
            "--strip cannot be combined with --json or --sarif",
        ));
    }
    let pos = a.positional_allow_dash()?;
    let [src] = pos.as_slice() else {
        return Err(usage_err(
            "scan-text needs one FILE, or - for standard input",
        ));
    };
    let text = read_input(src)?;
    let scan = textscan::scan(&text);
    if strip {
        out(&textscan::strip(&text));
        eprintln!("sait: removed {} invisible character(s)", scan.hits.len());
        return Ok(ExitCode::SUCCESS);
    }
    if sarif {
        out(&sarif::text_scan(src, &scan));
    } else if json {
        let hits = scan
            .hits
            .iter()
            .map(|h| {
                obj([
                    (
                        "line",
                        Value::Int(i64::try_from(h.line).unwrap_or(i64::MAX)),
                    ),
                    (
                        "column",
                        Value::Int(i64::try_from(h.column).unwrap_or(i64::MAX)),
                    ),
                    ("code_point", Value::str(format!("U+{:04X}", h.code_point))),
                    ("kind", Value::str(h.kind.as_str())),
                ])
            })
            .collect();
        let hidden = scan
            .hidden
            .iter()
            .map(|h| {
                obj([
                    (
                        "line",
                        Value::Int(i64::try_from(h.line).unwrap_or(i64::MAX)),
                    ),
                    ("text", Value::str(h.text.clone())),
                ])
            })
            .collect();
        out(&obj([
            ("tool", Value::str("sait")),
            ("version", Value::str(env!("CARGO_PKG_VERSION"))),
            ("report_format", Value::Int(report::REPORT_FORMAT)),
            ("command", Value::str("scan-text")),
            ("source", Value::str(report::sanitize(src))),
            ("clean", Value::Bool(scan.is_clean())),
            ("hits", Value::Arr(hits)),
            ("hidden_text", Value::Arr(hidden)),
        ])
        .to_pretty());
    } else if scan.is_clean() {
        out(&format!(
            "{}: clean (no invisible characters)\n",
            report::sanitize(src)
        ));
    } else {
        let mut s = format!(
            "{}: {} invisible character(s)\n",
            report::sanitize(src),
            scan.hits.len()
        );
        for h in &scan.hits {
            s.push_str(&format!(
                "  {}:{}  U+{:04X}  {}\n",
                h.line,
                h.column,
                h.code_point,
                h.kind.as_str()
            ));
        }
        for h in &scan.hidden {
            s.push_str(&format!(
                "  hidden text at line {}: {}\n",
                h.line,
                report::sanitize(&h.text)
            ));
        }
        out(&s);
    }
    Ok(if scan.is_clean() {
        ExitCode::SUCCESS
    } else {
        exit(1)
    })
}

impl Args {
    /// Like [`Args::positional`] but accepts a lone `-` (standard input).
    fn positional_allow_dash(&mut self) -> Result<Vec<String>, UsageError> {
        if let Some(bad) = self
            .items
            .iter()
            .find(|a| a.as_str() != "-" && a.starts_with('-'))
        {
            return Err(usage_err(format!("unknown option {bad}")));
        }
        Ok(std::mem::take(&mut self.items))
    }
}

fn cmd_self_test(mut a: Args) -> CmdResult {
    let json = a.flag("--json");
    if !a.positional()?.is_empty() {
        return Err(usage_err("self-test takes no positional arguments"));
    }
    let results = selftest::run();
    let ok = results.iter().all(|r| r.ok);
    if json {
        out(&obj([
            ("tool", Value::str("sait")),
            ("version", Value::str(env!("CARGO_PKG_VERSION"))),
            ("report_format", Value::Int(report::REPORT_FORMAT)),
            ("command", Value::str("self-test")),
            ("module", Value::str(selftest::module_description())),
            ("ok", Value::Bool(ok)),
            (
                "results",
                Value::Arr(
                    results
                        .iter()
                        .map(|r| {
                            obj([
                                ("algorithm", Value::str(r.algorithm)),
                                ("standard", Value::str(r.standard)),
                                ("ok", Value::Bool(r.ok)),
                                ("note", Value::str(r.note.clone())),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])
        .to_pretty());
    } else {
        let mut s = format!("{}\n", selftest::module_description());
        for r in &results {
            s.push_str(&format!(
                "  {}  {:<12} {:<22} {}\n",
                if r.ok { "PASS" } else { "FAIL" },
                r.algorithm,
                r.standard,
                r.note
            ));
        }
        s.push_str(if ok {
            "CNSA 2.0 self-test passed\n"
        } else {
            "CNSA 2.0 self-test FAILED\n"
        });
        out(&s);
    }
    Ok(if ok { ExitCode::SUCCESS } else { exit(1) })
}

fn cmd_controls(mut a: Args) -> CmdResult {
    let json = a.flag("--json");
    let oscal = a.flag("--oscal");
    let markdown = a.flag("--markdown");
    let arguments = a.flag("--arguments");
    let layer = parse_layer(a.value("--layer")?)?;
    if !a.positional()?.is_empty() {
        return Err(usage_err("controls takes no positional arguments"));
    }
    if [json, oscal, markdown, arguments]
        .into_iter()
        .filter(|f| *f)
        .count()
        > 1
    {
        return Err(usage_err(
            "choose one of --json, --oscal, --markdown, --arguments",
        ));
    }
    if layer.is_some() && (json || oscal || markdown) {
        return Err(usage_err(
            "--layer applies to the plain listing and --arguments only",
        ));
    }
    if arguments {
        // Each layer's page is written in its own English, so there is no
        // page for all three.
        let Some(layer) = layer else {
            return Err(usage_err("--arguments needs --layer"));
        };
        out(&catalogue::arguments_markdown(layer));
    } else if json {
        out(&catalogue::to_json());
    } else if oscal {
        out(&catalogue::to_oscal());
    } else if markdown {
        out(&catalogue::to_markdown());
    } else {
        let mut s = format!(
            "Secure AI Theory control catalogue {} ({} controls)\n",
            catalogue::VERSION,
            catalogue::CONTROLS.len()
        );
        for l in Layer::ALL
            .into_iter()
            .filter(|l| layer.is_none_or(|x| x == *l))
        {
            s.push_str(&format!(
                "\n{} ({}, {})\n",
                l.title(),
                l.locale(),
                l.reasoning()
            ));
            for c in catalogue::CONTROLS.iter().filter(|c| c.layer == l) {
                let checks = if c.checks.is_empty() {
                    String::new()
                } else {
                    format!("  [{}]", c.checks.join(", "))
                };
                s.push_str(&format!("  {:<9} {}{checks}\n", c.id, c.title));
            }
        }
        out(&s);
    }
    Ok(ExitCode::SUCCESS)
}

fn run(argv: Vec<String>) -> CmdResult {
    let mut it = argv.into_iter();
    let cmd = it.next().unwrap_or_else(|| "help".to_owned());
    let args = Args {
        items: it.collect(),
    };
    match cmd.as_str() {
        "check" => cmd_check(args),
        "site" => cmd_site(args),
        "scan-text" => cmd_scan_text(args),
        "self-test" | "selftest" => cmd_self_test(args),
        "controls" => cmd_controls(args),
        "version" | "--version" | "-V" => {
            out(&format!(
                "sait {} ({}; {})\n",
                env!("CARGO_PKG_VERSION"),
                report::platform(),
                selftest::module_description()
            ));
            Ok(ExitCode::SUCCESS)
        }
        "help" | "--help" | "-h" => {
            out(USAGE);
            Ok(ExitCode::SUCCESS)
        }
        other => Err(usage_err(format!("unknown command {other:?}"))),
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = match std::env::args_os()
        .skip(1)
        .map(|a| a.into_string())
        .collect::<Result<_, _>>()
    {
        Ok(v) => v,
        Err(_) => {
            eprintln!("sait: arguments must be valid Unicode");
            return exit(2);
        }
    };
    match run(argv) {
        Ok(code) => code,
        Err(UsageError(msg)) => {
            eprintln!("sait: {msg}\n\nRun `sait help` for usage.");
            exit(2)
        }
    }
}
