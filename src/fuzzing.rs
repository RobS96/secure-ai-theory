//! Entry points for the libFuzzer targets in `fuzz/` (see `fuzz.yml`).
//!
//! Each takes the raw fuzzer bytes and checks the invariants the rest of the
//! crate relies on, on input an attacker controls: text handed to
//! `scan-text`, a web server's response and redirects, and strings written
//! into JSON reports. They are public so the fuzz crate can call them, not
//! a stable API: hidden from the docs, and they may change between versions.
//! The unit tests below run every entry point over sample inputs on stable
//! Rust, so a broken invariant shows up in `cargo test` too.

use crate::{json, site, textscan};

/// `scan-text`: positions are in range and in order, `strip` removes exactly
/// the flagged characters, its output scans clean, and stripping is
/// idempotent.
pub fn text(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let scan = textscan::scan(&text);
    let lines = text.split('\n').collect::<Vec<_>>();
    let mut last = (0, 0);
    for h in &scan.hits {
        assert!(
            h.line >= 1 && h.line <= lines.len(),
            "line {} out of range",
            h.line
        );
        let width = lines[h.line - 1].chars().count();
        assert!(
            h.column >= 1 && h.column <= width,
            "column {} past the end of line {}",
            h.column,
            h.line
        );
        assert!((h.line, h.column) > last, "hits out of order or repeated");
        last = (h.line, h.column);
    }
    let stripped = textscan::strip(&text);
    assert_eq!(
        text.chars().count() - stripped.chars().count(),
        scan.hits.len(),
        "strip removed a different number of characters than scan flagged"
    );
    assert!(
        textscan::scan(&stripped).is_clean(),
        "stripped text still scans dirty: {stripped:?}"
    );
    assert_eq!(
        textscan::strip(&stripped),
        stripped,
        "strip is not idempotent"
    );
    if scan.is_clean() {
        assert_eq!(stripped, text, "strip changed clean text");
    }
}

/// A server's raw HTTP response: parsing never panics, header names come
/// back trimmed and lower-cased, and de-chunking never grows the body.
pub fn http(data: &[u8]) {
    assert!(
        site::dechunk(data).len() <= data.len(),
        "dechunk grew its input"
    );
    if let Ok((_status, headers, body)) = site::parse_response(data) {
        for (name, _) in &headers {
            assert_eq!(name.trim(), name, "header name not trimmed");
            assert_eq!(
                &name.to_ascii_lowercase(),
                name,
                "header name not lower-cased"
            );
        }
        assert!(body.len() <= data.len(), "body longer than the response");
    }
}

/// A URL from the command line, or a `Location` header from a server: what
/// reaches the request line is a path of visible ASCII starting with `/`,
/// and encoding it again changes nothing.
pub fn url(data: &[u8]) {
    let s = String::from_utf8_lossy(data);
    for candidate in [s.to_string(), format!("https://{s}")] {
        if let Ok(t) = site::parse_url(&candidate) {
            check_target(&t);
            for loc in [s.as_ref(), "/next", "//other.example/x"] {
                if let Some(Ok(next)) = site::redirect_target(&t, loc) {
                    check_target(&next);
                }
            }
        }
    }
    let target = site::request_target(&s);
    assert!(target.starts_with('/'), "request target {target:?}");
    assert!(
        target.bytes().all(|b| (0x21..=0x7e).contains(&b)),
        "unsafe byte in request target {target:?}"
    );
}

fn check_target(t: &site::Target) {
    assert!(!t.host.is_empty(), "empty host");
    assert!(
        t.host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-:".contains(&b)),
        "host {:?}",
        t.host
    );
    assert!(t.path.starts_with('/'), "path {:?}", t.path);
    assert!(
        t.path.bytes().all(|b| (0x21..=0x7e).contains(&b)),
        "unsafe byte in path {:?}",
        t.path
    );
    assert_eq!(
        site::request_target(&t.path),
        t.path,
        "encoding is not stable"
    );
}

/// Strings written into JSON reports: `json::escape` always produces one
/// valid JSON string that decodes back to the input.
pub fn json(data: &[u8]) {
    let s = String::from_utf8_lossy(data);
    let escaped = json::escape(&s);
    assert_eq!(
        decode_json_string(&escaped).as_deref(),
        Some(s.as_ref()),
        "escape did not round-trip: {escaped:?}"
    );
}

/// Decode exactly one JSON string literal (RFC 8259), or `None`.
fn decode_json_string(lit: &str) -> Option<String> {
    let inner = lit.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return None,
            c if (c as u32) < 0x20 => return None,
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'b' => out.push('\u{8}'),
                'f' => out.push('\u{c}'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    let hex: String = chars.by_ref().take(4).collect();
                    let v = u32::from_str_radix(&hex, 16).ok()?;
                    out.push(char::from_u32(v)?);
                }
                _ => return None,
            },
            c => out.push(c),
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The seeds under `fuzz/seeds/`, plus hand-picked edge cases and every
    /// pair of them, so each invariant also runs in `cargo test`.
    fn inputs() -> Vec<Vec<u8>> {
        let pieces: [&[u8]; 22] = [
            b"",
            b"plain text",
            "a\u{200C}\u{200B}b".as_bytes(),
            "a\u{200C}\u{FE0F}b".as_bytes(),
            "x\u{200D}\u{200C}y".as_bytes(),
            "\u{1F3F4}\u{E0067}\u{E0062}\u{E0073}\u{E0063}\u{E0074}\u{E007F}".as_bytes(),
            "1\u{FE0F}\u{20E3}".as_bytes(),
            "\u{FEFF}\u{202E}\u{2066}\n\u{E0041}".as_bytes(),
            "\u{2764}\u{FE0F}\u{200D}\u{1F525}".as_bytes(),
            b"\xff\xfe\x00",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n0\r\n\r\n",
            b"HTTP/1.1 301 Moved\r\nLocation: //evil.example/x\r\n\r\n",
            b"ffffffffffffffffffff\r\nabc",
            b"+5\r\nab",
            b"example.com/a b\r\nX: 1#frag",
            b"https://[::1]:8443/x?y#z",
            b"https://user@host/",
            b"https://host:99999/",
            b"//other.example",
            b"%00%",
            b"\x1b[31m\"\\\x7f",
            "\u{D7FF}\u{E000}\u{10FFFF}".as_bytes(),
        ];
        let mut out: Vec<Vec<u8>> = pieces.iter().map(|p| p.to_vec()).collect();
        for a in &pieces {
            for b in &pieces {
                out.push([*a, *b].concat());
            }
        }
        let seeds = concat!(env!("CARGO_MANIFEST_DIR"), "/fuzz/seeds");
        for target in ["text", "http", "url", "json"] {
            let Ok(dir) = std::fs::read_dir(format!("{seeds}/{target}")) else {
                continue;
            };
            for entry in dir.flatten() {
                if let Ok(bytes) = std::fs::read(entry.path()) {
                    out.push(bytes);
                }
            }
        }
        out
    }

    #[test]
    fn every_entry_point_holds_on_the_sample_inputs() {
        let inputs = inputs();
        assert!(inputs.len() > 400);
        for data in &inputs {
            text(data);
            http(data);
            url(data);
            json(data);
        }
    }

    #[test]
    fn the_string_decoder_is_strict() {
        assert_eq!(
            decode_json_string("\"a\\u00e9\\n\"").as_deref(),
            Some("aé\n")
        );
        for bad in ["a", "\"a", "\"a\"b\"", "\"\\x\"", "\"\u{1}\""] {
            assert_eq!(decode_json_string(bad), None, "{bad:?}");
        }
    }
}
