//! A small Markdown reader for the embedded guides.
//!
//! It covers what the repository's documents use: headings, paragraphs,
//! lists, block quotes, fenced code, tables and links. HTML comments (the
//! locale declarations) are skipped. Diagrams are Mermaid source, which
//! GitHub draws; the app shows the source with a note saying so.

use eframe::egui::{self, RichText, Ui};

use crate::look;
use crate::settings::Settings;

/// One block of a document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Block {
    Heading(usize, String),
    Paragraph(String),
    Item {
        depth: usize,
        marker: String,
        text: String,
    },
    Code {
        lang: String,
        text: String,
    },
    Quote(String),
    Table(Vec<Vec<String>>),
    Rule,
    /// Links from the paragraph or item before, shown under it.
    Links(Vec<(String, String)>),
}

/// Inline Markdown to plain text: `[text](url)` becomes `text`, emphasis
/// markers and backticks go. Returns the text and the external links.
pub fn inline(s: &str) -> (String, Vec<(String, String)>) {
    let mut out = String::with_capacity(s.len());
    let mut links = Vec::new();
    let mut rest = s;
    while let Some(open) = rest.find('[') {
        let image = open > 0 && rest[..open].ends_with('!');
        out.push_str(&rest[..if image { open - 1 } else { open }]);
        let after = &rest[open + 1..];
        let parsed = after.find("](").and_then(|close| {
            let target = &after[close + 2..];
            target
                .find(')')
                .map(|end| (&after[..close], &target[..end], &target[end + 1..]))
        });
        match parsed {
            Some((text, url, tail)) => {
                if image {
                    out.push_str(&format!("[picture: {text}]"));
                } else {
                    out.push_str(text);
                    if url.starts_with("https://") {
                        links.push((strip_marks(text), url.to_owned()));
                    }
                }
                rest = tail;
            }
            None => {
                out.push('[');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    (strip_marks(&out), links)
}

fn strip_marks(s: &str) -> String {
    s.replace("**", "").replace("__", "").replace('`', "")
}

fn heading_level(line: &str) -> Option<(usize, &str)> {
    let level = line.chars().take_while(|&c| c == '#').count();
    if (1..=6).contains(&level) {
        line[level..].strip_prefix(' ').map(|t| (level, t.trim()))
    } else {
        None
    }
}

fn list_item(line: &str) -> Option<(usize, String, &str)> {
    let indent = line.len() - line.trim_start().len();
    let t = line.trim_start();
    for m in ["- ", "* ", "+ "] {
        if let Some(rest) = t.strip_prefix(m) {
            return Some((indent / 2, "•".to_owned(), rest));
        }
    }
    let digits = t.chars().take_while(char::is_ascii_digit).count();
    if digits > 0 && digits < 4 {
        let after = &t[digits..];
        if let Some(rest) = after
            .strip_prefix(". ")
            .or_else(|| after.strip_prefix(") "))
        {
            return Some((indent / 2, format!("{}.", &t[..digits]), rest));
        }
    }
    None
}

fn is_table_separator(cells: &[String]) -> bool {
    !cells.is_empty()
        && cells
            .iter()
            .all(|c| !c.is_empty() && c.chars().all(|ch| matches!(ch, '-' | ':' | ' ')))
}

fn table_cells(line: &str) -> Vec<String> {
    let t = line.trim().trim_start_matches('|').trim_end_matches('|');
    t.split('|').map(|c| inline(c.trim()).0).collect()
}

fn flush(para: &mut Vec<String>, blocks: &mut Vec<Block>) {
    if para.is_empty() {
        return;
    }
    let (text, links) = inline(&para.join(" "));
    blocks.push(Block::Paragraph(text));
    if !links.is_empty() {
        blocks.push(Block::Links(links));
    }
    para.clear();
}

/// Parse a document into blocks.
pub fn parse(src: &str) -> Vec<Block> {
    let mut blocks = Vec::new();
    let mut para: Vec<String> = Vec::new();
    let mut lines = src.lines().peekable();
    let mut in_comment = false;
    while let Some(line) = lines.next() {
        let t = line.trim();
        if in_comment {
            in_comment = !t.contains("-->");
            continue;
        }
        if t.starts_with("<!--") {
            flush(&mut para, &mut blocks);
            in_comment = !t.contains("-->");
            continue;
        }
        if let Some(fence) = t.strip_prefix("```").or_else(|| t.strip_prefix("~~~")) {
            flush(&mut para, &mut blocks);
            let lang = fence.trim().to_owned();
            let mut code = Vec::new();
            for l in lines.by_ref() {
                let lt = l.trim_start();
                if lt.starts_with("```") || lt.starts_with("~~~") {
                    break;
                }
                code.push(l);
            }
            blocks.push(Block::Code {
                lang,
                text: code.join("\n"),
            });
            continue;
        }
        if t.is_empty() {
            flush(&mut para, &mut blocks);
            continue;
        }
        if let Some((level, text)) = heading_level(t) {
            flush(&mut para, &mut blocks);
            blocks.push(Block::Heading(level, inline(text).0));
            continue;
        }
        if matches!(t, "---" | "***" | "___") {
            flush(&mut para, &mut blocks);
            blocks.push(Block::Rule);
            continue;
        }
        if t.starts_with('|') {
            flush(&mut para, &mut blocks);
            let mut rows = vec![table_cells(t)];
            while let Some(next) = lines.peek() {
                if !next.trim().starts_with('|') {
                    break;
                }
                rows.push(table_cells(next));
                lines.next();
            }
            rows.retain(|r| !is_table_separator(r));
            blocks.push(Block::Table(rows));
            continue;
        }
        if let Some(q) = t.strip_prefix('>') {
            flush(&mut para, &mut blocks);
            let (text, _) = inline(q.trim());
            match blocks.last_mut() {
                Some(Block::Quote(prev)) if !text.is_empty() => {
                    prev.push(' ');
                    prev.push_str(&text);
                }
                _ => blocks.push(Block::Quote(text)),
            }
            continue;
        }
        if let Some((depth, marker, rest)) = list_item(line) {
            flush(&mut para, &mut blocks);
            let (text, links) = inline(rest);
            blocks.push(Block::Item {
                depth,
                marker,
                text,
            });
            if !links.is_empty() {
                blocks.push(Block::Links(links));
            }
            continue;
        }
        // An indented line straight after a list item continues it.
        if para.is_empty()
            && line.starts_with(' ')
            && let Some(Block::Item { text, .. }) = blocks.last_mut()
        {
            text.push(' ');
            text.push_str(&inline(t).0);
            continue;
        }
        para.push(t.to_owned());
    }
    flush(&mut para, &mut blocks);
    blocks
}

/// Show parsed blocks with the reader's settings.
pub fn show(ui: &mut Ui, s: &Settings, blocks: &[Block], id: &str) {
    let gap = look::paragraph_gap(ui, s);
    for (i, b) in blocks.iter().enumerate() {
        ui.push_id((id, i), |ui| match b {
            Block::Heading(1, text) => {
                let t = look::heading(ui, s, text.as_str());
                ui.label(t);
                ui.add_space(gap * 0.6);
            }
            Block::Heading(2, text) => {
                ui.add_space(gap * 0.5);
                let t = look::subheading(ui, s, text.as_str());
                ui.label(t);
                ui.add_space(gap * 0.4);
            }
            Block::Heading(_, text) => {
                let t = look::body(ui, s, text.as_str()).family(look::bold_family());
                ui.label(t);
                ui.add_space(gap * 0.3);
            }
            Block::Paragraph(text) => {
                let t = look::body(ui, s, text.as_str());
                ui.label(t);
                ui.add_space(gap);
            }
            Block::Item {
                depth,
                marker,
                text,
            } => {
                ui.horizontal_wrapped(|ui| {
                    ui.add_space(*depth as f32 * look::body_size(ui) * 1.2);
                    let t = look::body(ui, s, marker.as_str());
                    ui.label(t);
                    let t = look::body(ui, s, text.as_str());
                    ui.label(t);
                });
                ui.add_space(gap * 0.4);
            }
            Block::Links(links) => {
                ui.horizontal_wrapped(|ui| {
                    for (text, url) in links {
                        ui.hyperlink_to(look::body(ui, s, text.as_str()).small(), url)
                            .on_hover_text(url);
                    }
                });
                ui.add_space(gap * 0.5);
            }
            Block::Code { lang, text } => {
                if lang == "mermaid" {
                    let t = look::body(
                        ui,
                        s,
                        "Diagram source (Mermaid). GitHub draws this as a picture; the app shows its source.",
                    )
                    .small();
                    ui.label(t);
                }
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(text.as_str()).monospace());
                });
                ui.add_space(gap);
            }
            Block::Quote(text) => {
                egui::Frame::group(ui.style()).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    let t = look::body(ui, s, text.as_str()).italics();
                    ui.label(t);
                });
                ui.add_space(gap);
            }
            Block::Table(rows) => {
                egui::ScrollArea::horizontal().show(ui, |ui| {
                    egui::Grid::new("table")
                        .striped(true)
                        .spacing([16.0, 6.0])
                        .show(ui, |ui| {
                            for (r, row) in rows.iter().enumerate() {
                                for cell in row {
                                    let mut t = look::body(ui, s, cell.as_str());
                                    if r == 0 {
                                        t = t.family(look::bold_family());
                                    }
                                    ui.label(t);
                                }
                                ui.end_row();
                            }
                        });
                });
                ui.add_space(gap);
            }
            Block::Rule => {
                ui.separator();
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::embedded_configs::{CONFIGS, DOCS};

    #[test]
    fn parses_the_shapes_the_docs_use() {
        let md = "<!-- locale: en-GB -->\n# Title\n\nSome **bold** `code` and [a link](https://example.com).\n\n- one\n  continued\n- two\n1. first\n\n> quoted\n> more\n\n| A | B |\n|---|:-:|\n| 1 | 2 |\n\n```mermaid\nflowchart TD\n```\n---\n";
        let b = parse(md);
        assert_eq!(b[0], Block::Heading(1, "Title".into()));
        assert_eq!(b[1], Block::Paragraph("Some bold code and a link.".into()));
        assert_eq!(
            b[2],
            Block::Links(vec![("a link".into(), "https://example.com".into())])
        );
        assert!(matches!(&b[3], Block::Item { text, .. } if text == "one continued"));
        assert!(matches!(&b[5], Block::Item { marker, .. } if marker == "1."));
        assert_eq!(b[6], Block::Quote("quoted more".into()));
        assert_eq!(
            b[7],
            Block::Table(vec![
                vec!["A".into(), "B".into()],
                vec!["1".into(), "2".into()]
            ])
        );
        assert!(matches!(&b[8], Block::Code { lang, .. } if lang == "mermaid"));
        assert_eq!(b[9], Block::Rule);
    }

    #[test]
    fn relative_links_keep_their_text_only() {
        let (t, links) = inline("see [the guide](../docs/usage.md) and ![logo](x.png)");
        assert_eq!(t, "see the guide and [picture: logo]");
        assert!(links.is_empty());
    }

    #[test]
    fn unclosed_brackets_survive() {
        assert_eq!(inline("a [b c").0, "a [b c");
        assert_eq!(inline("[x](no close").0, "[x](no close");
    }

    #[test]
    fn every_embedded_document_has_a_title() {
        for d in DOCS {
            let b = parse(d.text);
            assert!(
                matches!(b.first(), Some(Block::Heading(1, _))),
                "{} should start with a level-1 heading",
                d.path
            );
        }
        for c in CONFIGS.iter().filter(|c| c.path.ends_with(".md")) {
            assert!(!parse(c.text).is_empty(), "{}", c.path);
        }
    }
}
