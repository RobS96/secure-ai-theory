//! Fonts, colours and text styles, all derived from [`Settings`].
//!
//! Status is never shown by colour alone (WCAG 1.4.1): every status carries
//! a symbol and a word as well. The status colours come from the Okabe–Ito
//! palette, which stays distinguishable with the common colour-vision
//! deficiencies.

use std::sync::Arc;

use eframe::egui::{
    self, Color32, FontData, FontDefinitions, FontFamily, RichText, Stroke, TextStyle, Ui, Visuals,
};
use secure_ai_theory::model::Status;

use crate::settings::{Background, FontChoice, Settings};

const ATKINSON_REGULAR: &[u8] = include_bytes!("../assets/fonts/AtkinsonHyperlegible-Regular.ttf");
const ATKINSON_BOLD: &[u8] = include_bytes!("../assets/fonts/AtkinsonHyperlegible-Bold.ttf");
const OPENDYSLEXIC_REGULAR: &[u8] = include_bytes!("../assets/fonts/OpenDyslexic-Regular.otf");
const OPENDYSLEXIC_BOLD: &[u8] = include_bytes!("../assets/fonts/OpenDyslexic-Bold.otf");

/// Family used for headings and emphasis.
pub fn bold_family() -> FontFamily {
    FontFamily::Name("sait-bold".into())
}

/// Install the chosen typeface first, with egui's fonts behind it for any
/// symbol the typeface lacks.
pub fn install_fonts(ctx: &egui::Context, choice: FontChoice) {
    let mut defs = FontDefinitions::default();
    let builtin_prop = defs
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    let mut add = |name: &str, bytes: &'static [u8]| {
        defs.font_data
            .insert(name.to_owned(), Arc::new(FontData::from_static(bytes)));
    };
    add("atkinson", ATKINSON_REGULAR);
    add("atkinson-bold", ATKINSON_BOLD);
    add("opendyslexic", OPENDYSLEXIC_REGULAR);
    add("opendyslexic-bold", OPENDYSLEXIC_BOLD);
    let (regular, bold): (Vec<String>, Vec<String>) = match choice {
        FontChoice::Atkinson => (vec!["atkinson".into()], vec!["atkinson-bold".into()]),
        FontChoice::OpenDyslexic => (
            vec!["opendyslexic".into()],
            vec!["opendyslexic-bold".into()],
        ),
        FontChoice::BuiltIn => (Vec::new(), Vec::new()),
    };
    let mut prop = regular;
    prop.extend(builtin_prop.iter().cloned());
    let mut strong = bold;
    strong.extend(prop.iter().cloned());
    defs.families.insert(FontFamily::Proportional, prop);
    defs.families.insert(bold_family(), strong);
    ctx.set_fonts(defs);
}

/// (page, text, accent) colours for a background.
pub fn palette(bg: Background) -> (Color32, Color32, Color32) {
    match bg {
        Background::Light => (
            Color32::from_rgb(0xFF, 0xFF, 0xFF),
            Color32::from_rgb(0x1B, 0x1B, 0x1B),
            Color32::from_rgb(0x00, 0x5A, 0x9C),
        ),
        Background::Cream => (
            Color32::from_rgb(0xFA, 0xF4, 0xE3),
            Color32::from_rgb(0x22, 0x22, 0x22),
            Color32::from_rgb(0x00, 0x55, 0x8F),
        ),
        Background::SoftBlue => (
            Color32::from_rgb(0xE5, 0xEF, 0xF8),
            Color32::from_rgb(0x1F, 0x24, 0x2B),
            Color32::from_rgb(0x00, 0x4F, 0x86),
        ),
        Background::SoftPeach => (
            Color32::from_rgb(0xFC, 0xEB, 0xDC),
            Color32::from_rgb(0x25, 0x20, 0x1C),
            Color32::from_rgb(0x00, 0x52, 0x88),
        ),
        Background::SoftGreen => (
            Color32::from_rgb(0xE6, 0xF3, 0xE4),
            Color32::from_rgb(0x1E, 0x25, 0x1E),
            Color32::from_rgb(0x00, 0x52, 0x88),
        ),
        Background::SoftGrey => (
            Color32::from_rgb(0xEC, 0xEC, 0xEA),
            Color32::from_rgb(0x1E, 0x1E, 0x1E),
            Color32::from_rgb(0x00, 0x55, 0x8F),
        ),
        Background::Dark => (
            Color32::from_rgb(0x1E, 0x1F, 0x22),
            Color32::from_rgb(0xE6, 0xE6, 0xE6),
            Color32::from_rgb(0x8C, 0xC4, 0xFF),
        ),
        Background::HighContrast => (
            Color32::BLACK,
            Color32::WHITE,
            Color32::from_rgb(0xFF, 0xE0, 0x00),
        ),
    }
}

fn is_dark(bg: Background) -> bool {
    matches!(bg, Background::Dark | Background::HighContrast)
}

/// Visuals for a background.
pub fn visuals(bg: Background) -> Visuals {
    let (page, text, accent) = palette(bg);
    let mut v = if is_dark(bg) {
        Visuals::dark()
    } else {
        Visuals::light()
    };
    v.override_text_color = Some(text);
    v.panel_fill = page;
    v.window_fill = page;
    v.hyperlink_color = accent;
    v.selection.bg_fill = accent.gamma_multiply(0.35);
    v.selection.stroke = Stroke::new(1.5, text);
    // Text fields a little darker or lighter than the page, so they read as fields.
    v.extreme_bg_color = if is_dark(bg) {
        page.gamma_multiply(0.6)
    } else {
        Color32::from_rgb(
            page.r().saturating_sub(10),
            page.g().saturating_sub(10),
            page.b().saturating_sub(10),
        )
    };
    if bg == Background::HighContrast {
        for w in [
            &mut v.widgets.inactive,
            &mut v.widgets.hovered,
            &mut v.widgets.active,
            &mut v.widgets.open,
        ] {
            w.bg_stroke = Stroke::new(1.5, Color32::WHITE);
            w.fg_stroke = Stroke::new(1.5, Color32::WHITE);
        }
        v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, Color32::WHITE);
        v.widgets.hovered.bg_stroke = Stroke::new(2.0, accent);
    }
    v
}

/// Apply every setting except the typeface. Cheap enough to run on every
/// frame a slider moves; [`install_fonts`] runs only when the typeface changes.
pub fn apply_style(ctx: &egui::Context, s: &Settings) {
    let v = visuals(s.background);
    ctx.set_visuals_of(egui::Theme::Light, v.clone());
    ctx.set_visuals_of(egui::Theme::Dark, v);
    ctx.set_zoom_factor(s.text_scale);
    let motion = if s.reduce_motion { 0.0 } else { 1.0 / 12.0 };
    ctx.all_styles_mut(|style| {
        style.animation_time = motion;
        style.spacing.item_spacing = egui::vec2(8.0, 6.0);
        style.spacing.button_padding = egui::vec2(10.0, 5.0);
        style.spacing.interact_size.y = 26.0;
    });
}

/// Body text size in points.
pub fn body_size(ui: &Ui) -> f32 {
    ui.style()
        .text_styles
        .get(&TextStyle::Body)
        .map_or(14.0, |f| f.size)
}

/// Body text with the reader's spacing applied.
pub fn body(ui: &Ui, s: &Settings, text: impl Into<String>) -> RichText {
    let size = body_size(ui);
    RichText::new(text)
        .extra_letter_spacing(s.letter_spacing * size)
        .line_height(Some(s.line_height * size))
}

/// A heading in the bold family.
pub fn heading(ui: &Ui, s: &Settings, text: impl Into<String>) -> RichText {
    let size = body_size(ui) * 1.45;
    RichText::new(text)
        .family(bold_family())
        .size(size)
        .extra_letter_spacing(s.letter_spacing * size * 0.6)
        .line_height(Some(s.line_height.max(1.2) * size))
}

/// A sub-heading in the bold family.
pub fn subheading(ui: &Ui, s: &Settings, text: impl Into<String>) -> RichText {
    let size = body_size(ui) * 1.15;
    RichText::new(text)
        .family(bold_family())
        .size(size)
        .extra_letter_spacing(s.letter_spacing * size * 0.8)
        .line_height(Some(s.line_height * size))
}

/// Paragraph gap in points.
pub fn paragraph_gap(ui: &Ui, s: &Settings) -> f32 {
    s.paragraph_spacing * body_size(ui) * 0.6
}

/// Okabe–Ito colour for a status, adjusted for the background.
pub fn status_color(status: Status, bg: Background) -> Color32 {
    let dark = is_dark(bg);
    match status {
        Status::Pass => {
            if dark {
                Color32::from_rgb(0x4F, 0xD1, 0xA5)
            } else {
                Color32::from_rgb(0x00, 0x7A, 0x57)
            }
        }
        Status::Info => {
            if dark {
                Color32::from_rgb(0x7F, 0xBF, 0xF0)
            } else {
                Color32::from_rgb(0x00, 0x5F, 0x99)
            }
        }
        Status::Skip => {
            if dark {
                Color32::from_rgb(0xC8, 0xC8, 0xC8)
            } else {
                Color32::from_rgb(0x55, 0x55, 0x55)
            }
        }
        Status::Warn => {
            if dark {
                Color32::from_rgb(0xF5, 0xC0, 0x4A)
            } else {
                Color32::from_rgb(0x9A, 0x5B, 0x00)
            }
        }
        Status::Fail => {
            if dark {
                Color32::from_rgb(0xFF, 0x8C, 0x5A)
            } else {
                Color32::from_rgb(0xB0, 0x3A, 0x00)
            }
        }
    }
}

/// Symbol for a status (paired with a word wherever it is shown).
pub fn status_symbol(status: Status) -> &'static str {
    match status {
        Status::Pass => "✔",
        Status::Info => "ℹ",
        Status::Skip => "?",
        Status::Warn => "⚠",
        Status::Fail => "✖",
    }
}

/// The window icon: the three layers as three bands.
pub fn icon() -> egui::IconData {
    let size = 64u32;
    let bands = [[0x00, 0x72, 0xB2], [0x00, 0x9E, 0x73], [0xE6, 0x9F, 0x00]];
    let mut rgba = Vec::with_capacity((size * size * 4) as usize);
    for y in 0..size {
        for x in 0..size {
            let margin = 6;
            let inside = x >= margin && x < size - margin && y >= margin && y < size - margin;
            let band = (((y.saturating_sub(margin)) * 3) / (size - 2 * margin)).min(2) as usize;
            let gap = (y.saturating_sub(margin)) % ((size - 2 * margin) / 3) < 3 && y > margin + 3;
            if inside && !gap {
                rgba.extend_from_slice(&bands[band]);
                rgba.push(0xFF);
            } else {
                rgba.extend_from_slice(&[0, 0, 0, 0]);
            }
        }
    }
    egui::IconData {
        rgba,
        width: size,
        height: size,
    }
}
