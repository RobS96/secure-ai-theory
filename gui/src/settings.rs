//! Reading settings: presets for dyslexia and other learning differences,
//! saved between sessions in a small `key = value` file.
//!
//! The presets follow published guidance rather than intuition:
//!
//! - WCAG 2.2 success criterion 1.4.12 *Text Spacing*: line height 1.5 × the
//!   font size, paragraph spacing 2 ×, letter spacing 0.12 ×, word spacing
//!   0.16 ×; and 1.4.8 *Visual Presentation*: lines of at most 80 characters,
//!   no full justification, a choice of foreground and background colours.
//! - The British Dyslexia Association's *Dyslexia Style Guide*: a plain
//!   sans-serif font, larger text, extra letter and line spacing, a cream or
//!   soft pastel background instead of white, left-aligned text, no italics.
//! - Zorzi et al. (PNAS, 2012): extra letter spacing improved reading speed
//!   and accuracy for children with dyslexia.
//! - Specialised "dyslexia fonts" did not improve reading in controlled
//!   studies (Wery & Diliberto, *Annals of Dyslexia*, 2017, on OpenDyslexic;
//!   Kuster et al., 2018, on Dyslexie). The dyslexia preset therefore uses
//!   Atkinson Hyperlegible with extra spacing, and OpenDyslexic stays
//!   available for readers who prefer it.

use std::path::{Path, PathBuf};

/// Typeface for body text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FontChoice {
    /// Atkinson Hyperlegible (Braille Institute; designed for low vision).
    Atkinson,
    /// OpenDyslexic (weighted letter bottoms; some readers prefer it).
    OpenDyslexic,
    /// egui's built-in font.
    BuiltIn,
}

impl FontChoice {
    pub const ALL: [FontChoice; 3] = [
        FontChoice::Atkinson,
        FontChoice::OpenDyslexic,
        FontChoice::BuiltIn,
    ];

    pub fn key(self) -> &'static str {
        match self {
            FontChoice::Atkinson => "atkinson",
            FontChoice::OpenDyslexic => "opendyslexic",
            FontChoice::BuiltIn => "builtin",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            FontChoice::Atkinson => "Atkinson Hyperlegible",
            FontChoice::OpenDyslexic => "OpenDyslexic",
            FontChoice::BuiltIn => "Built-in font",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.key() == s)
    }
}

/// Page colour scheme.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Background {
    Light,
    Cream,
    SoftBlue,
    SoftPeach,
    SoftGreen,
    SoftGrey,
    Dark,
    HighContrast,
}

impl Background {
    pub const ALL: [Background; 8] = [
        Background::Light,
        Background::Cream,
        Background::SoftBlue,
        Background::SoftPeach,
        Background::SoftGreen,
        Background::SoftGrey,
        Background::Dark,
        Background::HighContrast,
    ];

    pub fn key(self) -> &'static str {
        match self {
            Background::Light => "light",
            Background::Cream => "cream",
            Background::SoftBlue => "soft-blue",
            Background::SoftPeach => "soft-peach",
            Background::SoftGreen => "soft-green",
            Background::SoftGrey => "soft-grey",
            Background::Dark => "dark",
            Background::HighContrast => "high-contrast",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Background::Light => "White",
            Background::Cream => "Cream",
            Background::SoftBlue => "Soft blue",
            Background::SoftPeach => "Soft peach",
            Background::SoftGreen => "Soft green",
            Background::SoftGrey => "Soft grey",
            Background::Dark => "Dark",
            Background::HighContrast => "High contrast",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|b| b.key() == s)
    }
}

/// A named starting point. Changing any setting afterwards makes it Custom.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Preset {
    Standard,
    Dyslexia,
    LowVision,
    Focus,
    Calm,
    Custom,
}

impl Preset {
    /// Presets offered as buttons (Custom is reached by changing a setting).
    pub const OFFERED: [Preset; 5] = [
        Preset::Standard,
        Preset::Dyslexia,
        Preset::LowVision,
        Preset::Focus,
        Preset::Calm,
    ];

    pub fn key(self) -> &'static str {
        match self {
            Preset::Standard => "standard",
            Preset::Dyslexia => "dyslexia",
            Preset::LowVision => "low-vision",
            Preset::Focus => "focus",
            Preset::Calm => "calm",
            Preset::Custom => "custom",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Preset::Standard => "Standard",
            Preset::Dyslexia => "Dyslexia-friendly",
            Preset::LowVision => "Low vision",
            Preset::Focus => "Focus (attention)",
            Preset::Calm => "Calm (visual stress)",
            Preset::Custom => "Custom",
        }
    }

    pub fn explanation(self) -> &'static str {
        match self {
            Preset::Standard => "Clear sans-serif text at normal size.",
            Preset::Dyslexia => {
                "Larger text with extra letter, line and paragraph spacing (WCAG 1.4.12 values), short lines, a cream background, a reading ruler, and plain-language explanations."
            }
            Preset::LowVision => "Much larger text, high contrast and short lines.",
            Preset::Focus => {
                "One result at a time, plain-language explanations, no animation, and short lines, to reduce what competes for attention."
            }
            Preset::Calm => {
                "A soft blue background, extra line spacing and no animation, for readers who find bright white pages tiring."
            }
            Preset::Custom => "Your own combination of settings.",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Self::OFFERED
            .into_iter()
            .chain([Preset::Custom])
            .find(|p| p.key() == s)
    }
}

/// Every reading setting.
#[derive(Clone, Debug, PartialEq)]
pub struct Settings {
    pub preset: Preset,
    pub font: FontChoice,
    /// Overall size (interface zoom), 0.8 to 2.5.
    pub text_scale: f32,
    /// Extra space between letters, as a fraction of the font size, 0 to 0.35.
    pub letter_spacing: f32,
    /// Line height as a multiple of the font size, 1.0 to 2.0.
    pub line_height: f32,
    /// Space after a paragraph as a multiple of the font size, 0.5 to 2.5.
    pub paragraph_spacing: f32,
    pub background: Background,
    /// Longest line, in characters, 40 to 120.
    pub line_chars: u32,
    /// No animations.
    pub reduce_motion: bool,
    /// Show one result at a time.
    pub focus_mode: bool,
    /// Lead with plain-language explanations and hide framework codes.
    pub plain_language: bool,
    /// A tinted band that follows the pointer, to keep your place.
    pub reading_ruler: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings::preset(Preset::Standard)
    }
}

/// Valid ranges, shared by the sliders and the file parser.
pub const TEXT_SCALE: std::ops::RangeInclusive<f32> = 0.8..=2.5;
pub const LETTER_SPACING: std::ops::RangeInclusive<f32> = 0.0..=0.35;
pub const LINE_HEIGHT: std::ops::RangeInclusive<f32> = 1.0..=2.0;
pub const PARAGRAPH_SPACING: std::ops::RangeInclusive<f32> = 0.5..=2.5;
pub const LINE_CHARS: std::ops::RangeInclusive<u32> = 40..=120;

impl Settings {
    /// The settings a preset stands for.
    pub fn preset(p: Preset) -> Self {
        let standard = Settings {
            preset: Preset::Standard,
            font: FontChoice::Atkinson,
            text_scale: 1.0,
            letter_spacing: 0.0,
            line_height: 1.3,
            paragraph_spacing: 0.8,
            background: Background::Light,
            line_chars: 95,
            reduce_motion: false,
            focus_mode: false,
            plain_language: false,
            reading_ruler: false,
        };
        match p {
            Preset::Standard | Preset::Custom => Settings {
                preset: p,
                ..standard
            },
            Preset::Dyslexia => Settings {
                preset: p,
                text_scale: 1.2,
                letter_spacing: 0.12,
                line_height: 1.5,
                paragraph_spacing: 2.0,
                background: Background::Cream,
                line_chars: 65,
                reduce_motion: true,
                plain_language: true,
                reading_ruler: true,
                ..standard
            },
            Preset::LowVision => Settings {
                preset: p,
                text_scale: 1.75,
                letter_spacing: 0.05,
                line_height: 1.5,
                paragraph_spacing: 1.5,
                background: Background::HighContrast,
                line_chars: 60,
                reduce_motion: true,
                ..standard
            },
            Preset::Focus => Settings {
                preset: p,
                text_scale: 1.1,
                line_height: 1.45,
                paragraph_spacing: 1.5,
                background: Background::SoftGrey,
                line_chars: 70,
                reduce_motion: true,
                focus_mode: true,
                plain_language: true,
                ..standard
            },
            Preset::Calm => Settings {
                preset: p,
                text_scale: 1.1,
                letter_spacing: 0.05,
                line_height: 1.5,
                paragraph_spacing: 1.5,
                background: Background::SoftBlue,
                line_chars: 75,
                reduce_motion: true,
                ..standard
            },
        }
    }

    /// Mark the settings as Custom unless they still equal their preset.
    pub fn touch(&mut self) {
        if self.preset != Preset::Custom && *self != Settings::preset(self.preset) {
            self.preset = Preset::Custom;
        }
    }

    /// Serialise as `key = value` lines.
    pub fn to_text(&self) -> String {
        format!(
            "# Secure AI Theory reading settings (sait-gui). Safe to delete.\n\
             preset = {}\nfont = {}\ntext_scale = {:.2}\nletter_spacing = {:.2}\n\
             line_height = {:.2}\nparagraph_spacing = {:.2}\nbackground = {}\n\
             line_chars = {}\nreduce_motion = {}\nfocus_mode = {}\n\
             plain_language = {}\nreading_ruler = {}\n",
            self.preset.key(),
            self.font.key(),
            self.text_scale,
            self.letter_spacing,
            self.line_height,
            self.paragraph_spacing,
            self.background.key(),
            self.line_chars,
            self.reduce_motion,
            self.focus_mode,
            self.plain_language,
            self.reading_ruler,
        )
    }

    /// Parse the file format. Unknown keys and bad values are ignored and
    /// numbers are clamped to their ranges, so a damaged file can never make
    /// the app unreadable.
    pub fn from_text(text: &str) -> Self {
        let mut s = Settings::default();
        for line in text.lines().take(200) {
            let line = line.trim();
            if line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let (k, v) = (k.trim(), v.trim());
            let num = |r: &std::ops::RangeInclusive<f32>| {
                v.parse::<f32>()
                    .ok()
                    .filter(|x| x.is_finite())
                    .map(|x| x.clamp(*r.start(), *r.end()))
            };
            let flag = || match v {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            };
            match k {
                "preset" => s.preset = Preset::parse(v).unwrap_or(s.preset),
                "font" => s.font = FontChoice::parse(v).unwrap_or(s.font),
                "text_scale" => s.text_scale = num(&TEXT_SCALE).unwrap_or(s.text_scale),
                "letter_spacing" => {
                    s.letter_spacing = num(&LETTER_SPACING).unwrap_or(s.letter_spacing);
                }
                "line_height" => s.line_height = num(&LINE_HEIGHT).unwrap_or(s.line_height),
                "paragraph_spacing" => {
                    s.paragraph_spacing = num(&PARAGRAPH_SPACING).unwrap_or(s.paragraph_spacing);
                }
                "background" => s.background = Background::parse(v).unwrap_or(s.background),
                "line_chars" => {
                    s.line_chars = v
                        .parse::<u32>()
                        .map(|x| x.clamp(*LINE_CHARS.start(), *LINE_CHARS.end()))
                        .unwrap_or(s.line_chars);
                }
                "reduce_motion" => s.reduce_motion = flag().unwrap_or(s.reduce_motion),
                "focus_mode" => s.focus_mode = flag().unwrap_or(s.focus_mode),
                "plain_language" => s.plain_language = flag().unwrap_or(s.plain_language),
                "reading_ruler" => s.reading_ruler = flag().unwrap_or(s.reading_ruler),
                _ => {}
            }
        }
        s
    }
}

/// Where the settings file lives: the platform's per-user configuration
/// folder. `None` when no home folder is known (the app then keeps settings
/// for the session only).
pub fn settings_path() -> Option<PathBuf> {
    let env = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    let dir = if cfg!(target_os = "macos") {
        env("HOME").map(|h| h.join("Library/Application Support/Secure AI Theory"))
    } else if cfg!(windows) {
        env("APPDATA").map(|a| a.join("Secure AI Theory"))
    } else {
        env("XDG_CONFIG_HOME")
            .or_else(|| env("HOME").map(|h| h.join(".config")))
            .map(|c| c.join("secure-ai-theory"))
    }?;
    Some(dir.join("settings.conf"))
}

/// Load settings, falling back to the defaults.
pub fn load(path: Option<&Path>) -> Settings {
    path.and_then(|p| secure_ai_theory::probe::read_text(p, 16 * 1024))
        .map(|t| Settings::from_text(&t))
        .unwrap_or_default()
}

/// Save settings atomically (write a temporary file, then rename).
pub fn save(path: &Path, s: &Settings) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("conf.tmp");
    std::fs::write(&tmp, s.to_text())?;
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_preset_round_trips_through_the_file_format() {
        for p in Preset::OFFERED.into_iter().chain([Preset::Custom]) {
            let s = Settings::preset(p);
            assert_eq!(Settings::from_text(&s.to_text()), s, "{p:?}");
        }
    }

    #[test]
    fn dyslexia_preset_meets_wcag_text_spacing() {
        let s = Settings::preset(Preset::Dyslexia);
        assert!(s.line_height >= 1.5);
        assert!(s.letter_spacing >= 0.12);
        assert!(s.paragraph_spacing >= 2.0);
        assert!(
            s.line_chars <= 80,
            "WCAG 1.4.8: lines of at most 80 characters"
        );
        assert_ne!(
            s.background,
            Background::Light,
            "BDA: avoid a pure white background"
        );
    }

    #[test]
    fn damaged_files_are_clamped_or_ignored() {
        let s = Settings::from_text(
            "text_scale = 99\nletter_spacing = -4\nline_height = NaN\nline_chars = 5\n\
             font = comic-sans\nbackground = \nreduce_motion = maybe\nnonsense\n=\n",
        );
        assert_eq!(s.text_scale, *TEXT_SCALE.end());
        assert_eq!(s.letter_spacing, *LETTER_SPACING.start());
        assert_eq!(s.line_height, Settings::default().line_height);
        assert_eq!(s.line_chars, *LINE_CHARS.start());
        assert_eq!(s.font, FontChoice::Atkinson);
        assert_eq!(s.background, Background::Light);
        assert!(!s.reduce_motion);
    }

    #[test]
    fn changing_a_setting_makes_it_custom() {
        let mut s = Settings::preset(Preset::Calm);
        s.touch();
        assert_eq!(s.preset, Preset::Calm);
        s.line_chars = 100;
        s.touch();
        assert_eq!(s.preset, Preset::Custom);
    }

    #[test]
    fn save_and_load() {
        let dir = std::env::temp_dir().join(format!("sait-gui-settings-{}", std::process::id()));
        let path = dir.join("settings.conf");
        let s = Settings::preset(Preset::LowVision);
        save(&path, &s).unwrap();
        assert_eq!(load(Some(&path)), s);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(load(Some(&path)), Settings::default());
    }
}
