//! Secure AI Theory: the desktop app.
//!
//! Everything the `sait` command line does, plus the control catalogue, every
//! reference configuration and the guides, with reading settings for
//! dyslexia, low vision, attention differences and other learning needs.
//!
//! The app is read-only. It never changes a setting on this computer, and the
//! only network traffic it makes is the site audit to the address the reader
//! types. Everything else (configs, docs, fonts) is compiled in.

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod embedded_configs;
mod export;
#[cfg(test)]
mod layout_tests;
mod look;
mod markdown;
mod plain;
mod settings;
mod verify;

use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

use eframe::egui::{self, Button, RichText, Ui};
use secure_ai_theory::model::{Finding, Layer, Status, Tally};
use secure_ai_theory::{catalogue, checks, probe, report, selftest, site, textscan};

use crate::embedded_configs::{CONFIGS, DOCS, PLATFORMS};
use crate::settings::{Background, FontChoice, Preset, Settings};

/// Below this width (in points) the navigation moves from a side column to a
/// menu at the top, so large text still has room.
const NARROW: f32 = 720.0;
/// The text scanner's input limit, the same as `sait scan-text`.
const TEXT_LIMIT: usize = 16 * 1024 * 1024;

fn main() -> eframe::Result<()> {
    let settings_file = settings::settings_path();
    let settings = settings::load(settings_file.as_deref());
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Secure AI Theory")
            .with_inner_size([1100.0, 780.0])
            .with_min_inner_size([640.0, 480.0])
            .with_icon(look::icon()),
        ..Default::default()
    };
    eframe::run_native(
        "Secure AI Theory",
        options,
        Box::new(move |_cc| Ok(Box::new(App::new(settings, settings_file)))),
    )
}

/// Work running on a background thread, so the window never freezes.
enum Job<T> {
    Idle,
    Running {
        rx: Receiver<T>,
        started: Instant,
    },
    Done(T),
    /// The worker ended without sending a result (it panicked).
    Lost,
}

impl<T: Send + 'static> Job<T> {
    fn start(work: impl FnOnce() -> T + Send + 'static) -> Self {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            // The receiver is gone only if the app closed; nothing to do then.
            let _ = tx.send(work());
        });
        Job::Running {
            rx,
            started: Instant::now(),
        }
    }

    fn poll(&mut self, ctx: &egui::Context) {
        let received = match self {
            Job::Running { rx, .. } => rx.try_recv(),
            _ => return,
        };
        match received {
            Ok(v) => *self = Job::Done(v),
            Err(TryRecvError::Empty) => ctx.request_repaint_after(Duration::from_millis(100)),
            Err(TryRecvError::Disconnected) => *self = Job::Lost,
        }
    }

    fn is_running(&self) -> bool {
        matches!(self, Job::Running { .. })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Tab {
    Home,
    Reading,
    Host,
    Site,
    Text,
    SelfTest,
    Configs,
    Controls,
    Learn,
    Verify,
}

impl Tab {
    const ALL: [Tab; 10] = [
        Tab::Home,
        Tab::Reading,
        Tab::Host,
        Tab::Site,
        Tab::Text,
        Tab::SelfTest,
        Tab::Configs,
        Tab::Controls,
        Tab::Learn,
        Tab::Verify,
    ];

    fn label(self) -> &'static str {
        match self {
            Tab::Home => "Start here",
            Tab::Reading => "Reading settings",
            Tab::Host => "Check this computer",
            Tab::Site => "Check a website",
            Tab::Text => "Check text for hidden characters",
            Tab::SelfTest => "Cryptography self-test",
            Tab::Configs => "Recommended settings",
            Tab::Controls => "Controls",
            Tab::Learn => "Learn",
            Tab::Verify => "Verify a download",
        }
    }
}

/// The "Verify a download" page.
struct VerifyState {
    path: String,
    expected: String,
    hashed: String,
    job: Job<Result<verify::Sums, String>>,
}

pub(crate) struct App {
    settings: Settings,
    /// What the context currently shows; `None` before the first frame.
    applied: Option<Settings>,
    /// What is on disk, to save only real changes.
    saved: Settings,
    settings_file: Option<PathBuf>,
    /// One line of feedback (saved, copied, failed), cleared on page change.
    notice: Option<String>,
    tab: Tab,
    host: Job<Vec<Finding>>,
    host_focus: usize,
    site_url: String,
    site_cnsa: bool,
    site_target: String,
    site: Job<Result<Vec<Finding>, String>>,
    site_focus: usize,
    text: String,
    selftest: Job<Vec<selftest::AlgorithmResult>>,
    control_layer: Option<Layer>,
    control_search: String,
    config_platform: usize,
    config_file: usize,
    config_source: bool,
    doc: usize,
    verify: VerifyState,
    /// Body text size of the last frame, for the reading ruler.
    body_size: f32,
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        self.show(ui);
    }
}

impl App {
    fn new(settings: Settings, settings_file: Option<PathBuf>) -> Self {
        Self {
            saved: settings.clone(),
            settings,
            applied: None,
            settings_file,
            notice: None,
            tab: Tab::Home,
            host: Job::Idle,
            host_focus: 0,
            site_url: String::new(),
            site_cnsa: false,
            site_target: String::new(),
            site: Job::Idle,
            site_focus: 0,
            text: String::new(),
            selftest: Job::Idle,
            control_layer: None,
            control_search: String::new(),
            config_platform: 0,
            config_file: 0,
            config_source: false,
            doc: 0,
            verify: VerifyState {
                path: String::new(),
                expected: String::new(),
                hashed: String::new(),
                job: Job::Idle,
            },
            body_size: 14.0,
        }
    }

    /// One frame. Separate from [`eframe::App::ui`] so tests can run it
    /// without a window.
    fn show(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        self.apply_settings(&ctx);
        self.host.poll(&ctx);
        self.site.poll(&ctx);
        self.selftest.poll(&ctx);
        self.verify.job.poll(&ctx);
        self.take_dropped_file(&ctx);

        let before = self.tab;
        if ui.available_width() < NARROW {
            egui::Panel::top("navigation").show(ui, |ui| self.navigation_compact(ui));
        } else {
            egui::Panel::left("navigation")
                .resizable(false)
                .exact_size(240.0)
                .show(ui, |ui| self.navigation(ui));
        }
        if self.tab != before {
            self.notice = None;
        }

        let page = egui::CentralPanel::default().show(ui, |ui| {
            self.body_size = look::body_size(ui);
            egui::ScrollArea::vertical()
                .id_salt(("page", self.tab))
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    let width = self.line_width(ui);
                    ui.set_max_width(width);
                    if let Some(n) = &self.notice {
                        let t =
                            look::body(ui, &self.settings, n.clone()).family(look::bold_family());
                        ui.label(t);
                        ui.add_space(look::paragraph_gap(ui, &self.settings));
                    }
                    self.page(ui);
                });
        });
        if self.settings.reading_ruler {
            self.ruler(&ctx, page.response.rect);
        }
        self.persist(&ctx);
    }

    fn apply_settings(&mut self, ctx: &egui::Context) {
        // Keyboard zoom (Ctrl/Cmd and + or -) changes the zoom directly:
        // keep it as the reader's text size so it is saved too.
        if let Some(applied) = &self.applied {
            let zoom = ctx.zoom_factor();
            if applied.text_scale == self.settings.text_scale
                && (zoom - self.settings.text_scale).abs() > 0.001
            {
                self.settings.text_scale =
                    zoom.clamp(*settings::TEXT_SCALE.start(), *settings::TEXT_SCALE.end());
                self.settings.touch();
            }
        }
        if self.applied.as_ref() == Some(&self.settings) {
            return;
        }
        if self.applied.as_ref().map(|a| a.font) != Some(self.settings.font) {
            look::install_fonts(ctx, self.settings.font);
        }
        look::apply_style(ctx, &self.settings);
        self.applied = Some(self.settings.clone());
    }

    /// Save changed settings once the pointer is released (not on every
    /// frame of a slider drag).
    fn persist(&mut self, ctx: &egui::Context) {
        if self.settings == self.saved || ctx.input(|i| i.pointer.any_down()) {
            return;
        }
        self.saved = self.settings.clone();
        if let Some(path) = &self.settings_file
            && let Err(e) = settings::save(path, &self.settings)
        {
            self.notice = Some(format!("Your reading settings could not be saved: {e}"));
        }
    }

    fn take_dropped_file(&mut self, ctx: &egui::Context) {
        let dropped = ctx.input(|i| {
            i.raw
                .dropped_files
                .first()
                .map(|f| f.path().to_path_buf())
                .filter(|p| !p.as_os_str().is_empty())
        });
        if let Some(path) = dropped {
            self.tab = Tab::Verify;
            self.verify.path = path.display().to_string();
            self.start_hash();
        }
    }

    /// The widest a line of text may be, from the reader's line length.
    fn line_width(&self, ui: &Ui) -> f32 {
        let size = look::body_size(ui);
        let per_char = size * (0.5 + self.settings.letter_spacing);
        (self.settings.line_chars as f32 * per_char)
            .max(260.0)
            .min(ui.available_width())
    }

    /// A tinted band that follows the pointer across the page.
    fn ruler(&self, ctx: &egui::Context, area: egui::Rect) {
        let Some(pos) = ctx.pointer_hover_pos() else {
            return;
        };
        if !area.contains(pos) {
            return;
        }
        let half = self.body_size * self.settings.line_height * 0.6;
        let band = egui::Rect::from_min_max(
            egui::pos2(area.left(), pos.y - half),
            egui::pos2(area.right(), pos.y + half),
        );
        let (_, _, accent) = look::palette(self.settings.background);
        let painter = ctx.layer_painter(egui::LayerId::new(
            egui::Order::Foreground,
            egui::Id::unique("reading-ruler"),
        ));
        painter.rect_filled(band, 0.0, accent.gamma_multiply(0.16));
    }

    fn navigation(&mut self, ui: &mut Ui) {
        ui.add_space(8.0);
        let t = look::subheading(ui, &self.settings, "Secure AI Theory");
        ui.label(t);
        ui.add_space(8.0);
        for tab in Tab::ALL {
            let t = look::body(ui, &self.settings, tab.label());
            let selected = self.tab == tab;
            if ui
                .add_sized([ui.available_width(), 0.0], Button::selectable(selected, t))
                .clicked()
            {
                self.tab = tab;
            }
        }
        ui.add_space(12.0);
        ui.separator();
        let t = look::body(
            ui,
            &self.settings,
            "Read-only: this app never changes a setting on your computer.",
        )
        .small();
        ui.label(t);
    }

    fn navigation_compact(&mut self, ui: &mut Ui) {
        ui.horizontal_wrapped(|ui| {
            let t = look::body(ui, &self.settings, "Page:");
            ui.label(t);
            egui::ComboBox::from_id_salt("page-menu")
                .selected_text(self.tab.label())
                .show_ui(ui, |ui| {
                    for tab in Tab::ALL {
                        ui.selectable_value(&mut self.tab, tab, tab.label());
                    }
                });
        });
    }

    fn page(&mut self, ui: &mut Ui) {
        match self.tab {
            Tab::Home => self.home(ui),
            Tab::Reading => self.reading(ui),
            Tab::Host => self.host_page(ui),
            Tab::Site => self.site_page(ui),
            Tab::Text => self.text_page(ui),
            Tab::SelfTest => self.selftest_page(ui),
            Tab::Configs => self.configs_page(ui),
            Tab::Controls => self.controls_page(ui),
            Tab::Learn => self.learn_page(ui),
            Tab::Verify => self.verify_page(ui),
        }
    }

    // ------------------------------------------------------------------ pages

    fn home(&mut self, ui: &mut Ui) {
        let s = &self.settings;
        heading(ui, s, "Secure AI Theory");
        para(
            ui,
            s,
            "This app checks how well a computer, a website or a piece of text follows the Secure AI model, and shows the recommended settings for every major platform.",
        );
        para(
            ui,
            s,
            "It only reads. It never changes a setting, and it sends nothing anywhere, except to a website you ask it to check.",
        );
        subheading(ui, s, "The three layers");
        for (layer, words) in [
            (
                Layer::Core,
                "Governance, identity, data and the platform itself: encryption, firewall, updates, credentials and human oversight of AI.",
            ),
            (
                Layer::Overlay,
                "The edges where people, bots and AI agents meet your systems: bot management, AI crawler preferences, prompt-injection defenses and tool sandboxing.",
            ),
            (
                Layer::Underlay,
                "The mathematics underneath: post-quantum key exchange, the CNSA 2.0 algorithms, validated modules, randomness and provenance.",
            ),
        ] {
            let t = look::body(ui, s, layer.title()).family(look::bold_family());
            ui.label(t);
            para(ui, s, words);
            para(ui, s, plain::reasoning(layer.reasoning()));
        }
        subheading(ui, s, "Where to start");
        let mut go = None;
        ui.horizontal_wrapped(|ui| {
            for tab in [Tab::Reading, Tab::Host, Tab::Configs, Tab::Learn] {
                let t = look::body(ui, s, tab.label());
                if ui.button(t).clicked() {
                    go = Some(tab);
                }
            }
        });
        if let Some(tab) = go {
            self.tab = tab;
        }
        let s = &self.settings;
        ui.add_space(look::paragraph_gap(ui, s));
        para(
            ui,
            s,
            "An independent project. It is not affiliated with or endorsed by any government or standards body. Targets such as CNSA 2.0, FIPS 140-3 or NIST SP 800-53 HIGH are design goals, not certifications.",
        );
        let t = look::body(
            ui,
            s,
            format!(
                "Version {} · control catalogue {} · {}",
                env!("CARGO_PKG_VERSION"),
                catalogue::VERSION,
                selftest::module_description()
            ),
        )
        .small();
        ui.label(t);
    }

    fn reading(&mut self, ui: &mut Ui) {
        let before = self.settings.clone();
        {
            let s = &self.settings;
            heading(ui, s, "Reading settings");
            para(
                ui,
                s,
                "Change how text looks. Changes apply straight away and are kept for next time.",
            );
            if let Some(p) = &self.settings_file {
                let t = look::body(ui, s, format!("Saved in: {}", p.display())).small();
                ui.label(t);
            }
            subheading(ui, s, "Start from a preset");
        }
        let mut chosen = None;
        for p in Preset::OFFERED {
            let s = &self.settings;
            let selected = s.preset == p;
            ui.horizontal_wrapped(|ui| {
                let t = look::body(ui, s, p.label()).family(look::bold_family());
                if ui.add(Button::selectable(selected, t)).clicked() {
                    chosen = Some(p);
                }
                let t = look::body(ui, s, p.explanation());
                ui.label(t);
            });
        }
        if let Some(p) = chosen {
            self.settings = Settings::preset(p);
        }
        if self.settings.preset == Preset::Custom {
            let t = look::body(
                ui,
                &self.settings,
                "Your own settings (changed from a preset).",
            );
            ui.label(t);
        }

        subheading(ui, &self.settings, "Typeface");
        ui.horizontal_wrapped(|ui| {
            for f in FontChoice::ALL {
                let t = look::body(ui, &self.settings, f.label());
                ui.radio_value(&mut self.settings.font, f, t);
            }
        });

        subheading(ui, &self.settings, "Size and spacing");
        slider(
            ui,
            &mut self.settings.text_scale,
            settings::TEXT_SCALE,
            "Text size",
            "×",
        );
        slider(
            ui,
            &mut self.settings.letter_spacing,
            settings::LETTER_SPACING,
            "Space between letters",
            "× font size",
        );
        slider(
            ui,
            &mut self.settings.line_height,
            settings::LINE_HEIGHT,
            "Space between lines",
            "× font size",
        );
        slider(
            ui,
            &mut self.settings.paragraph_spacing,
            settings::PARAGRAPH_SPACING,
            "Space after paragraphs",
            "× font size",
        );
        ui.add(
            egui::Slider::new(&mut self.settings.line_chars, settings::LINE_CHARS)
                .text("Longest line (characters)"),
        );

        subheading(ui, &self.settings, "Background");
        ui.horizontal_wrapped(|ui| {
            for bg in Background::ALL {
                let (page, text, _) = look::palette(bg);
                let selected = self.settings.background == bg;
                let t = RichText::new(bg.label()).color(text);
                if ui
                    .add(Button::new(t).fill(page).selected(selected))
                    .clicked()
                {
                    self.settings.background = bg;
                }
            }
        });

        subheading(ui, &self.settings, "Help with focus and reading");
        toggle(
            ui,
            &mut self.settings.focus_mode,
            "Focus mode: show one result at a time, worst first",
        );
        toggle(
            ui,
            &mut self.settings.plain_language,
            "Plain language: explain each result in everyday words and hide framework codes",
        );
        toggle(
            ui,
            &mut self.settings.reading_ruler,
            "Reading ruler: a tinted band follows the pointer to help keep your place",
        );
        toggle(
            ui,
            &mut self.settings.reduce_motion,
            "Reduce motion: no animations",
        );

        if self.settings != before && self.settings.preset == before.preset {
            self.settings.touch();
        }

        let s = &self.settings;
        subheading(ui, s, "Preview");
        egui::Frame::group(ui.style()).show(ui, |ui| {
            para(
                ui,
                s,
                "The quick brown fox jumps over the lazy dog. Letters that are easy to confuse: b d p q, I l 1, O 0, rn m.",
            );
            para(
                ui,
                s,
                "A second paragraph shows the space between paragraphs. Change the sliders until reading feels comfortable.",
            );
        });
        ui.add_space(look::paragraph_gap(ui, s));
        let mut reset = false;
        let t = look::body(ui, s, "Reset to Standard");
        if ui.button(t).clicked() {
            reset = true;
        }
        subheading(ui, s, "Why these settings");
        for line in [
            "WCAG 2.2, success criterion 1.4.12 (Text Spacing): content must still work with line height 1.5, paragraph spacing 2, letter spacing 0.12 and word spacing 0.16 times the font size. The Dyslexia preset uses these values.",
            "WCAG 2.2, success criterion 1.4.8 (Visual Presentation): lines of no more than 80 characters, a choice of colours, and text that can be enlarged to 200%.",
            "British Dyslexia Association, Dyslexia Style Guide: plain sans-serif type, larger text, generous spacing, off-white or cream backgrounds, and short, left-aligned lines.",
            "Zorzi and others, PNAS 2012: extra space between letters helped children with dyslexia read faster and more accurately.",
            "Wery and Diliberto, Annals of Dyslexia 2017: OpenDyslexic did not improve reading speed or accuracy. It is offered because some readers prefer it, not as a treatment.",
            "Atkinson Hyperlegible (Braille Institute) is the default typeface: it was designed so similar letters such as I, l and 1 look different.",
            "Results never rely on colour alone (WCAG 1.4.1): each one has a symbol and a word as well. The colours follow the Okabe-Ito palette, which stays distinct for the common kinds of colour blindness.",
        ] {
            bullet(ui, s, line);
        }
        if reset {
            self.settings = Settings::preset(Preset::Standard);
        }
    }

    fn host_page(&mut self, ui: &mut Ui) {
        let s = &self.settings;
        heading(ui, s, "Check this computer");
        para(
            ui,
            s,
            "Thirteen read-only checks across the three layers: disk encryption, firewall, updates, platform integrity, AI credentials, agent settings, local model servers and post-quantum cryptography.",
        );
        para(
            ui,
            s,
            "A check that needs administrator rights or a missing tool shows \"Could not check\" (SKIP). That never counts as a failure.",
        );
        para(
            ui,
            s,
            "The credential check sees this app's environment. To check your terminal's, run sait check in that terminal.",
        );
        let running = self.host.is_running();
        let t = look::body(ui, s, "Run the checks");
        if ui.add_enabled(!running, Button::new(t)).clicked() {
            self.host = Job::start(|| checks::run(&checks::Context::current(), None, &[]));
            self.host_focus = 0;
        }
        ui.add_space(look::paragraph_gap(ui, s));
        match &self.host {
            Job::Idle => {}
            Job::Running { started, .. } => working(ui, s, *started),
            Job::Lost => para(ui, s, "The checks stopped unexpectedly. Please try again."),
            Job::Done(findings) => findings_view(
                ui,
                s,
                findings,
                &mut self.host_focus,
                Report {
                    heading: "Host check",
                    command: "check",
                    target: None,
                },
                &mut self.notice,
            ),
        }
    }

    fn site_page(&mut self, ui: &mut Ui) {
        heading(ui, &self.settings, "Check a website");
        para(
            ui,
            &self.settings,
            "Checks a public website's AI crawler preferences, security contact, browser security headers, TLS version and post-quantum key exchange.",
        );
        para(
            ui,
            &self.settings,
            "Only the address you type is contacted: a few read-only HTTPS requests for its home page, robots.txt and security.txt.",
        );
        ui.horizontal_wrapped(|ui| {
            let t = look::body(ui, &self.settings, "Website address:");
            ui.label(t);
            ui.add(
                egui::TextEdit::singleline(&mut self.site_url)
                    .hint_text("https://example.com")
                    .desired_width(320.0),
            );
        });
        let t = look::body(
            ui,
            &self.settings,
            "CNSA 2.0 probe: offer only ML-KEM-1024 and P-384, as a national security system would",
        );
        ui.checkbox(&mut self.site_cnsa, t);
        let running = self.site.is_running();
        let t = look::body(ui, &self.settings, "Check the website");
        let ready = !self.site_url.trim().is_empty();
        if ui.add_enabled(!running && ready, Button::new(t)).clicked() {
            let url = normalise_url(&self.site_url);
            let groups = if self.site_cnsa {
                site::Groups::Cnsa
            } else {
                site::Groups::Default
            };
            self.site_target = url.clone();
            self.site = Job::start(move || site::audit(&url, groups, probe::DEFAULT_TIMEOUT));
            self.site_focus = 0;
        }
        let s = &self.settings;
        ui.add_space(look::paragraph_gap(ui, s));
        match &self.site {
            Job::Idle => {}
            Job::Running { started, .. } => working(ui, s, *started),
            Job::Lost => para(ui, s, "The check stopped unexpectedly. Please try again."),
            Job::Done(Err(e)) => {
                status_chip(ui, s, Status::Skip);
                para(
                    ui,
                    s,
                    &format!("The site could not be reached: {}", report::sanitize(e)),
                );
            }
            Job::Done(Ok(findings)) => findings_view(
                ui,
                s,
                findings,
                &mut self.site_focus,
                Report {
                    heading: "Site audit",
                    command: "site",
                    target: Some(&self.site_target),
                },
                &mut self.notice,
            ),
        }
    }

    fn text_page(&mut self, ui: &mut Ui) {
        heading(ui, &self.settings, "Check text for hidden characters");
        para(
            ui,
            &self.settings,
            "Paste text before you give it to an AI tool. Invisible characters can hide instructions a person cannot see but a model will read (a form of prompt injection).",
        );
        ui.add(
            egui::TextEdit::multiline(&mut self.text)
                .desired_rows(8)
                .desired_width(f32::INFINITY)
                .hint_text("Paste text here"),
        );
        let s = &self.settings;
        ui.add_space(look::paragraph_gap(ui, s));
        if self.text.is_empty() {
            return;
        }
        if self.text.len() > TEXT_LIMIT {
            para(
                ui,
                s,
                "This text is larger than 16 MiB. Use sait scan-text in a terminal instead.",
            );
            return;
        }
        let scan = textscan::scan(&self.text);
        if scan.is_clean() {
            status_chip(ui, s, Status::Pass);
            para(ui, s, "No hidden characters found.");
            return;
        }
        status_chip(ui, s, Status::Warn);
        para(
            ui,
            s,
            &format!("{} hidden or unusual character(s) found.", scan.hits.len()),
        );
        for h in &scan.hidden {
            para(
                ui,
                s,
                &format!("Hidden message on line {}: \"{}\"", h.line, h.text),
            );
        }
        let mut cleaned = None;
        ui.horizontal_wrapped(|ui| {
            let t = look::body(ui, s, "Copy the cleaned text");
            if ui.button(t).clicked() {
                cleaned = Some(false);
            }
            let t = look::body(ui, s, "Replace with the cleaned text");
            if ui.button(t).clicked() {
                cleaned = Some(true);
            }
        });
        egui::CollapsingHeader::new(look::body(ui, s, "Every character found"))
            .id_salt("text-hits")
            .show(ui, |ui| {
                for h in scan.hits.iter().take(500) {
                    let t = RichText::new(format!(
                        "line {}, column {}: U+{:04X} ({})",
                        h.line,
                        h.column,
                        h.code_point,
                        h.kind.as_str()
                    ))
                    .monospace();
                    ui.label(t);
                }
                if scan.hits.len() > 500 {
                    let t = look::body(ui, s, format!("and {} more", scan.hits.len() - 500));
                    ui.label(t);
                }
            });
        match cleaned {
            Some(true) => {
                self.text = textscan::strip(&self.text);
                self.notice = Some("Hidden characters removed.".into());
            }
            Some(false) => {
                ui.ctx().copy_text(textscan::strip(&self.text));
                self.notice = Some("Cleaned text copied.".into());
            }
            None => {}
        }
    }

    fn selftest_page(&mut self, ui: &mut Ui) {
        let s = &self.settings;
        heading(ui, s, "Cryptography self-test");
        para(
            ui,
            s,
            "Runs known-answer and round-trip tests of the CNSA 2.0 algorithms inside this app's cryptographic module: ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384 and SHA-512.",
        );
        para(ui, s, &selftest::module_description());
        let t = look::body(ui, s, "Run the self-test");
        if ui
            .add_enabled(!self.selftest.is_running(), Button::new(t))
            .clicked()
        {
            self.selftest = Job::start(selftest::run);
        }
        ui.add_space(look::paragraph_gap(ui, s));
        match &self.selftest {
            Job::Idle => {}
            Job::Running { started, .. } => working(ui, s, *started),
            Job::Lost => para(ui, s, "The self-test stopped unexpectedly."),
            Job::Done(results) => {
                for r in results {
                    ui.horizontal_wrapped(|ui| {
                        status_chip(ui, s, if r.ok { Status::Pass } else { Status::Fail });
                        let t = look::body(ui, s, format!("{} ({})", r.algorithm, r.standard))
                            .family(look::bold_family());
                        ui.label(t);
                    });
                    para(ui, s, &r.note);
                }
            }
        }
    }

    fn configs_page(&mut self, ui: &mut Ui) {
        heading(ui, &self.settings, "Recommended settings");
        para(
            ui,
            &self.settings,
            "Reference configurations for each platform. Read them here, copy them, or save copies to deploy with your own tools. This app never applies them.",
        );
        ui.horizontal_wrapped(|ui| {
            for (i, p) in PLATFORMS.iter().enumerate() {
                let t = look::body(ui, &self.settings, *p);
                if ui
                    .add(Button::selectable(self.config_platform == i, t))
                    .clicked()
                {
                    self.config_platform = i;
                }
            }
        });
        let platform = PLATFORMS[self.config_platform.min(PLATFORMS.len() - 1)];
        let files: Vec<usize> = CONFIGS
            .iter()
            .enumerate()
            .filter(|(_, c)| c.platform == platform)
            .map(|(i, _)| i)
            .collect();
        if !files.contains(&self.config_file) {
            self.config_file = files.first().copied().unwrap_or(0);
        }
        ui.add_space(look::paragraph_gap(ui, &self.settings));
        for &i in &files {
            let t = RichText::new(CONFIGS[i].path).monospace();
            if ui
                .add(Button::selectable(self.config_file == i, t))
                .clicked()
            {
                self.config_file = i;
            }
        }
        let Some(file) = CONFIGS.get(self.config_file) else {
            return;
        };
        let s = &self.settings;
        ui.add_space(look::paragraph_gap(ui, s));
        subheading(ui, s, file.path);
        let mut action = None;
        ui.horizontal_wrapped(|ui| {
            for (label, a) in [
                ("Copy", ConfigAction::Copy),
                ("Save a copy", ConfigAction::Save),
                ("Save every file", ConfigAction::SaveAll),
            ] {
                let t = look::body(ui, s, label);
                if ui.button(t).clicked() {
                    action = Some(a);
                }
            }
            if file.path.ends_with(".md") {
                let t = look::body(ui, s, "Show the source");
                ui.checkbox(&mut self.config_source, t);
            }
        });
        let t = RichText::new(format!(
            "SHA-256 {}",
            verify::sha256_hex(file.text.as_bytes())
        ))
        .monospace()
        .small();
        ui.label(t);
        ui.add_space(look::paragraph_gap(ui, s));
        if file.path.ends_with(".md") && !self.config_source {
            markdown::show(ui, s, &markdown::parse(file.text), "config-doc");
        } else {
            let mut view = file.text;
            ui.add(
                egui::TextEdit::multiline(&mut view)
                    .font(egui::TextStyle::Monospace)
                    .desired_width(f32::INFINITY),
            );
        }
        self.notice = match action {
            None => return,
            Some(ConfigAction::Copy) => {
                ui.ctx().copy_text(file.text.to_owned());
                Some(format!("Copied {}.", file.path))
            }
            Some(ConfigAction::Save) => Some(
                match export::write(&format!("configs/{}", file.path), file.text.as_bytes()) {
                    Ok(p) => format!("Saved to {}", p.display()),
                    Err(e) => format!("Could not save: {e}"),
                },
            ),
            Some(ConfigAction::SaveAll) => Some(match export::export_configs() {
                Ok((dir, n)) => {
                    format!("Saved {n} files and a SHA256SUMS list to {}", dir.display())
                }
                Err(e) => format!("Could not save: {e}"),
            }),
        };
    }

    fn controls_page(&mut self, ui: &mut Ui) {
        heading(ui, &self.settings, "Controls");
        para(
            ui,
            &self.settings,
            "The 39 controls of the Secure AI model. Each one says what to do, why it holds and what would show that it does not; the mappings show where the same requirement appears in published frameworks.",
        );
        ui.horizontal_wrapped(|ui| {
            let t = look::body(ui, &self.settings, "All layers");
            if ui
                .add(Button::selectable(self.control_layer.is_none(), t))
                .clicked()
            {
                self.control_layer = None;
            }
            for l in Layer::ALL {
                let t = look::body(ui, &self.settings, l.title());
                if ui
                    .add(Button::selectable(self.control_layer == Some(l), t))
                    .clicked()
                {
                    self.control_layer = Some(l);
                }
            }
        });
        ui.horizontal_wrapped(|ui| {
            let t = look::body(ui, &self.settings, "Search:");
            ui.label(t);
            ui.add(
                egui::TextEdit::singleline(&mut self.control_search)
                    .hint_text("a word, a control ID or a framework code")
                    .desired_width(320.0),
            );
        });
        let s = &self.settings;
        let needle = self.control_search.trim().to_lowercase();
        let shown: Vec<_> = catalogue::CONTROLS
            .iter()
            .filter(|c| self.control_layer.is_none_or(|l| c.layer == l))
            .filter(|c| needle.is_empty() || control_text(c).to_lowercase().contains(&needle))
            .collect();
        para(
            ui,
            s,
            &format!("Showing {} of {}.", shown.len(), catalogue::CONTROLS.len()),
        );
        for c in shown {
            let title =
                look::body(ui, s, format!("{}  {}", c.id, c.title)).family(look::bold_family());
            egui::CollapsingHeader::new(title)
                .id_salt(c.id)
                .show(ui, |ui| {
                    para(ui, s, c.statement);
                    argument(ui, s, c);
                    if !c.checks.is_empty() {
                        para(
                            ui,
                            s,
                            &format!("Checked automatically by: {}", c.checks.join(", ")),
                        );
                    }
                    if !s.plain_language {
                        for (name, refs) in [
                            ("NIST SP 800-53 Rev. 5", c.sp800_53),
                            ("NIST CSF 2.0", c.csf),
                            ("NIST AI RMF 1.0", c.ai_rmf),
                            ("OWASP Top 10 for LLM Applications 2026", c.owasp_llm),
                            ("OWASP Top 10 for Agentic Applications 2026", c.owasp_asi),
                            ("MITRE ATLAS", c.atlas),
                            ("ETSI EN 304 223", c.etsi),
                            ("Other", c.other),
                        ] {
                            if !refs.is_empty() {
                                bullet(ui, s, &format!("{name}: {}", refs.join(", ")));
                            }
                        }
                    }
                });
        }
    }

    fn learn_page(&mut self, ui: &mut Ui) {
        let glossary = DOCS.len();
        self.doc = self.doc.min(glossary);
        let title = |i: usize| DOCS.get(i).map_or("Glossary", |d| d.title);
        ui.horizontal_wrapped(|ui| {
            let t = look::body(ui, &self.settings, "Guide:");
            ui.label(t);
            egui::ComboBox::from_id_salt("guide")
                .selected_text(title(self.doc))
                .show_ui(ui, |ui| {
                    for i in 0..=glossary {
                        ui.selectable_value(&mut self.doc, i, title(i));
                    }
                });
            let t = look::body(ui, &self.settings, "◀ Previous");
            if ui.add_enabled(self.doc > 0, Button::new(t)).clicked() {
                self.doc -= 1;
            }
            let t = look::body(ui, &self.settings, "Next ▶");
            if ui
                .add_enabled(self.doc < glossary, Button::new(t))
                .clicked()
            {
                self.doc += 1;
            }
        });
        let s = &self.settings;
        ui.add_space(look::paragraph_gap(ui, s));
        match DOCS.get(self.doc) {
            Some(d) => {
                markdown::show(ui, s, &markdown::parse(d.text), d.path);
                let t = look::body(ui, s, format!("Source: {}", d.path)).small();
                ui.label(t);
            }
            None => {
                heading(ui, s, "Glossary");
                for (term, meaning) in plain::GLOSSARY {
                    let t = look::body(ui, s, *term).family(look::bold_family());
                    ui.label(t);
                    para(ui, s, meaning);
                }
            }
        }
    }

    fn start_hash(&mut self) {
        let path = PathBuf::from(self.verify.path.trim());
        self.verify.hashed = path.display().to_string();
        self.verify.job = Job::start(move || verify::hash_file(&path).map_err(|e| e.to_string()));
    }

    fn verify_page(&mut self, ui: &mut Ui) {
        heading(ui, &self.settings, "Verify a download");
        para(
            ui,
            &self.settings,
            "Work out a file's SHA-256 and SHA-512 checksums and compare them with the ones published with the release. Drop a file onto this window, or type its path.",
        );
        para(
            ui,
            &self.settings,
            "Check this app itself with your operating system's own tools before you first open it (see \"Verify your download\" under Learn): an app cannot vouch for itself.",
        );
        ui.horizontal_wrapped(|ui| {
            let t = look::body(ui, &self.settings, "File:");
            ui.label(t);
            ui.add(egui::TextEdit::singleline(&mut self.verify.path).desired_width(360.0));
        });
        ui.horizontal_wrapped(|ui| {
            let t = look::body(ui, &self.settings, "Published checksum (optional):");
            ui.label(t);
            ui.add(
                egui::TextEdit::singleline(&mut self.verify.expected)
                    .hint_text("paste the line from SHA256SUMS or SHA512SUMS, or the whole list")
                    .desired_width(360.0),
            );
        });
        let t = look::body(ui, &self.settings, "Work out the checksums");
        let ready = !self.verify.path.trim().is_empty() && !self.verify.job.is_running();
        if ui.add_enabled(ready, Button::new(t)).clicked() {
            self.start_hash();
        }
        let s = &self.settings;
        ui.add_space(look::paragraph_gap(ui, s));
        match &self.verify.job {
            Job::Idle => {}
            Job::Running { started, .. } => working(ui, s, *started),
            Job::Lost => para(ui, s, "The checksum calculation stopped unexpectedly."),
            Job::Done(Err(e)) => {
                status_chip(ui, s, Status::Skip);
                para(
                    ui,
                    s,
                    &format!("Could not read {}: {e}", self.verify.hashed),
                );
            }
            Job::Done(Ok(sums)) => {
                para(
                    ui,
                    s,
                    &format!("{} ({} bytes)", self.verify.hashed, sums.bytes),
                );
                for (name, hex) in [("SHA-256", &sums.sha256), ("SHA-512", &sums.sha512)] {
                    let t = look::body(ui, s, name).family(look::bold_family());
                    ui.label(t);
                    let mut view = hex.as_str();
                    ui.add(
                        egui::TextEdit::multiline(&mut view)
                            .font(egui::TextStyle::Monospace)
                            .desired_rows(1)
                            .desired_width(f32::INFINITY),
                    );
                }
                if !self.verify.expected.trim().is_empty() {
                    ui.add_space(look::paragraph_gap(ui, s));
                    match verify::compare(sums, &self.verify.expected) {
                        verify::Match::Sha256 | verify::Match::Sha512 => {
                            status_chip(ui, s, Status::Pass);
                            para(
                                ui,
                                s,
                                "The checksum matches. The file is the one that was published.",
                            );
                        }
                        verify::Match::Different => {
                            status_chip(ui, s, Status::Fail);
                            para(
                                ui,
                                s,
                                "The checksum does NOT match. Do not open this file. Download it again from the official release page.",
                            );
                        }
                        verify::Match::NotAChecksum => {
                            status_chip(ui, s, Status::Skip);
                            para(
                                ui,
                                s,
                                "That does not look like a SHA-256 or SHA-512 checksum (64 or 128 hexadecimal characters).",
                            );
                        }
                    }
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
enum ConfigAction {
    Copy,
    Save,
    SaveAll,
}

/// What a set of findings came from, for copied and saved reports.
struct Report<'a> {
    heading: &'a str,
    command: &'a str,
    target: Option<&'a str>,
}

/// Why a control holds and what would defeat that, under the names that its
/// layer's way of reasoning gives the steps.
fn argument(ui: &mut Ui, s: &Settings, c: &catalogue::Control) {
    let [grounds, conclusion, defeater] = c.layer.reasoning().labels();
    let label = |ui: &mut Ui, text: &str| {
        let t = look::body(ui, s, text).family(look::bold_family());
        ui.label(t);
    };
    label(ui, grounds);
    for g in c.argument.grounds {
        bullet(ui, s, g);
    }
    label(ui, conclusion);
    para(ui, s, c.argument.conclusion);
    label(ui, defeater);
    para(ui, s, c.argument.defeater);
}

/// Everything searchable about a control.
fn control_text(c: &catalogue::Control) -> String {
    let mut out = format!("{} {} {}", c.id, c.title, c.statement);
    let a = &c.argument;
    for text in a.grounds.iter().chain([&a.conclusion, &a.defeater]) {
        out.push(' ');
        out.push_str(text);
    }
    for refs in [
        c.sp800_53,
        c.csf,
        c.ai_rmf,
        c.owasp_llm,
        c.owasp_asi,
        c.atlas,
        c.etsi,
        c.other,
        c.checks,
    ] {
        for r in refs {
            out.push(' ');
            out.push_str(r);
        }
    }
    out
}

fn normalise_url(input: &str) -> String {
    let t = input.trim();
    if t.contains("://") {
        t.to_owned()
    } else {
        format!("https://{t}")
    }
}

// ------------------------------------------------------------------- widgets

fn heading(ui: &mut Ui, s: &Settings, text: &str) {
    let t = look::heading(ui, s, text);
    ui.label(t);
    ui.add_space(look::paragraph_gap(ui, s) * 0.6);
}

fn subheading(ui: &mut Ui, s: &Settings, text: &str) {
    ui.add_space(look::paragraph_gap(ui, s) * 0.5);
    let t = look::subheading(ui, s, text);
    ui.label(t);
    ui.add_space(look::paragraph_gap(ui, s) * 0.4);
}

fn para(ui: &mut Ui, s: &Settings, text: &str) {
    let t = look::body(ui, s, text);
    ui.label(t);
    ui.add_space(look::paragraph_gap(ui, s));
}

fn bullet(ui: &mut Ui, s: &Settings, text: &str) {
    ui.horizontal_wrapped(|ui| {
        let t = look::body(ui, s, "•");
        ui.label(t);
        let t = look::body(ui, s, text);
        ui.label(t);
    });
    ui.add_space(look::paragraph_gap(ui, s) * 0.5);
}

fn slider(
    ui: &mut Ui,
    value: &mut f32,
    range: std::ops::RangeInclusive<f32>,
    label: &str,
    suffix: &str,
) {
    ui.add(
        egui::Slider::new(value, range)
            .text(label)
            .suffix(format!(" {suffix}"))
            .fixed_decimals(2),
    );
}

fn toggle(ui: &mut Ui, value: &mut bool, label: &str) {
    ui.checkbox(value, label);
}

/// A status as symbol, word and colour: never colour alone.
fn status_chip(ui: &mut Ui, s: &Settings, status: Status) {
    let word = if s.plain_language {
        plain::status_words(status)
    } else {
        status.as_str()
    };
    let t = look::body(ui, s, format!("{} {}", look::status_symbol(status), word))
        .family(look::bold_family())
        .color(look::status_color(status, s.background));
    ui.label(t);
}

fn working(ui: &mut Ui, s: &Settings, started: Instant) {
    ui.horizontal_wrapped(|ui| {
        if !s.reduce_motion {
            ui.spinner();
        }
        let t = look::body(ui, s, format!("Working… {} s", started.elapsed().as_secs()));
        ui.label(t);
    });
}

fn findings_view(
    ui: &mut Ui,
    s: &Settings,
    findings: &[Finding],
    focus: &mut usize,
    report_of: Report<'_>,
    notice: &mut Option<String>,
) {
    let tally = Tally::of(findings);
    ui.horizontal_wrapped(|ui| {
        for (status, n) in [
            (Status::Fail, tally.fail),
            (Status::Warn, tally.warn),
            (Status::Skip, tally.skip),
            (Status::Info, tally.info),
            (Status::Pass, tally.pass),
        ] {
            if n > 0 {
                status_chip(ui, s, status);
                let t = look::body(ui, s, format!("{n}   "));
                ui.label(t);
            }
        }
    });
    ui.horizontal_wrapped(|ui| {
        let t = look::body(ui, s, "Copy the report");
        if ui.button(t).clicked() {
            ui.ctx()
                .copy_text(report::human(report_of.heading, findings));
            *notice = Some("Report copied.".into());
        }
        let t = look::body(ui, s, "Save the report");
        if ui.button(t).clicked() {
            *notice = Some(
                match export::save_report(
                    report_of.command,
                    &report::human(report_of.heading, findings),
                    &report::json(report_of.command, report_of.target, findings),
                ) {
                    Ok(p) => format!("Saved as text and JSON next to {}", p.display()),
                    Err(e) => format!("Could not save the report: {e}"),
                },
            );
        }
    });
    ui.add_space(look::paragraph_gap(ui, s));
    if findings.is_empty() {
        return;
    }
    if s.focus_mode {
        let mut order: Vec<&Finding> = findings.iter().collect();
        order.sort_by_key(|f| std::cmp::Reverse(f.outcome.status));
        *focus = (*focus).min(order.len() - 1);
        ui.horizontal_wrapped(|ui| {
            let t = look::body(ui, s, "◀ Previous");
            if ui.add_enabled(*focus > 0, Button::new(t)).clicked() {
                *focus -= 1;
            }
            let t = look::body(ui, s, format!("{} of {}", *focus + 1, order.len()));
            ui.label(t);
            let t = look::body(ui, s, "Next ▶");
            if ui
                .add_enabled(*focus + 1 < order.len(), Button::new(t))
                .clicked()
            {
                *focus += 1;
            }
        });
        ui.add_space(look::paragraph_gap(ui, s));
        finding_card(ui, s, order[*focus]);
        return;
    }
    for layer in Layer::ALL {
        let in_layer: Vec<&Finding> = findings.iter().filter(|f| f.layer == layer).collect();
        if in_layer.is_empty() {
            continue;
        }
        subheading(ui, s, layer.title());
        para(ui, s, layer.pass_means());
        for f in in_layer {
            finding_card(ui, s, f);
        }
    }
}

fn finding_card(ui: &mut Ui, s: &Settings, f: &Finding) {
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            status_chip(ui, s, f.outcome.status);
            let t = look::subheading(ui, s, f.title);
            ui.label(t);
        });
        if s.plain_language
            && let Some((question, why)) = plain::explain(f.id)
        {
            let t = look::body(ui, s, question).family(look::bold_family());
            ui.label(t);
            para(ui, s, why);
        }
        para(ui, s, &report::sanitize(&f.outcome.summary));
        if !f.outcome.details.is_empty() {
            egui::CollapsingHeader::new(look::body(ui, s, "Details"))
                .id_salt(("details", f.id))
                .show(ui, |ui| {
                    for d in &f.outcome.details {
                        bullet(ui, s, &report::sanitize(d));
                    }
                });
        }
        if matches!(f.outcome.status, Status::Warn | Status::Fail) {
            para(ui, s, &format!("What to do: {}", f.remediation));
        }
        if !s.plain_language {
            let t = look::body(
                ui,
                s,
                format!("{} · controls {}", f.id, f.controls.join(", ")),
            )
            .small();
            ui.label(t);
        }
    });
    ui.add_space(look::paragraph_gap(ui, s));
}
