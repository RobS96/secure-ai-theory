//! Headless frames: every page with every reading preset, at the smallest
//! window the app allows and at a common laptop size. They catch panics,
//! layouts that never settle, and widgets that break with large text.

use super::*;
use secure_ai_theory::model::Outcome;

const SIZES: [egui::Vec2; 2] = [egui::vec2(640.0, 480.0), egui::vec2(1280.0, 800.0)];

fn frames(app: &mut App, ctx: &egui::Context, size: egui::Vec2, pointer: Option<egui::Pos2>) {
    let mut input = egui::RawInput {
        screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
        ..Default::default()
    };
    if let Some(p) = pointer {
        input.events.push(egui::Event::PointerMoved(p));
    }
    for _ in 0..3 {
        let mut output = ctx.run_ui(input.clone(), |ui| app.show(ui));
        output.textures_delta.clear();
    }
}

/// One finding per status, with details, from real check metadata.
fn sample_findings() -> Vec<Finding> {
    let outcomes = [
        Outcome::pass("encryption is on"),
        Outcome::info("nothing listening").detail("checked 6 ports"),
        Outcome::skip("needs administrator rights"),
        Outcome::warn("updates are manual").detail("AutomaticallyInstallMacOSUpdates = 0"),
        Outcome::fail("firewall is off"),
    ];
    checks::CHECKS
        .iter()
        .zip(outcomes)
        .map(|(c, outcome)| Finding {
            id: c.id,
            layer: c.layer,
            title: c.title,
            controls: c.controls,
            remediation: c.remediation,
            outcome,
        })
        .collect()
}

fn loaded_app(preset: Preset) -> App {
    let mut app = App::new(Settings::preset(preset), None);
    app.host = Job::Done(sample_findings());
    app.site = Job::Done(Ok(sample_findings()));
    app.site_target = "https://example.com".into();
    app.selftest = Job::Done(selftest::run());
    // Hidden "hi" in tag characters, a zero-width space and a bidi override.
    app.text = "Hello\u{E0068}\u{E0069} there\u{200B}, \u{202E}reversed".into();
    app.verify.path = "/nonexistent".into();
    app.verify.expected = "0".repeat(64);
    app.verify.job = Job::Done(Ok(verify::hash_reader(&b"abc"[..]).unwrap()));
    app
}

#[test]
fn every_page_renders_with_every_preset_at_both_sizes() {
    for preset in Preset::OFFERED {
        let ctx = egui::Context::default();
        let mut app = loaded_app(preset);
        for size in SIZES {
            for tab in Tab::ALL {
                app.tab = tab;
                frames(
                    &mut app,
                    &ctx,
                    size,
                    Some(egui::pos2(size.x / 2.0, size.y / 2.0)),
                );
                assert_eq!(app.tab, tab, "{preset:?} {tab:?}");
            }
        }
        // Rendering must not have changed the reader's settings.
        assert_eq!(app.settings, Settings::preset(preset), "{preset:?}");
    }
}

#[test]
fn every_guide_and_every_config_renders() {
    let ctx = egui::Context::default();
    let mut app = loaded_app(Preset::Dyslexia);
    app.tab = Tab::Learn;
    for doc in 0..=DOCS.len() {
        app.doc = doc;
        frames(&mut app, &ctx, SIZES[0], None);
    }
    app.tab = Tab::Configs;
    for (i, c) in CONFIGS.iter().enumerate() {
        app.config_platform = PLATFORMS.iter().position(|p| *p == c.platform).unwrap();
        app.config_file = i;
        frames(&mut app, &ctx, SIZES[1], None);
        assert_eq!(app.config_file, i, "{}", c.path);
    }
}

fn drawn_text(shape: &egui::Shape, out: &mut Vec<String>) {
    match shape {
        egui::Shape::Text(t) => out.push(t.galley.text().to_owned()),
        egui::Shape::Vec(shapes) => shapes.iter().for_each(|s| drawn_text(s, out)),
        _ => {}
    }
}

/// The cards on the Controls page are closed in the frames above, so the
/// argument inside each one is drawn here, and all of it has to appear.
#[test]
fn every_argument_is_drawn_in_full() {
    let ctx = egui::Context::default();
    let mut app = loaded_app(Preset::Dyslexia);
    frames(&mut app, &ctx, SIZES[0], None); // loads the fonts
    for c in catalogue::CONTROLS {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(SIZES[0].x, 8000.0),
            )),
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| argument(ui, &app.settings, c));
        output.textures_delta.clear();
        let mut drawn = Vec::new();
        for s in &output.shapes {
            drawn_text(&s.shape, &mut drawn);
        }
        let a = &c.argument;
        for text in c
            .layer
            .reasoning()
            .labels()
            .iter()
            .chain(a.grounds)
            .chain([&a.conclusion, &a.defeater])
        {
            assert!(
                drawn.iter().any(|d| d.contains(text)),
                "{}: {text:?} is not drawn",
                c.id
            );
            assert!(control_text(c).contains(text) || c.layer.reasoning().labels().contains(text));
        }
    }
}

#[test]
fn failed_and_lost_jobs_render() {
    let ctx = egui::Context::default();
    let mut app = loaded_app(Preset::Standard);
    app.site = Job::Done(Err("connection refused".into()));
    app.host = Job::Lost;
    app.verify.job = Job::Done(Err("not found".into()));
    for tab in [Tab::Site, Tab::Host, Tab::Verify] {
        app.tab = tab;
        frames(&mut app, &ctx, SIZES[0], None);
    }
}

#[test]
fn settings_are_saved_once_changed() {
    let dir = std::env::temp_dir().join(format!("sait-gui-persist-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let file = dir.join("settings.conf");
    let ctx = egui::Context::default();
    let mut app = App::new(Settings::default(), Some(file.clone()));
    frames(&mut app, &ctx, SIZES[1], None);
    assert!(!file.exists(), "nothing changed, nothing saved");
    app.settings = Settings::preset(Preset::Dyslexia);
    frames(&mut app, &ctx, SIZES[1], None);
    assert_eq!(
        settings::load(Some(&file)),
        Settings::preset(Preset::Dyslexia)
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn urls_without_a_scheme_get_https() {
    assert_eq!(normalise_url(" example.com "), "https://example.com");
    assert_eq!(normalise_url("http://example.com"), "http://example.com");
}
