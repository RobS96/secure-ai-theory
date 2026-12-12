# 0005. The desktop app uses eframe/egui with the glow renderer and AccessKit

- Status: accepted
- Date: 2026-12-12

## Context

The app must run on macOS, Windows and Linux from one code base, work offline, embed the
configurations and guides, support screen readers, and let readers change fonts, spacing
and colors freely. A web-view shell would add a browser engine to the attack surface.

## Decision

`sait-gui` uses eframe/egui 0.38 with the OpenGL (`glow`) renderer, which builds reliably
on all three platforms, and the `accesskit` feature for screen readers. Configurations and
documents are compiled in with `include_str!`; tests fail if a file under `configs/` is not
embedded. Long-running checks run on worker threads and report back over channels.

## Consequences

- One self-contained binary per platform, no installer, no network access except `sait
  site`.
- The app needs Rust 1.95 (eframe's minimum), while the library and CLI stay on 1.88.
- egui draws its own widgets, so platform look-and-feel is not native; the reading
  settings matter more here than native styling.
