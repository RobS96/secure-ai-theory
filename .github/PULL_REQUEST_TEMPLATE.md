**What does this change?**

**Why?** (link the issue, and the primary source for any new mapping, setting or value)

**Checklist**

- [ ] `cargo fmt --all --check` passes
- [ ] `cargo clippy --locked --workspace --all-targets -- -D warnings` passes
- [ ] `cargo test --locked --workspace` passes
- [ ] `python3 tools/locale_lint.py` passes (each layer in its own English)
- [ ] `python3 tools/reasoning_lint.py` passes (each layer argues in its own way)
- [ ] `sait` and `sait-gui` stay read-only: no setting changed, no secret value read, nothing sent
- [ ] `CHANGELOG.md` updated (under *Unreleased*) if user-visible
- [ ] Commits are signed
