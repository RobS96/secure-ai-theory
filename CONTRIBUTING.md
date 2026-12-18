# Contributing

Thank you for helping. Bug reports, corrections to a mapping or a configuration, new checks
and documentation fixes are all welcome.

## Before you start

- **Security issues** go through private reporting, never a public issue: see
  [SECURITY.md](SECURITY.md).
- For anything larger than a small fix, open an issue first so we can agree on the approach.
- By contributing you agree that your contribution is dual-licensed under MIT OR
  Apache-2.0, as set out in the [README](README.md#license), and you agree to follow the
  [code of conduct](CODE_OF_CONDUCT.md).

## Ground rules

1. **Read-only stays read-only.** `sait` and `sait-gui` never change a setting, never read a
   secret's value and never send data anywhere except the URL given to `sait site`. A
   change that breaks this will not be merged.
2. **SKIP, not FAIL, when unsure.** A check that cannot see the evidence (missing tool, no
   privileges, unsupported platform) reports SKIP with the reason. FAIL means the setting
   was seen and is wrong.
3. **Cite the source.** Every control mapping, configuration key and accessibility value
   needs a primary source (the standard, the vendor's documentation or the paper). Put the
   link in the code comment, the README of the configuration folder, or the document.
4. **Each layer keeps its English.** Documents in `docs/core/` use American English,
   `docs/overlay/` Oxford English (`en-GB-oxendict`: -ize with British vocabulary) and
   `docs/underlay/` Cambridge (British) English. Each such file starts with a
   `<!-- locale: … -->` line. Other documents use American English.
   `python3 tools/locale_lint.py` checks this.
5. **Plain language.** Short sentences, everyday words, and a definition the first time a
   technical term appears. The app's plain-language mode depends on it.
6. **No new dependencies without a reason.** Say why in the pull request. Cryptography comes
   only from `aws-lc-rs`.

## Development

You need Rust 1.95 or later and Python 3.11 or later.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
python3 tools/locale_lint.py
python3 -m unittest discover -s tools -p 'test_*.py'
cargo deny --locked check          # needs cargo-deny
```

If you change the catalogue (`src/catalogue.rs`), regenerate its exports, or the
`generated_files_are_current` test fails:

```sh
cargo run --locked --bin sait -- controls --json     > controls/catalogue.json
cargo run --locked --bin sait -- controls --oscal    > controls/oscal-catalog.json
cargo run --locked --bin sait -- controls --markdown > docs/compliance/crosswalk.md
```

If you add a file under `configs/`, add it to `gui/src/embedded_configs.rs` too; the
`configs_are_complete` test checks the two match.

### Fuzzing

`fuzz/` holds libFuzzer targets for the code that reads input an attacker controls: `text`
(`scan-text`), `http` (a server's response), `url` (URLs and redirects) and `json` (strings
written into reports). The invariants live in `src/fuzzing.rs`, and `cargo test` runs them
over the seeds in `fuzz/seeds/`. CI fuzzes each target for a minute on every change and for
fifteen minutes weekly (`.github/workflows/fuzz.yml`). To run one yourself (needs nightly
Rust and `cargo install cargo-fuzz`):

```sh
cargo +nightly fuzz run --fuzz-dir fuzz text fuzz/seeds/text -- -max_total_time=60
```

A crash leaves its input in `fuzz/artifacts/`; add it to `fuzz/seeds/<target>/` with the fix.

## Pull requests

- Keep each pull request to one change, with a clear description of what and why.
- Sign your commits (`git commit -S`); `main` only accepts signed commits.
- CI must pass on macOS, Windows and Linux.
- Add or update tests for behavior changes, and a line in `CHANGELOG.md` under
  "Unreleased".
