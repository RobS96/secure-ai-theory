# Contributing

Thank you for helping. Bug reports, corrections to a mapping or a configuration, new checks
and documentation fixes are all welcome.

## Before you start

- **Security issues** go through private reporting, never a public issue: see
  [SECURITY.md](SECURITY.md).
- For anything larger than a small fix, open an issue first so we can agree on the approach.
  [GOVERNANCE.md](GOVERNANCE.md) lists what counts as larger and how decisions are made.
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
5. **Each layer argues in its own way.** Every control in `src/catalogue.rs` has an
   `argument`: a deductive one in the underlay, an inductive one in the overlay, an
   abductive one in the core ([ADR 0008](docs/adr/0008-layer-reasoning.md)). An overlay
   control names cases that a reader can look up. Documents in the layer folders carry a
   `<!-- reasoning: … -->` line. `python3 tools/reasoning_lint.py` checks the wording.
6. **Plain language.** Short sentences, everyday words, and a definition the first time a
   technical term appears. The app's plain-language mode depends on it.
7. **No new dependencies without a reason.** Say why in the pull request. Cryptography comes
   only from `aws-lc-rs`.

## Development

You need Rust 1.95 or later and Python 3.11 or later.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
python3 tools/locale_lint.py
python3 tools/reasoning_lint.py
python3 -m unittest discover -s tools -p 'test_*.py'
cargo deny --locked check          # needs cargo-deny
cargo vet check --locked           # needs cargo-vet
```

A new dependency, or a new version of one, needs a `cargo vet` audit or an exemption in
`supply-chain/config.toml`; `cargo vet` says which crates are not covered. Say in the pull
request which you chose and why.

If you change the catalogue (`src/catalogue.rs`), regenerate its exports, or the
`generated_files_are_current` test fails:

```sh
cargo run --locked --bin sait -- controls --json     > controls/catalogue.json
cargo run --locked --bin sait -- controls --oscal    > controls/oscal-catalog.json
cargo run --locked --bin sait -- controls --markdown > docs/compliance/crosswalk.md
for layer in core overlay underlay; do
  cargo run --locked --bin sait -- controls --arguments --layer $layer > docs/$layer/arguments.md
done
```

CI measures test coverage of the library and CLI with `cargo-llvm-cov` (the "Coverage"
job: the summary is on the run's page, the LCOV file is an artifact), and fails below 70%
of lines; raise that floor in `ci.yml` when coverage has grown. To measure it
yourself: `rustup component add llvm-tools`, `cargo install cargo-llvm-cov`, then
`cargo llvm-cov -p secure-ai-theory --open`.

If you add a file under `configs/`, add it to `gui/src/embedded_configs.rs` too; the
`configs_are_complete` test checks the two match.

`tests/cli.rs` runs the built `sait` binary end to end (arguments, exit codes, JSON output,
input limits); add a case there when you change what a command accepts or prints. CI also
checks the OSCAL export against NIST's official schema. To run that check yourself:

```sh
python3 -m venv .venv-schemas
.venv-schemas/bin/pip install jsonschema regex
cargo run --locked --bin sait -- controls --oscal > /tmp/oscal.json
.venv-schemas/bin/python tools/validate_json_schema.py tests/schemas/oscal_catalog_schema.json /tmp/oscal.json
```

## Pull requests

- Keep each pull request to one change, with a clear description of what and why.
- Sign your commits (`git commit -S`); `main` only accepts signed commits.
- CI must pass on macOS, Windows and Linux. On macOS and Linux it compiles and tests
  without a network (`.github/offline.sh`), so a test may use loopback and nothing else.
- Add or update tests for behavior changes, and a line in `CHANGELOG.md` under
  "Unreleased".

**While this repository is private,** CI tests a pull request on Linux and Windows only.
Coverage, packaging and fuzzing run on request: `gh workflow run ci.yml --ref <branch>` (or
`fuzz.yml`), and `ci.yml` takes `-f macos=true` for the macOS jobs. The top of
`.github/workflows/ci.yml` says why. A release has to wait until the repository is public,
because GitHub attests builds of private repositories only on its Enterprise plan.

## Fuzzing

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
