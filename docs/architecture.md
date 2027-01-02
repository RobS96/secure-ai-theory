# Architecture

This page describes how the code is put together and where its trust boundaries lie. The
diagrams are Mermaid, which GitHub renders in place. Other diagrams live next to the text
they explain:

| Diagram | Where |
|---|---|
| The three layers | [docs/theory/README.md](theory/README.md) |
| Repository map | [README.md](../README.md#what-is-in-the-repository) |
| Bot and AI-crawler decision flow | [docs/overlay/bot-protection.md](overlay/bot-protection.md) |
| Post-quantum migration timeline | [docs/underlay/post-quantum.md](underlay/post-quantum.md) |
| Threats against the tool and their mitigations | [docs/threat-model.md](threat-model.md) |
| Components, a host check, a site audit, the app's threads, trust boundaries, the release pipeline, the locale model | this page |

## Components

One library holds all the logic. The command-line tool and the desktop app are thin
front ends over it, so they cannot disagree about a result.

```mermaid
flowchart TB
    subgraph lib["secure_ai_theory (library, #![forbid(unsafe_code)])"]
        model["model<br/>Layer · Status · Outcome · Finding"]
        catalogue["catalogue<br/>39 controls + crosswalk<br/>JSON · OSCAL 1.1.3 · Markdown"]
        checks["checks<br/>13 host checks<br/>macos · windows · linux · other"]
        probe["probe<br/>fixed programs, no shell,<br/>minimal env, 10 s timeout"]
        site["site<br/>3 GETs over rustls + AWS-LC"]
        textscan["textscan<br/>tags · bidi · zero-width · VS runs"]
        selftest["selftest<br/>ML-KEM-1024 · ML-DSA-87 ·<br/>AES-256-GCM · SHA-384/512"]
        report["report<br/>human text · JSON · sanitize"]
        json["json<br/>hand-written writer"]
    end
    checks --> probe
    checks --> model
    site --> model
    catalogue --> model
    report --> json
    cli["sait (src/main.rs)"] --> lib
    gui["sait-gui (gui/)"] --> lib
    gui --> embedded["embedded configs/ and docs/<br/>(include_str!, checked by tests)"]
```

Design choices behind it are recorded in [the decision records](adr/).

## A host check

`sait check` runs each check for the current platform. A check reads files and runs fixed
operating-system tools through `probe`, and turns what it sees into an outcome. Anything
it cannot see becomes SKIP with a reason, never a guess.

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant CLI as sait check
    participant Check as check (per platform)
    participant Probe as probe::run
    participant OS as OS tool (e.g. fdesetup, BitLocker WMI, cryptsetup)
    User->>CLI: sait check [--layer] [--json]
    CLI->>Check: run(Context: home dir, env var NAMES only)
    Check->>Probe: fixed program + fixed args
    Probe->>OS: spawn without a shell, minimal environment
    alt tool answers within 10 s
        OS-->>Probe: stdout / exit code
        Probe-->>Check: output
        Check-->>CLI: PASS / INFO / WARN / FAIL + evidence + fix
    else missing tool, no privileges, timeout, sandbox
        Probe-->>Check: indeterminate
        Check-->>CLI: SKIP + the reason
    end
    CLI-->>User: report (sanitized), exit 0 / 1 / 2
```

The context carries the **names** of environment variables, never their values: a check
such as `SAIT-CORE-05` can say "an AI provider key is exported" without reading the key.
Child processes get a minimal environment for the same reason, so no secret is passed to
a tool or recorded by process-auditing software.

## A site audit

```mermaid
sequenceDiagram
    autonumber
    participant S as sait site
    participant T as rustls + AWS-LC
    participant W as web server / edge
    S->>T: connect, offer X25519MLKEM768 first, TLS 1.3 and 1.2
    T->>W: ClientHello
    W-->>T: ServerHello (chosen group, version)
    T-->>S: verified against the OS trust store
    S->>W: GET /
    W-->>S: headers + up to 512 KiB
    S->>W: GET /robots.txt
    W-->>S: AI-crawler and content-use preferences
    S->>W: GET /.well-known/security.txt
    W-->>S: contact, expiry
    Note over S: Up to 4 HTTPS redirects per request.<br/>No cookies, credentials or request bodies.
    S-->>S: overlay findings (preferences, security.txt, headers, edge)<br/>underlay findings (TLS 1.3, hybrid ML-KEM, CNSA group with --cnsa)
```

## The desktop app

The interface thread never blocks. Each check runs on a worker thread, and the result
comes back over a channel; the page shows progress meanwhile.

```mermaid
flowchart LR
    subgraph UI["UI thread (eframe / egui)"]
        pages["pages<br/>Start · Reading · Host · Site · Text ·<br/>Self-test · Settings · Controls · Learn · Verify"]
        look["look<br/>fonts, palette, spacing,<br/>ruler, reduced motion"]
        settings["settings<br/>presets + persisted key = value file"]
    end
    subgraph Workers["worker threads"]
        host["checks::run"]
        siteaudit["site::audit"]
        hash["verify::hash_file<br/>SHA-256 + SHA-512"]
    end
    pages -- "Job::start" --> host
    pages -- "Job::start" --> siteaudit
    pages -- "Job::start" --> hash
    host -- "mpsc channel" --> pages
    siteaudit -- "mpsc channel" --> pages
    hash -- "mpsc channel" --> pages
    settings --> look --> pages
    pages -- "AccessKit tree" --> AT["screen readers"]
```

Settings are written atomically (a temporary file, then a rename) and read with a size
limit; a damaged value is clamped to its range. The app writes nowhere except its
settings file and, when asked, the export folder.

## Trust boundaries

```mermaid
flowchart TB
    subgraph host["The reader's computer"]
        subgraph proc["sait / sait-gui process"]
            core["checks, report, textscan, selftest"]
        end
        tools["OS tools (read-only invocations)"]
        files["config files it reads:<br/>agent settings, MCP config, sshd, OpenSSL"]
        out["stdout / JSON / export folder"]
    end
    internet["Internet: only the URL given to sait site"]
    untrusted["Untrusted input:<br/>tool output, HTTP responses,<br/>text to scan, dropped files"]

    core -- "spawn, fixed args, minimal env, timeout" --> tools
    core -- "read, size-limited" --> files
    core -- "3 GETs, TLS verified" --> internet
    untrusted -. "parsed defensively, sanitized before display" .-> core
    core --> out
```

Everything crossing into the process is treated as untrusted: tool output, HTTP
responses, scanned text and dropped files are size-limited, parsed without `unsafe`, and
escaped before display, so control and bidirectional characters cannot change what a
report appears to say. The [threat model](threat-model.md) lists the threats in detail.

## Build and release pipeline

```mermaid
---
config:
  flowchart:
    wrappingWidth: 400
---
flowchart TB
    dev["signed commit"] --> pr["pull request"]
    pr --> ci["CI on macOS, Windows, Linux<br/>fmt · clippy -D warnings · tests ·<br/>MSRV · FIPS build · cargo-deny · cargo-vet ·<br/>dependency review · locale and reasoning lint ·<br/>config validation · zizmor"]
    ci -->|required checks pass| main["main (protected)"]
    main --> tag["signed annotated tag vX.Y.Z"]
    tag --> sbom["SBOM job<br/>CycloneDX 1.7, TLP:CLEAR"]
    sbom --> pkg["package ×3<br/>universal macOS app, Windows, Linux"]
    pkg --> smoke["smoke tests on<br/>other OS versions"]
    smoke --> pub["publish job (no repo code runs)<br/>tag signed + on main?<br/>merge SHA256SUMS / SHA512SUMS<br/>Sigstore build provenance"]
    pub --> rel["immutable GitHub release"]
    rel --> user["reader verifies:<br/>checksum → gh attestation verify"]
```

## The locale model

```mermaid
flowchart LR
    core["docs/core/*<br/>controls SAI-C-*"] -->|en-US| lint["tools/locale_lint.py"]
    ovl["docs/overlay/*<br/>controls SAI-O-*"] -->|en-GB-oxendict| lint
    und["docs/underlay/*<br/>controls SAI-U-*"] -->|en-GB| lint
    other["everything else"] -->|en-US| lint
    lint -->|any mismatch| fail["CI fails"]
```

Each layer folder declares its variant on its first line (`<!-- locale: en-GB -->`). The
linter checks spelling pairs such as `-ize`/`-ise`, `-yze`/`-yse`, `color`/`colour` and
`center`/`centre`, skips code, links and proper nouns, and also checks each control's title,
statement and argument in `controls/catalogue.json` against its layer.

## The reasoning model

```mermaid
flowchart LR
    layer["Layer<br/>src/model.rs"] -->|"reasoning()"| kind["Reasoning<br/>deductive · inductive · abductive"]
    ctl["Argument of each control<br/>src/catalogue.rs"] --> gen["sait controls"]
    kind -->|"names the steps"| gen
    gen --> out["catalogue.json · OSCAL ·<br/>docs/&lt;layer&gt;/arguments.md · the app"]
    out --> lint["tools/reasoning_lint.py"]
    lint -->|"wording does not fit the layer"| fail["CI fails"]
```

An argument has the same four parts in every layer: grounds, a conclusion, a defeater and
sources. The layer decides what they are called and what the linter expects of them
([ADR 0008](adr/0008-layer-reasoning.md)).
