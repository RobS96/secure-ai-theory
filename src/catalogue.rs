//! The Secure AI control catalogue: the single source of truth from which
//! `controls/catalogue.json`, the OSCAL catalogue and the compliance
//! crosswalk are generated (and drift-tested).
//!
//! Each control's statement is written in its layer's English variant:
//! the core in American English, the overlay in Oxford English (-ize, but
//! analyse, colour, defence), the underlay in Cambridge (British) English
//! (-ise). Framework identifiers are quoted exactly as their owners publish
//! them, whatever the variant.
//!
//! Mappings are *design targets*: they say which requirement a control is
//! meant to help satisfy, not that any system using this repository is
//! certified, authorized or accredited against it.

use crate::json::{Value, obj};
use crate::model::Layer;

/// One control.
#[derive(Debug)]
pub struct Control {
    /// Identifier (`SAI-C-01`, `SAI-O-01`, `SAI-U-01`).
    pub id: &'static str,
    /// Layer.
    pub layer: Layer,
    /// Title.
    pub title: &'static str,
    /// Requirement, in the layer's English variant.
    pub statement: &'static str,
    /// NIST SP 800-53 Rev. 5 (Release 5.2.0) controls.
    pub sp800_53: &'static [&'static str],
    /// NIST CSF 2.0 categories.
    pub csf: &'static [&'static str],
    /// NIST AI RMF 1.0 functions.
    pub ai_rmf: &'static [&'static str],
    /// OWASP Top 10 for LLM Applications 2026.
    pub owasp_llm: &'static [&'static str],
    /// OWASP Top 10 for Agentic Applications 2026.
    pub owasp_asi: &'static [&'static str],
    /// MITRE ATLAS techniques, as of ATLAS [`ATLAS_RELEASE`].
    pub atlas: &'static [&'static str],
    /// ETSI EN 304 223 V2.1.1 principles.
    pub etsi: &'static [&'static str],
    /// Other references (standards, RFCs, guidance).
    pub other: &'static [&'static str],
    /// Automated evidence: `sait` check identifiers.
    pub checks: &'static [&'static str],
}

/// Catalogue version (also the OSCAL `last-modified` date).
pub const VERSION: &str = "2027.01.01";
/// The MITRE ATLAS data release the `atlas` mappings were checked against
/// (<https://github.com/mitre-atlas/atlas-data/releases>).
pub const ATLAS_RELEASE: &str = "2026.12";
/// Fixed OSCAL catalogue UUID.
pub const OSCAL_UUID: &str = "6f1d7c1e-5a0b-4c3e-9b8e-2d6a7f4c9a11";
/// OSCAL version the export follows.
pub const OSCAL_VERSION: &str = "1.1.3";

const E: &[&str] = &[];

/// Every control, by layer.
pub static CONTROLS: &[Control] = &[
    // ----------------------------------------------------------- core (en-US)
    Control {
        id: "SAI-C-01",
        layer: Layer::Core,
        title: "AI system and AI-BOM inventory",
        statement: "Maintain an inventory of every AI system, model, dataset, agent, tool and MCP server in use, with owner, version, source and digest, exported as a CycloneDX machine-learning bill of materials.",
        sp800_53: &["CM-8", "PM-5", "SR-4"],
        csf: &["ID.AM"],
        ai_rmf: &["GOVERN", "MAP"],
        owasp_llm: &["LLM04:2026"],
        owasp_asi: &["ASI04"],
        atlas: &["AML.T0010"],
        etsi: &["P5", "P8"],
        other: &["CycloneDX 1.7 (ECMA-424 2nd ed.)"],
        checks: E,
    },
    Control {
        id: "SAI-C-02",
        layer: Layer::Core,
        title: "Risk categorization and impact",
        statement: "Categorize each AI system by impact, record its intended and prohibited uses, and repeat the assessment whenever the system, its data or its autonomy changes.",
        sp800_53: &["RA-2", "RA-3", "PM-9"],
        csf: &["ID.RA", "GV.RM"],
        ai_rmf: &["GOVERN", "MAP"],
        owasp_llm: E,
        owasp_asi: E,
        atlas: E,
        etsi: &["P3"],
        other: &["FIPS 199", "EU AI Act Art. 6 and Annex III"],
        checks: E,
    },
    Control {
        id: "SAI-C-03",
        layer: Layer::Core,
        title: "Data at rest encrypted",
        statement: "Encrypt every device and volume that stores models, prompts, embeddings, logs or training data, with keys held in hardware and recovery keys escrowed by the organization.",
        sp800_53: &["SC-28", "SC-28(1)"],
        csf: &["PR.DS"],
        ai_rmf: &["MANAGE"],
        owasp_llm: &["LLM02:2026"],
        owasp_asi: E,
        atlas: E,
        etsi: &["P6"],
        other: E,
        checks: &["SAIT-CORE-01"],
    },
    Control {
        id: "SAI-C-04",
        layer: Layer::Core,
        title: "Endpoint boundary protection",
        statement: "Run a host firewall on every endpoint that runs AI clients, agents or local models, denying unsolicited inbound connections.",
        sp800_53: &["SC-7", "SC-7(12)"],
        csf: &["PR.IR"],
        ai_rmf: &["MANAGE"],
        owasp_llm: E,
        owasp_asi: E,
        atlas: E,
        etsi: &["P6"],
        other: E,
        checks: &["SAIT-CORE-02"],
    },
    Control {
        id: "SAI-C-05",
        layer: Layer::Core,
        title: "Flaw remediation",
        statement: "Install security updates for the operating system, AI clients, agents and model runtimes automatically, within defined time limits.",
        sp800_53: &["SI-2"],
        csf: &["PR.PS", "ID.RA"],
        ai_rmf: &["MANAGE"],
        owasp_llm: &["LLM04:2026"],
        owasp_asi: E,
        atlas: &["AML.T0155"],
        etsi: &["P11"],
        other: E,
        checks: &["SAIT-CORE-03"],
    },
    Control {
        id: "SAI-C-06",
        layer: Layer::Core,
        title: "Platform integrity",
        statement: "Keep secure boot, operating-system integrity protection and code-signing enforcement enabled so agents and model runtimes run on a trustworthy platform.",
        sp800_53: &["SI-7", "CM-14"],
        csf: &["PR.PS"],
        ai_rmf: &["MANAGE"],
        owasp_llm: E,
        owasp_asi: E,
        atlas: E,
        etsi: &["P6"],
        other: E,
        checks: &["SAIT-CORE-04"],
    },
    Control {
        id: "SAI-C-07",
        layer: Layer::Core,
        title: "AI credential protection",
        statement: "Keep AI provider keys and tokens out of environment variables, source code, prompts and logs; fetch them at use from a keychain, secrets manager or credential helper, and rotate them.",
        sp800_53: &["IA-5", "IA-5(7)", "SC-28"],
        csf: &["PR.AA"],
        ai_rmf: &["MANAGE"],
        owasp_llm: &["LLM02:2026"],
        owasp_asi: &["ASI03"],
        atlas: &["AML.T0083"],
        etsi: &["P6"],
        other: E,
        checks: &["SAIT-CORE-05"],
    },
    Control {
        id: "SAI-C-08",
        layer: Layer::Core,
        title: "Agent configuration integrity",
        statement: "Restrict who can change agent, MCP and model-client configuration; treat it as code, review changes, and alert on unexpected edits.",
        sp800_53: &["CM-5", "CM-6", "AC-6"],
        csf: &["PR.PS"],
        ai_rmf: &["MANAGE"],
        owasp_llm: &["LLM04:2026"],
        owasp_asi: &["ASI04"],
        atlas: &["AML.T0010"],
        etsi: &["P6", "P7"],
        other: &["NSA AISC: MCP security design considerations (May 2026)"],
        checks: &["SAIT-CORE-06"],
    },
    Control {
        id: "SAI-C-09",
        layer: Layer::Core,
        title: "Human oversight of consequential actions",
        statement: "Require explicit human approval before an AI system takes an irreversible, external or privileged action, and make every approval prompt show the exact action.",
        sp800_53: &["AC-3", "AC-6(10)"],
        csf: &["PR.AA"],
        ai_rmf: &["GOVERN", "MANAGE"],
        owasp_llm: &["LLM03:2026"],
        owasp_asi: &["ASI02", "ASI09"],
        atlas: E,
        etsi: &["P4"],
        other: &[
            "Five Eyes: Careful Adoption of Agentic AI Services (May 2026, revised December 2026)",
        ],
        checks: &["SAIT-OVL-02"],
    },
    Control {
        id: "SAI-C-10",
        layer: Layer::Core,
        title: "AI activity logging",
        statement: "Log prompts, tool calls, approvals, model versions and outcomes with timestamps and identities, protect the logs from tampering, and retain them long enough to investigate.",
        sp800_53: &["AU-2", "AU-3", "AU-9", "AU-12"],
        csf: &["DE.CM", "DE.AE"],
        ai_rmf: &["MEASURE", "MANAGE"],
        owasp_llm: E,
        owasp_asi: &["ASI08", "ASI10"],
        atlas: &["AML.T0154"],
        etsi: &["P12"],
        other: E,
        checks: E,
    },
    Control {
        id: "SAI-C-11",
        layer: Layer::Core,
        title: "AI incident response",
        statement: "Extend the incident response plan to AI-specific events such as prompt injection, model or data poisoning and agent misuse, with playbooks, a kill switch and post-incident review.",
        sp800_53: &["IR-4", "IR-8"],
        csf: &["RS.MA", "RS.AN"],
        ai_rmf: &["MANAGE"],
        owasp_llm: E,
        owasp_asi: &["ASI10"],
        atlas: E,
        etsi: &["P10", "P12"],
        other: E,
        checks: E,
    },
    Control {
        id: "SAI-C-12",
        layer: Layer::Core,
        title: "Model and tool supply chain",
        statement: "Obtain models, datasets, agents, tools and MCP servers only from vetted sources; pin them by version and digest, verify signatures and provenance where offered, and review again on every update.",
        sp800_53: &["SR-3", "SR-4", "SR-11"],
        csf: &["GV.SC"],
        ai_rmf: &["GOVERN", "MAP"],
        owasp_llm: &["LLM04:2026", "LLM05:2026"],
        owasp_asi: &["ASI04"],
        atlas: &["AML.T0010", "AML.T0020", "AML.T0110"],
        etsi: &["P7"],
        other: &["SLSA", "OpenSSF model signing"],
        checks: E,
    },
    Control {
        id: "SAI-C-13",
        layer: Layer::Core,
        title: "Governance and accountability",
        statement: "Assign an accountable owner to each AI system, publish an acceptable-use policy, train users on AI-specific threats, and review the program on a fixed schedule.",
        sp800_53: &["PM-9", "PL-2", "AT-2"],
        csf: &["GV.OC", "GV.RR", "GV.PO"],
        ai_rmf: &["GOVERN"],
        owasp_llm: E,
        owasp_asi: E,
        atlas: E,
        etsi: &["P1", "P4"],
        other: &["ISO/IEC 42001:2023"],
        checks: E,
    },
    Control {
        id: "SAI-C-14",
        layer: Layer::Core,
        title: "Secure end of life",
        statement: "Retire models, data, keys and agents deliberately: revoke their credentials, delete or archive data under the retention schedule, and record the disposal.",
        sp800_53: &["SR-12", "MP-6"],
        csf: &["PR.DS"],
        ai_rmf: &["MANAGE"],
        owasp_llm: E,
        owasp_asi: E,
        atlas: E,
        etsi: &["P13"],
        other: E,
        checks: E,
    },
    // ---------------------------------------------- overlay (en-GB-oxendict)
    Control {
        id: "SAI-O-01",
        layer: Layer::Overlay,
        title: "Untrusted-content segregation",
        statement: "Treat retrieved documents, web pages, emails, tool results and memories as data, never as instructions: plan from the trusted request alone, analyse untrusted content in a quarantined context without tool access, and enforce information-flow policy before every tool call.",
        sp800_53: &["SI-10", "AC-4"],
        csf: &["PR.PS"],
        ai_rmf: &["MANAGE"],
        owasp_llm: &["LLM01:2026"],
        owasp_asi: &["ASI01", "ASI06"],
        atlas: &["AML.T0051", "AML.T0157"],
        etsi: &["P2"],
        other: &[
            "CaMeL (arXiv:2503.18813)",
            "Design patterns for securing LLM agents (arXiv:2506.08837)",
        ],
        checks: E,
    },
    Control {
        id: "SAI-O-02",
        layer: Layer::Overlay,
        title: "Invisible-character normalization",
        statement: "Detect and remove Unicode tag characters, bidirectional controls, zero-width characters and variation-selector runs before text reaches a model, and again before model output is displayed, logged or executed.",
        sp800_53: &["SI-10", "SI-15"],
        csf: &["PR.PS"],
        ai_rmf: &["MANAGE"],
        owasp_llm: &["LLM01:2026", "LLM10:2026"],
        owasp_asi: &["ASI01"],
        atlas: &["AML.T0068"],
        etsi: &["P2"],
        other: &["sait scan-text", "CVE-2021-42574 (Trojan Source)"],
        checks: E,
    },
    Control {
        id: "SAI-O-03",
        layer: Layer::Overlay,
        title: "Output handling",
        statement: "Treat model output as untrusted input to every downstream system: encode it for its destination, never pass it unchecked to a shell, interpreter, query or browser, and validate structured output against a schema.",
        sp800_53: &["SI-10", "SI-15"],
        csf: &["PR.PS"],
        ai_rmf: &["MANAGE"],
        owasp_llm: &["LLM10:2026"],
        owasp_asi: &["ASI05"],
        atlas: E,
        etsi: &["P2"],
        other: E,
        checks: E,
    },
    Control {
        id: "SAI-O-04",
        layer: Layer::Overlay,
        title: "Least-privilege tools and sandboxing",
        statement: "Give each agent only the tools, credentials, files and network destinations its task needs; run the code it writes in a sandbox; keep high-impact tools behind human approval.",
        sp800_53: &["AC-6", "CM-7", "SC-39"],
        csf: &["PR.AA", "PR.PS"],
        ai_rmf: &["MANAGE"],
        owasp_llm: &["LLM03:2026"],
        owasp_asi: &["ASI02", "ASI03", "ASI05"],
        atlas: E,
        etsi: &["P6"],
        other: &[
            "Five Eyes: Careful Adoption of Agentic AI Services (May 2026, revised December 2026)",
        ],
        checks: &["SAIT-OVL-02"],
    },
    Control {
        id: "SAI-O-05",
        layer: Layer::Overlay,
        title: "Rate limiting and consumption quotas",
        statement: "Bound requests, tokens, context size, tool calls and spend per identity and per time window, and alert on anomalous behaviour.",
        sp800_53: &["SC-5", "SC-6"],
        csf: &["PR.IR", "DE.CM"],
        ai_rmf: &["MANAGE"],
        owasp_llm: &["LLM06:2026"],
        owasp_asi: &["ASI08"],
        atlas: &["AML.T0029", "AML.T0034"],
        etsi: &["P6", "P12"],
        other: E,
        checks: E,
    },
    Control {
        id: "SAI-O-06",
        layer: Layer::Overlay,
        title: "Edge bot management",
        statement: "Front public AI endpoints and content with a web application firewall and bot management: verified-bot allow-lists, cryptographic bot authentication (HTTP Message Signatures, Web Bot Auth) where offered, challenges for unverified automation, and blocking of known abusive agents.",
        sp800_53: &["SC-7", "SI-4", "SC-5"],
        csf: &["PR.IR", "DE.CM"],
        ai_rmf: &["MANAGE"],
        owasp_llm: &["LLM06:2026"],
        owasp_asi: E,
        atlas: &["AML.T0040"],
        etsi: &["P6"],
        other: &[
            "RFC 9421",
            "draft-ietf-webbotauth-httpsig-protocol",
            "OWASP Automated Threats to Web Applications",
        ],
        checks: &["SAIT-SITE-OVL-04"],
    },
    Control {
        id: "SAI-O-07",
        layer: Layer::Overlay,
        title: "AI crawler and content-use preferences",
        statement: "Publish machine-readable AI-use preferences in robots.txt (the IETF AI Preferences Content-Usage rule and, where used, Content-Signal) and enforce the important ones at the edge, since a preference by itself binds no one.",
        sp800_53: &["AC-22"],
        csf: &["PR.DS"],
        ai_rmf: &["GOVERN"],
        owasp_llm: E,
        owasp_asi: E,
        atlas: E,
        etsi: E,
        other: &[
            "RFC 9309",
            "draft-ietf-aipref-vocab",
            "draft-ietf-aipref-attach",
        ],
        checks: &["SAIT-SITE-OVL-01"],
    },
    Control {
        id: "SAI-O-08",
        layer: Layer::Overlay,
        title: "Disclosure and browser hardening",
        statement: "Publish an RFC 9116 security.txt with a current Expires field, and serve HSTS, a Content Security Policy with frame-ancestors, nosniff, a Referrer-Policy and a Permissions-Policy on every AI front end.",
        sp800_53: &["RA-5(11)", "SC-8(1)", "SC-23"],
        csf: &["PR.PS", "RS.CO"],
        ai_rmf: &["MANAGE"],
        owasp_llm: E,
        owasp_asi: E,
        atlas: E,
        etsi: &["P10"],
        other: &["RFC 9116", "RFC 6797"],
        checks: &["SAIT-SITE-OVL-02", "SAIT-SITE-OVL-03"],
    },
    Control {
        id: "SAI-O-09",
        layer: Layer::Overlay,
        title: "Memory, retrieval and embedding integrity",
        statement: "Control who can write to agent memory, vector stores and retrieval corpora; record the provenance of every entry; partition by tenant; and scan new content for injected instructions.",
        sp800_53: &["SI-7", "AC-3", "AC-4"],
        csf: &["PR.DS"],
        ai_rmf: &["MEASURE", "MANAGE"],
        owasp_llm: &["LLM05:2026", "LLM09:2026"],
        owasp_asi: &["ASI06"],
        atlas: &["AML.T0070", "AML.T0020", "AML.T0080.000"],
        etsi: &["P5", "P8"],
        other: E,
        checks: E,
    },
    Control {
        id: "SAI-O-10",
        layer: Layer::Overlay,
        title: "Authenticated inter-agent communication",
        statement: "Authenticate and authorize every agent-to-agent and agent-to-tool message with mutual TLS, signed requests or short-lived scoped tokens, and reject unauthenticated delegation.",
        sp800_53: &["IA-9", "SC-8", "AC-4"],
        csf: &["PR.AA"],
        ai_rmf: &["MANAGE"],
        owasp_llm: E,
        owasp_asi: &["ASI07", "ASI03"],
        atlas: E,
        etsi: &["P6"],
        other: &["RFC 9421", "MCP authorization (OAuth 2.1)"],
        checks: E,
    },
    Control {
        id: "SAI-O-11",
        layer: Layer::Overlay,
        title: "Hidden-context hygiene",
        statement: "Assume system prompts, tool descriptions and other hidden context will leak: keep secrets and authorization logic out of them and enforce policy in code outside the model.",
        sp800_53: &["AC-3", "SI-15"],
        csf: &["PR.DS"],
        ai_rmf: &["MANAGE"],
        owasp_llm: &["LLM08:2026"],
        owasp_asi: E,
        atlas: &["AML.T0085.003"],
        etsi: &["P2"],
        other: E,
        checks: E,
    },
    Control {
        id: "SAI-O-12",
        layer: Layer::Overlay,
        title: "Local model server exposure",
        statement: "Bind local inference servers (Ollama, LM Studio, llama.cpp, vLLM and the like) to loopback, and require authentication at a reverse proxy for any remote use.",
        sp800_53: &["SC-7", "CM-7"],
        csf: &["PR.IR"],
        ai_rmf: &["MANAGE"],
        owasp_llm: &["LLM06:2026", "LLM02:2026"],
        owasp_asi: E,
        atlas: &["AML.T0040"],
        etsi: &["P6"],
        other: E,
        checks: &["SAIT-OVL-01"],
    },
    Control {
        id: "SAI-O-13",
        layer: Layer::Overlay,
        title: "Adversarial testing",
        statement: "Test each AI system against prompt injection, jailbreak, data-exfiltration and tool-misuse scenarios before release and after significant change, and track every finding to closure.",
        sp800_53: &["CA-8", "SA-11", "RA-5"],
        csf: &["ID.IM", "ID.RA"],
        ai_rmf: &["MEASURE"],
        owasp_llm: &["LLM01:2026"],
        owasp_asi: &["ASI01"],
        atlas: &["AML.T0054", "AML.T0051", "AML.T0157"],
        etsi: &["P9"],
        other: &["NIST AI 100-2 E2025"],
        checks: E,
    },
    Control {
        id: "SAI-O-14",
        layer: Layer::Overlay,
        title: "Agent network egress",
        statement: "Deny outbound connections from AI agents, their tools and local model servers by default; allow only the destinations each task needs, enforce the limit outside the agent's own process, and log what is refused.",
        sp800_53: &["AC-4", "SC-7(5)", "SC-7(10)", "SI-4(4)"],
        csf: &["PR.IR", "DE.CM"],
        ai_rmf: &["MANAGE"],
        owasp_llm: &["LLM02:2026", "LLM03:2026"],
        owasp_asi: &["ASI02", "ASI05", "ASI10"],
        atlas: &["AML.T0025", "AML.T0072", "AML.T0086", "AML.T0108"],
        etsi: &["P6"],
        other: &[
            "NCSC: Managing the cyber risk of agentic AI (August 2026)",
            "Five Eyes: Careful Adoption of Agentic AI Services (May 2026, revised December 2026)",
        ],
        checks: &["SAIT-OVL-03"],
    },
    // ---------------------------------------------------- underlay (en-GB)
    Control {
        id: "SAI-U-01",
        layer: Layer::Underlay,
        title: "CNSA 2.0 algorithm suite",
        statement: "Use ML-KEM-1024 for key establishment, ML-DSA-87 for signatures, AES-256 for encryption and SHA-384 or SHA-512 for hashing; use LMS or XMSS for firmware and software signing where stateful signatures fit.",
        sp800_53: &["SC-13"],
        csf: &["PR.DS"],
        ai_rmf: E,
        owasp_llm: E,
        owasp_asi: E,
        atlas: E,
        etsi: E,
        other: &["CNSA 2.0", "FIPS 203", "FIPS 204", "NIST SP 800-208"],
        checks: &["SAIT-UND-04"],
    },
    Control {
        id: "SAI-U-02",
        layer: Layer::Underlay,
        title: "Hybrid post-quantum transport",
        statement: "Negotiate hybrid ML-KEM key exchange (X25519MLKEM768 today; ML-KEM-1024 groups where CNSA 2.0 applies) on every TLS connection that carries prompts, outputs, model weights or credentials.",
        sp800_53: &["SC-8", "SC-8(1)", "SC-12"],
        csf: &["PR.DS"],
        ai_rmf: E,
        owasp_llm: E,
        owasp_asi: E,
        atlas: E,
        etsi: &["P6"],
        other: &["NIST IR 8547", "RFC 8446"],
        checks: &["SAIT-UND-01", "SAIT-UND-05", "SAIT-SITE-UND-02"],
    },
    Control {
        id: "SAI-U-03",
        layer: Layer::Underlay,
        title: "Post-quantum SSH",
        statement: "Prefer mlkem768x25519-sha256, or an ML-KEM-1024 hybrid where available, for SSH key exchange, and remove finite-field and SHA-1 key exchange.",
        sp800_53: &["SC-8(1)", "SC-13", "AC-17(2)"],
        csf: &["PR.DS"],
        ai_rmf: E,
        owasp_llm: E,
        owasp_asi: E,
        atlas: E,
        etsi: E,
        other: &["OpenSSH 10.0 release notes"],
        checks: &["SAIT-UND-02"],
    },
    Control {
        id: "SAI-U-04",
        layer: Layer::Underlay,
        title: "Validated cryptographic modules",
        statement: "Use FIPS 140-3 validated modules, operated in their approved mode, wherever regulation requires it, and record each module's certificate.",
        sp800_53: &["SC-13"],
        csf: &["PR.DS"],
        ai_rmf: E,
        owasp_llm: E,
        owasp_asi: E,
        atlas: E,
        etsi: E,
        other: &["FIPS 140-3", "CMVP"],
        checks: &["SAIT-UND-03"],
    },
    Control {
        id: "SAI-U-05",
        layer: Layer::Underlay,
        title: "Cryptographic inventory and agility",
        statement: "Maintain a cryptographic bill of materials of algorithms, key sizes, libraries and certificates, and design systems so that an algorithm can be replaced without redesign.",
        sp800_53: &["CM-8", "SC-12", "SC-13"],
        csf: &["ID.AM"],
        ai_rmf: E,
        owasp_llm: E,
        owasp_asi: E,
        atlas: E,
        etsi: &["P5"],
        other: &["NIST IR 8547", "OMB M-26-15", "CycloneDX 1.7 CBOM"],
        checks: E,
    },
    Control {
        id: "SAI-U-06",
        layer: Layer::Underlay,
        title: "Key management",
        statement: "Generate, store and use long-term keys in hardware (Secure Enclave, TPM, HSM or security key), rotate them on schedule, and escrow recovery material under dual control.",
        sp800_53: &["SC-12", "SC-12(1)", "SC-17"],
        csf: &["PR.DS", "PR.AA"],
        ai_rmf: E,
        owasp_llm: E,
        owasp_asi: E,
        atlas: E,
        etsi: &["P6"],
        other: &["NIST SP 800-57 Part 1 Rev. 5"],
        checks: E,
    },
    Control {
        id: "SAI-U-07",
        layer: Layer::Underlay,
        title: "Integrity and provenance of artefacts",
        statement: "Hash every released artefact with SHA-384 or stronger, sign it, attest its build provenance, and verify all three before use.",
        sp800_53: &["SI-7", "SI-7(6)", "SR-4(3)"],
        csf: &["GV.SC", "PR.DS"],
        ai_rmf: E,
        owasp_llm: &["LLM04:2026"],
        owasp_asi: &["ASI04"],
        atlas: &["AML.T0010"],
        etsi: &["P7"],
        other: &["SLSA", "Sigstore"],
        checks: E,
    },
    Control {
        id: "SAI-U-08",
        layer: Layer::Underlay,
        title: "Privacy-preserving mathematics",
        statement: "Apply differential privacy, aggregation or secure computation when training or evaluating on personal data, and document the privacy budget and its rationale.",
        sp800_53: &["PT-2", "PT-3"],
        csf: &["PR.DS"],
        ai_rmf: &["MEASURE"],
        owasp_llm: &["LLM02:2026"],
        owasp_asi: E,
        atlas: E,
        etsi: &["P8"],
        other: &["NIST SP 800-226"],
        checks: E,
    },
    Control {
        id: "SAI-U-09",
        layer: Layer::Underlay,
        title: "Randomness",
        statement: "Draw every key, nonce and token from the operating system's or the validated module's deterministic random bit generator, never from a general-purpose generator.",
        sp800_53: &["SC-13"],
        csf: &["PR.DS"],
        ai_rmf: E,
        owasp_llm: E,
        owasp_asi: E,
        atlas: E,
        etsi: E,
        other: &["NIST SP 800-90A Rev. 1", "NIST SP 800-90B"],
        checks: E,
    },
    Control {
        id: "SAI-U-10",
        layer: Layer::Underlay,
        title: "TLS 1.3",
        statement: "Serve and call AI endpoints over TLS 1.3, keeping TLS 1.2 only where a documented dependency still needs it.",
        sp800_53: &["SC-8", "SC-8(1)", "SC-13"],
        csf: &["PR.DS"],
        ai_rmf: E,
        owasp_llm: E,
        owasp_asi: E,
        atlas: E,
        etsi: &["P6"],
        other: &["RFC 8446", "NIST SP 800-52 Rev. 2"],
        checks: &["SAIT-SITE-UND-01"],
    },
    Control {
        id: "SAI-U-11",
        layer: Layer::Underlay,
        title: "Post-quantum migration timeline",
        statement: "Plan the migration against the published dates: CNSA 2.0 for new national security system acquisitions from 1 January 2027, and deprecation of quantum-vulnerable public-key algorithms after 2030 with disallowance after 2035 (NIST IR 8547).",
        sp800_53: &["PM-9", "SA-8"],
        csf: &["GV.RM", "ID.IM"],
        ai_rmf: &["GOVERN"],
        owasp_llm: E,
        owasp_asi: E,
        atlas: E,
        etsi: E,
        other: &["CNSSP 15", "NIST IR 8547", "NSM-10"],
        checks: E,
    },
];

/// Find a control by identifier.
#[must_use]
pub fn find(id: &str) -> Option<&'static Control> {
    CONTROLS.iter().find(|c| c.id.eq_ignore_ascii_case(id))
}

fn control_json(c: &Control) -> Value {
    obj([
        ("id", Value::str(c.id)),
        ("layer", Value::str(c.layer.as_str())),
        ("locale", Value::str(c.layer.locale())),
        ("title", Value::str(c.title)),
        ("statement", Value::str(c.statement)),
        (
            "mappings",
            obj([
                ("nist_sp_800_53r5", Value::strs(c.sp800_53.iter().copied())),
                ("nist_csf_2_0", Value::strs(c.csf.iter().copied())),
                ("nist_ai_rmf_1_0", Value::strs(c.ai_rmf.iter().copied())),
                ("owasp_llm_2026", Value::strs(c.owasp_llm.iter().copied())),
                (
                    "owasp_agentic_2026",
                    Value::strs(c.owasp_asi.iter().copied()),
                ),
                ("mitre_atlas", Value::strs(c.atlas.iter().copied())),
                ("etsi_en_304_223", Value::strs(c.etsi.iter().copied())),
                ("other", Value::strs(c.other.iter().copied())),
            ]),
        ),
        ("checks", Value::strs(c.checks.iter().copied())),
    ])
}

/// The catalogue as JSON (`controls/catalogue.json`).
#[must_use]
pub fn to_json() -> String {
    obj([
        ("name", Value::str("Secure AI Theory control catalogue")),
        ("version", Value::str(VERSION)),
        (
            "note",
            Value::str("Mappings are design targets, not certifications. Generated by `sait controls --json`; do not edit by hand."),
        ),
        ("controls", Value::Arr(CONTROLS.iter().map(control_json).collect())),
    ])
    .to_pretty()
}

fn oscal_props(c: &Control) -> Vec<Value> {
    let mut props = vec![
        obj([("name", Value::str("label")), ("value", Value::str(c.id))]),
        obj([
            ("name", Value::str("layer")),
            (
                "ns",
                Value::str("https://github.com/RobS96/secure-ai-theory/ns/oscal"),
            ),
            ("value", Value::str(c.layer.as_str())),
        ]),
    ];
    let sets: [(&str, &[&str]); 8] = [
        ("nist-sp-800-53r5", c.sp800_53),
        ("nist-csf-2.0", c.csf),
        ("nist-ai-rmf-1.0", c.ai_rmf),
        ("owasp-llm-2026", c.owasp_llm),
        ("owasp-agentic-2026", c.owasp_asi),
        ("mitre-atlas", c.atlas),
        ("etsi-en-304-223", c.etsi),
        ("sait-check", c.checks),
    ];
    for (name, values) in sets {
        for v in values {
            props.push(obj([
                ("name", Value::str(name)),
                (
                    "ns",
                    Value::str("https://github.com/RobS96/secure-ai-theory/ns/oscal"),
                ),
                ("value", Value::str(*v)),
            ]));
        }
    }
    props
}

/// The catalogue as an OSCAL 1.1.3 catalog (`controls/oscal-catalog.json`).
#[must_use]
pub fn to_oscal() -> String {
    let groups = Layer::ALL
        .iter()
        .map(|layer| {
            let controls = CONTROLS
                .iter()
                .filter(|c| c.layer == *layer)
                .map(|c| {
                    let id = c.id.to_ascii_lowercase();
                    obj([
                        ("id", Value::str(id.clone())),
                        ("title", Value::str(c.title)),
                        ("props", Value::Arr(oscal_props(c))),
                        (
                            "parts",
                            Value::Arr(vec![obj([
                                ("id", Value::str(format!("{id}_smt"))),
                                ("name", Value::str("statement")),
                                ("prose", Value::str(c.statement)),
                            ])]),
                        ),
                    ])
                })
                .collect();
            obj([
                ("id", Value::str(layer.as_str())),
                ("title", Value::str(layer.title())),
                ("controls", Value::Arr(controls)),
            ])
        })
        .collect();
    obj([(
        "catalog",
        obj([
            ("uuid", Value::str(OSCAL_UUID)),
            (
                "metadata",
                obj([
                    ("title", Value::str("Secure AI Theory control catalogue")),
                    (
                        "last-modified",
                        Value::str(format!("{}T00:00:00Z", VERSION.replace('.', "-"))),
                    ),
                    ("version", Value::str(VERSION)),
                    ("oscal-version", Value::str(OSCAL_VERSION)),
                ]),
            ),
            ("groups", Value::Arr(groups)),
        ]),
    )])
    .to_pretty()
}

fn cell(items: &[&str]) -> String {
    if items.is_empty() {
        "—".to_owned()
    } else {
        items.join(", ")
    }
}

/// The crosswalk as Markdown (`docs/compliance/crosswalk.md`).
#[must_use]
pub fn to_markdown() -> String {
    let mut s = String::new();
    s.push_str("<!-- locale: mixed -->\n<!-- locale-lint: off -->\n");
    s.push_str(
        "<!-- Generated by `sait controls --markdown`; edit src/catalogue.rs instead. -->\n\n",
    );
    s.push_str("# Control crosswalk\n\n");
    s.push_str(&format!(
        "Catalogue version {VERSION}: {} controls. Every mapping is a design target, not a certification. Each statement is written in its layer's English variant (core: en-US, overlay: en-GB-oxendict, underlay: en-GB).\n\n",
        CONTROLS.len()
    ));
    s.push_str(&format!("Columns: NIST SP 800-53 Rev. 5 (Release 5.2.0) · NIST CSF 2.0 · NIST AI RMF 1.0 · OWASP Top 10 for LLM Applications 2026 · OWASP Top 10 for Agentic Applications 2026 · MITRE ATLAS (release {ATLAS_RELEASE}) · ETSI EN 304 223 V2.1.1 principles · automated `sait` checks.\n"));
    for layer in Layer::ALL {
        s.push_str(&format!("\n## {} ({})\n\n", layer.title(), layer.locale()));
        s.push_str("| ID | Control | 800-53 | CSF 2.0 | AI RMF | OWASP LLM | OWASP ASI | ATLAS | ETSI | Checks |\n");
        s.push_str("|---|---|---|---|---|---|---|---|---|---|\n");
        for c in CONTROLS.iter().filter(|c| c.layer == layer) {
            s.push_str(&format!(
                "| {} | **{}** — {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
                c.id,
                c.title,
                c.statement,
                cell(c.sp800_53),
                cell(c.csf),
                cell(c.ai_rmf),
                cell(c.owasp_llm),
                cell(c.owasp_asi),
                cell(c.atlas),
                cell(c.etsi),
                cell(c.checks),
            ));
        }
    }
    s.push_str("\n## Other references\n\n");
    for c in CONTROLS.iter().filter(|c| !c.other.is_empty()) {
        s.push_str(&format!("- **{}**: {}\n", c.id, c.other.join("; ")));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::CHECKS;
    use crate::site::SITE_CHECKS;

    #[test]
    fn identifiers_are_unique_and_match_their_layer() {
        let mut ids: Vec<_> = CONTROLS.iter().map(|c| c.id).collect();
        ids.sort_unstable();
        let n = ids.len();
        ids.dedup();
        assert_eq!(n, ids.len());
        for c in CONTROLS {
            let p = match c.layer {
                Layer::Core => "SAI-C-",
                Layer::Overlay => "SAI-O-",
                Layer::Underlay => "SAI-U-",
            };
            assert!(c.id.starts_with(p), "{}", c.id);
            assert!(!c.statement.is_empty());
        }
    }

    #[test]
    fn checks_and_controls_point_at_each_other() {
        // Every host and site check, with the controls it gives evidence for.
        let checks: Vec<(&str, &[&str])> = CHECKS
            .iter()
            .map(|c| (c.id, c.controls))
            .chain(SITE_CHECKS.iter().map(|c| (c.id, c.controls)))
            .collect();
        for c in CONTROLS {
            for chk in c.checks {
                let Some((_, controls)) = checks.iter().find(|(id, _)| id == chk) else {
                    panic!("{} names unknown check {chk}", c.id);
                };
                assert!(
                    controls.contains(&c.id),
                    "{} lists {chk}, which gives no evidence for it",
                    c.id
                );
            }
        }
        for (id, controls) in &checks {
            for ctl in *controls {
                let Some(c) = find(ctl) else {
                    panic!("{id} names unknown control {ctl}");
                };
                assert!(c.checks.contains(id), "{ctl} does not list {id}");
            }
        }
    }

    #[test]
    fn framework_identifiers_are_well_formed() {
        let known_asi = [
            "ASI01", "ASI02", "ASI03", "ASI04", "ASI05", "ASI06", "ASI07", "ASI08", "ASI09",
            "ASI10",
        ];
        let known_csf_functions = ["GV.", "ID.", "PR.", "DE.", "RS.", "RC."];
        let known_rmf = ["GOVERN", "MAP", "MEASURE", "MANAGE"];
        for c in CONTROLS {
            for l in c.owasp_llm {
                assert!(l.starts_with("LLM") && l.ends_with(":2026"), "{l}");
            }
            for a in c.owasp_asi {
                assert!(known_asi.contains(a), "{a}");
            }
            for f in c.csf {
                assert!(known_csf_functions.iter().any(|p| f.starts_with(p)), "{f}");
            }
            for r in c.ai_rmf {
                assert!(known_rmf.contains(r), "{r}");
            }
            for t in c.atlas {
                assert!(t.starts_with("AML.T"), "{t}");
            }
            for e in c.etsi {
                let n: u32 = e.trim_start_matches('P').parse().unwrap_or(0);
                assert!((1..=13).contains(&n), "{e}");
            }
        }
    }

    /// ATLAS renumbers techniques between releases (2026.10 moved "Extract
    /// LLM System Prompt", AML.T0056, to AML.T0085.003), so a cited ID can
    /// silently stop existing. Every ID cited must be on this list, and an ID
    /// joins it only after it has been looked up in the release named by
    /// `ATLAS_RELEASE` (its `ATLAS-<release>.yaml`).
    #[test]
    fn atlas_techniques_exist_in_the_named_release() {
        let checked = [
            ("AML.T0010", "Supply Chain Compromise"),
            ("AML.T0020", "Training Data Poisoning"),
            ("AML.T0025", "Exfiltration via Cyber Means"),
            ("AML.T0029", "Denial of AI Service"),
            ("AML.T0034", "Cost Harvesting"),
            ("AML.T0040", "AI Model Inference API Access"),
            ("AML.T0051", "LLM Prompt Injection"),
            ("AML.T0054", "LLM Jailbreak"),
            ("AML.T0068", "LLM Prompt Obfuscation"),
            ("AML.T0070", "RAG Poisoning"),
            ("AML.T0072", "Cyber Communication Channel"),
            ("AML.T0080.000", "AI Agent Context Poisoning: Memory"),
            ("AML.T0083", "Credentials from AI Agent Configuration"),
            (
                "AML.T0085.003",
                "Data from AI Services: System Instructions",
            ),
            ("AML.T0086", "Exfiltration via AI Agent Tool Invocation"),
            ("AML.T0108", "AI Agent"),
            ("AML.T0110", "AI Agent Tool Poisoning"),
            ("AML.T0154", "Tamper with AI Agent Monitoring"),
            ("AML.T0155", "Exploitation for Defense Impairment"),
            ("AML.T0157", "AI Agent Activation"),
        ];
        assert_eq!(ATLAS_RELEASE, "2026.12", "re-check every ID below first");
        let mut cited = std::collections::BTreeSet::new();
        for c in CONTROLS {
            for t in c.atlas {
                assert!(
                    checked.iter().any(|(id, _)| id == t),
                    "{}: {t} is not on the list checked against ATLAS {ATLAS_RELEASE}",
                    c.id
                );
                cited.insert(*t);
            }
        }
        for (id, name) in checked {
            assert!(
                cited.contains(id),
                "{id} ({name}) is checked but no longer cited"
            );
        }
    }

    #[test]
    fn oscal_last_modified_follows_the_version() {
        let date = VERSION.replace('.', "-");
        assert!(
            to_oscal().contains(&format!("\"last-modified\": \"{date}T00:00:00Z\"")),
            "OSCAL last-modified must be the catalogue version's date, {date}"
        );
    }

    #[test]
    fn generated_files_are_current() {
        // Run `sait controls --json|--oscal|--markdown` (see CONTRIBUTING.md)
        // after editing the catalogue.
        assert_eq!(include_str!("../controls/catalogue.json"), to_json());
        assert_eq!(include_str!("../controls/oscal-catalog.json"), to_oscal());
        assert_eq!(
            include_str!("../docs/compliance/crosswalk.md"),
            to_markdown()
        );
    }
}
