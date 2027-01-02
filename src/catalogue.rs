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

/// Why a control holds, argued the way its layer reasons
/// ([`Layer::reasoning`]). [`crate::model::Reasoning::labels`] names the first
/// three parts for the reader.
#[derive(Debug)]
pub struct Argument {
    /// What the argument starts from: premises, observations or signs.
    pub grounds: &'static [&'static str],
    /// What follows, is likely, or explains the signs best.
    pub conclusion: &'static str,
    /// What would defeat it: a false premise, new evidence, or another
    /// explanation.
    pub defeater: &'static str,
    /// Where the grounds can be looked up: title and address.
    pub sources: &'static [(&'static str, &'static str)],
}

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
    /// Why it holds, in the layer's English variant and way of reasoning.
    pub argument: Argument,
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
pub const VERSION: &str = "2027.01.02";
/// The MITRE ATLAS data release the `atlas` mappings were checked against
/// (<https://github.com/mitre-atlas/atlas-data/releases>).
pub const ATLAS_RELEASE: &str = "2026.12";
/// Fixed OSCAL catalogue UUID.
pub const OSCAL_UUID: &str = "6f1d7c1e-5a0b-4c3e-9b8e-2d6a7f4c9a11";
/// OSCAL version the export follows.
pub const OSCAL_VERSION: &str = "1.1.3";
/// Namespace of the properties and parts that OSCAL has no name for.
const OSCAL_NS: &str = "https://github.com/RobS96/secure-ai-theory/ns/oscal";

const E: &[&str] = &[];

/// Every control, by layer.
pub static CONTROLS: &[Control] = &[
    // ----------------------------------------------------------- core (en-US)
    Control {
        id: "SAI-C-01",
        layer: Layer::Core,
        title: "AI system and AI-BOM inventory",
        statement: "Maintain an inventory of every AI system, model, dataset, agent, tool and MCP server in use, with owner, version, source and digest, exported as a CycloneDX machine-learning bill of materials.",
        argument: Argument {
            grounds: &[
                "Network logs show calls to a model provider.",
                "No inventory entry names that provider for the machine that called it.",
            ],
            conclusion: "Someone uses an AI system that nobody has recorded.",
            defeater: "A recorded product calls the provider on its own, or the entry exists under another name.",
            sources: &[],
        },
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
        argument: Argument {
            grounds: &[
                "The system now reads new data or acts with less approval than before.",
                "Its risk assessment is older than that change.",
            ],
            conclusion: "The recorded category describes an earlier system, not the one that is running.",
            defeater: "The assessment foresaw the change and says so.",
            sources: &[],
        },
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
        argument: Argument {
            grounds: &[
                "The operating system reports that disk encryption is on.",
                "The organization holds the recovery key.",
            ],
            conclusion: "Someone who takes the device gets no readable data from it.",
            defeater: "Encryption has not finished, the device was taken while unlocked, or the same data sits unencrypted on a backup or an external drive.",
            sources: &[],
        },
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
        argument: Argument {
            grounds: &[
                "The firewall reports that it is on.",
                "A connection attempt from another machine gets no answer.",
            ],
            conclusion: "The host refuses connections that nobody asked for.",
            defeater: "Another device on the path dropped the attempt, or an exception opens the one port that matters.",
            sources: &[],
        },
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
        argument: Argument {
            grounds: &[
                "Automatic updates are on.",
                "The installed version is the newest one the vendor offers this machine.",
            ],
            conclusion: "Published fixes reach this machine without anyone acting.",
            defeater: "The vendor has stopped supporting the machine, so its newest version is an old one, or the agents and model runtimes update by another route.",
            sources: &[],
        },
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
        argument: Argument {
            grounds: &[
                "Secure boot and the system's integrity protection report that they are on.",
                "No setting or profile turns code-signing checks off.",
            ],
            conclusion: "The platform under the agents is the one the vendor shipped.",
            defeater: "The system is already compromised and reports what an attacker wants. Compare it with a measurement taken from outside, such as a hardware-backed attestation.",
            sources: &[],
        },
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
        argument: Argument {
            grounds: &[
                "A search of environment variables, source code, prompts and logs finds no provider key.",
                "The provider's usage records show calls from known systems only.",
            ],
            conclusion: "The keys are only where they belong.",
            defeater: "The search left places out, or a stolen key has not been used yet.",
            sources: &[],
        },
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
        argument: Argument {
            grounds: &[
                "An agent's configuration changed.",
                "No reviewed change matches the edit.",
            ],
            conclusion: "Someone edited the configuration outside the review, or the agent did it itself.",
            defeater: "An update of the agent rewrote its own file, or the review record is late.",
            sources: &[],
        },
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
        argument: Argument {
            grounds: &[
                "The log shows an irreversible action.",
                "No approval by a person comes before it.",
            ],
            conclusion: "The agent can act without the approval it is supposed to need.",
            defeater: "A person took the action, or the approval was given but not logged.",
            sources: &[],
        },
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
        argument: Argument {
            grounds: &[
                "The activity log has a gap.",
                "The machine ran normally in that time.",
            ],
            conclusion: "Logging stopped, or someone removed entries.",
            defeater: "The agent was idle, or the entries are still on their way to the log store.",
            sources: &[],
        },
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
        argument: Argument {
            grounds: &[
                "An agent made a tool call that its task did not need.",
                "Shortly before, it read content from outside.",
            ],
            conclusion: "The content carried instructions, and the agent followed them.",
            defeater: "The model made an ordinary mistake, or the user asked for the call earlier in the conversation.",
            sources: &[],
        },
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
        argument: Argument {
            grounds: &[
                "The digest of a model or tool differs from the pinned one.",
                "Nobody approved an update.",
            ],
            conclusion: "The file was replaced after it was vetted.",
            defeater: "The publisher released it again under the same version, or the download is incomplete.",
            sources: &[],
        },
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
        argument: Argument {
            grounds: &[
                "Nobody can say who answers for a decision the AI system made.",
                "The policy is past its review date.",
            ],
            conclusion: "The system runs without an accountable owner.",
            defeater: "The owner changed recently, and the record has not caught up.",
            sources: &[],
        },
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
        argument: Argument {
            grounds: &[
                "The inventory lists the system as retired.",
                "Its key or service account still works.",
            ],
            conclusion: "The retirement removed the system but not its access.",
            defeater: "Another system shares the key, which is a finding of its own.",
            sources: &[],
        },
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
        argument: Argument {
            grounds: &[
                "Commands injected into Microsoft 365 Copilot could make it disclose information over a network (CVE-2025-32711).",
                "Researchers steered real assistants with text placed in the pages that those assistants retrieved (arXiv:2302.12173).",
                "Adaptive attacks got past 12 published defences, most of them more than 90% of the time (arXiv:2510.09023).",
            ],
            conclusion: "Any channel that an attacker can write to is likely to carry instructions sooner or later, and a filter alone is unlikely to stop them.",
            defeater: "A model keeps instructions and data apart under attacks that adapt to it, not only against a fixed set of prompts.",
            sources: &[
                (
                    "CVE-2025-32711",
                    "https://nvd.nist.gov/vuln/detail/CVE-2025-32711",
                ),
                (
                    "Greshake et al., Indirect Prompt Injection (arXiv:2302.12173)",
                    "https://arxiv.org/abs/2302.12173",
                ),
                (
                    "Nasr et al., The Attacker Moves Second (arXiv:2510.09023)",
                    "https://arxiv.org/abs/2510.09023",
                ),
            ],
        },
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
        argument: Argument {
            grounds: &[
                "Text written in Unicode tag characters is invisible on most screens, and language models still read it (Rehberger, January 2024).",
                "Bidirectional controls made source code read differently from the way it compiles (CVE-2021-42574).",
            ],
            conclusion: "A prompt rarely needs characters that nobody can see, and attackers tend to find new ones to hide text in.",
            defeater: "A script or an emoji that readers use needs a character that the filter removes, or a new range of invisible characters turns up.",
            sources: &[
                (
                    "Embrace The Red, 14 January 2024",
                    "https://embracethered.com/blog/posts/2024/hiding-and-finding-text-with-unicode-tags/",
                ),
                (
                    "CVE-2021-42574",
                    "https://nvd.nist.gov/vuln/detail/CVE-2021-42574",
                ),
            ],
        },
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
        argument: Argument {
            grounds: &[
                "LangChain ran Python code that a prompt injection had supplied (CVE-2023-29374).",
                "Vanna ran an attacker's Python code in place of the chart it had asked the model for (CVE-2024-5565).",
            ],
            conclusion: "Where model output reaches an interpreter unchecked, whoever can influence the prompt can probably run code there.",
            defeater: "The receiving system accepts only data in a fixed schema and has no way to run it.",
            sources: &[
                (
                    "CVE-2023-29374",
                    "https://nvd.nist.gov/vuln/detail/CVE-2023-29374",
                ),
                (
                    "CVE-2024-5565",
                    "https://nvd.nist.gov/vuln/detail/CVE-2024-5565",
                ),
            ],
        },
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
        argument: Argument {
            grounds: &[
                "Command injection in GitHub Copilot and Visual Studio let an attacker run code on the developer's machine (CVE-2025-53773).",
                "A list of 'safe' commands in Claude Code was broad enough to read a file and send it out without asking (CVE-2025-55284).",
            ],
            conclusion: "The harm that an injection does usually depends on what the agent may do, so each tool that is taken away is likely to take a kind of harm with it.",
            defeater: "An attack does its harm through a tool that the task really needs. Then that tool needs a limit of its own.",
            sources: &[
                (
                    "CVE-2025-53773",
                    "https://nvd.nist.gov/vuln/detail/CVE-2025-53773",
                ),
                (
                    "CVE-2025-55284",
                    "https://nvd.nist.gov/vuln/detail/CVE-2025-55284",
                ),
            ],
        },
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
        argument: Argument {
            grounds: &[
                "Attackers ran language models on stolen cloud credentials, at a cost to the victim estimated at up to $46,000 a day (Sysdig, May 2024).",
                "MITRE ATLAS lists cost harvesting and denial of AI service as techniques (AML.T0034, AML.T0029).",
            ],
            conclusion: "An endpoint without limits is likely to be used at its owner's expense until the bill or an outage reveals it.",
            defeater: "Normal use changes: a limit that blocks real work, or that nothing ever reaches, needs a new value.",
            sources: &[
                (
                    "Sysdig, 6 May 2024",
                    "https://www.sysdig.com/blog/llmjacking-stolen-cloud-credentials-used-in-new-ai-attack",
                ),
                (
                    "MITRE ATLAS data",
                    "https://github.com/mitre-atlas/atlas-data/releases",
                ),
            ],
        },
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
        argument: Argument {
            grounds: &[
                "By one provider's account, an AI crawler posed as an ordinary browser and changed networks after sites had blocked it (Cloudflare, August 2025).",
                "The user-agent string is whatever the visitor chooses to send (RFC 9110).",
            ],
            conclusion: "Hostile automation will usually claim to be something welcome, so a signed identity is likely to tell more than a name.",
            defeater: "Most welcome bots sign their requests, or challenges start to turn people away.",
            sources: &[
                (
                    "Cloudflare, 4 August 2025",
                    "https://blog.cloudflare.com/perplexity-is-using-stealth-undeclared-crawlers-to-evade-website-no-crawl-directives/",
                ),
                (
                    "RFC 9110, section 10.1.5",
                    "https://www.rfc-editor.org/rfc/rfc9110#section-10.1.5",
                ),
            ],
        },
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
        argument: Argument {
            grounds: &[
                "The robots.txt standard says that its rules are not a form of access authorization (RFC 9309).",
                "By one provider's account, an AI crawler ignored robots.txt files or did not fetch them (Cloudflare, August 2025).",
            ],
            conclusion: "A published preference is likely to guide the crawlers that read it and unlikely to stop the others.",
            defeater: "A law, a contract or a scheme of signed bots makes the preference binding, or the server's logs show who ignores it.",
            sources: &[
                ("RFC 9309", "https://www.rfc-editor.org/rfc/rfc9309"),
                (
                    "Cloudflare, 4 August 2025",
                    "https://blog.cloudflare.com/perplexity-is-using-stealth-undeclared-crawlers-to-evade-website-no-crawl-directives/",
                ),
            ],
        },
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
        argument: Argument {
            grounds: &[
                "Researchers who find a flaw often lack a channel to report it, so it may go unreported (RFC 9116).",
                "HSTS protects only a site that declares it; without that, a browser can still accept a plain connection (RFC 6797).",
            ],
            conclusion: "A front end without a contact and without these headers is likely to learn of its flaws late and to be easier to exploit.",
            defeater: "Browsers apply a protection to every site by default, or a header is withdrawn from the standards.",
            sources: &[
                ("RFC 9116", "https://www.rfc-editor.org/rfc/rfc9116"),
                ("RFC 6797", "https://www.rfc-editor.org/rfc/rfc6797"),
            ],
        },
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
        argument: Argument {
            grounds: &[
                "Five planted texts for each question steered the answers in up to 90% of attempts, in a collection of millions (arXiv:2402.07867).",
                "Instructions planted in ChatGPT's memory went on sending data out in later conversations (Rehberger, September 2024).",
            ],
            conclusion: "A small amount of planted content is often enough, and it tends to outlast the session that planted it.",
            defeater: "Retrieval weighs where an entry came from, and testing shows that planted entries no longer win.",
            sources: &[
                (
                    "Zou et al., PoisonedRAG (arXiv:2402.07867)",
                    "https://arxiv.org/abs/2402.07867",
                ),
                (
                    "Embrace The Red, 20 September 2024",
                    "https://embracethered.com/blog/posts/2024/chatgpt-macos-app-persistent-data-exfiltration/",
                ),
            ],
        },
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
        argument: Argument {
            grounds: &[
                "MCP Inspector ran commands for unauthenticated callers, because its client and its proxy did not authenticate each other (CVE-2025-49596).",
                "Connecting mcp-remote to an untrusted MCP server could let that server run commands on the client (CVE-2025-6514).",
            ],
            conclusion: "Agent tools often trust whoever calls or answers, so a peer that nobody authenticated is likely to be able to give them orders.",
            defeater: "The protocol requires authentication, and the implementations in use enforce it.",
            sources: &[
                (
                    "CVE-2025-49596",
                    "https://nvd.nist.gov/vuln/detail/CVE-2025-49596",
                ),
                (
                    "CVE-2025-6514",
                    "https://nvd.nist.gov/vuln/detail/CVE-2025-6514",
                ),
            ],
        },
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
        argument: Argument {
            grounds: &[
                "Simple text attacks revealed system prompts with high probability across 11 models (arXiv:2307.06865).",
                "MITRE ATLAS lists the extraction of system instructions as a technique (AML.T0085.003).",
            ],
            conclusion: "Whatever is in a model's context is likely to reach a user who keeps asking.",
            defeater: "A model keeps its context to itself under attacks that adapt to it. Keep secrets out even then: being wrong once is enough.",
            sources: &[
                (
                    "Zhang et al., Effective Prompt Extraction (arXiv:2307.06865)",
                    "https://arxiv.org/abs/2307.06865",
                ),
                (
                    "MITRE ATLAS data",
                    "https://github.com/mitre-atlas/atlas-data/releases",
                ),
            ],
        },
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
        argument: Argument {
            grounds: &[
                "A search in 2025 found 1,139 Ollama servers open to the internet, and 214 of them answered with a live model (Cisco, September 2025).",
                "Ollama before 0.1.34 did not check the digest that it turned into a file path (CVE-2024-37032).",
            ],
            conclusion: "A model server that listens on the network will probably be found, and its flaws are then likely to be within a stranger's reach.",
            defeater: "The server requires authentication by default, and the version in use has been tested with it.",
            sources: &[
                (
                    "Cisco, 1 September 2025",
                    "https://blogs.cisco.com/security/detecting-exposed-llm-servers-shodan-case-study-on-ollama",
                ),
                (
                    "CVE-2024-37032",
                    "https://nvd.nist.gov/vuln/detail/CVE-2024-37032",
                ),
            ],
        },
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
        argument: Argument {
            grounds: &[
                "In a NIST exercise, new attacks raised the success rate against an agent from 11% to 81% (NIST, January 2025).",
                "In the same exercise, trying each attack 25 times raised the average success rate from 57% to 80% (NIST, January 2025).",
            ],
            conclusion: "A system that passed a fixed set of tests is likely to fail against an attacker who adapts, so one clean result rarely says much.",
            defeater: "A new attack is published or the system changes. The set of tests goes out of date as well.",
            sources: &[
                (
                    "NIST, 17 January 2025",
                    "https://www.nist.gov/news-events/news/2025/01/technical-blog-strengthening-ai-agent-hijacking-evaluations",
                ),
                (
                    "Nasr et al., The Attacker Moves Second (arXiv:2510.09023)",
                    "https://arxiv.org/abs/2510.09023",
                ),
            ],
        },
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
        argument: Argument {
            grounds: &[
                "Claude Code could be made to read a file and send its contents over the network without asking (CVE-2025-55284).",
                "Microsoft 365 Copilot could be made to disclose information over a network (CVE-2025-32711).",
            ],
            conclusion: "Most attacks that steal data through an agent need a connection out, so closing it is likely to stop attacks that nobody has seen yet.",
            defeater: "Data leaves through a host on the allowed list, or through the model's own API.",
            sources: &[
                (
                    "CVE-2025-55284",
                    "https://nvd.nist.gov/vuln/detail/CVE-2025-55284",
                ),
                (
                    "CVE-2025-32711",
                    "https://nvd.nist.gov/vuln/detail/CVE-2025-32711",
                ),
            ],
        },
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
        argument: Argument {
            grounds: &[
                "The lattice problems behind ML-KEM-1024 and ML-DSA-87 are hard at those parameters. This is presumed, not proved (FIPS 203, FIPS 204).",
                "No attack on AES-256, SHA-384 or SHA-512 does usefully better than a quantum search of every possibility.",
                "The implementation computes the published algorithms and leaks nothing about its keys.",
            ],
            conclusion: "An attacker with a quantum computer can neither read the traffic nor forge a signature.",
            defeater: "Any one premise is false. Watch the first: a fast algorithm for lattices would end it for everyone at once.",
            sources: &[
                ("FIPS 203", "https://csrc.nist.gov/pubs/fips/203/final"),
                ("FIPS 204", "https://csrc.nist.gov/pubs/fips/204/final"),
            ],
        },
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
        argument: Argument {
            grounds: &[
                "The session's keys are derived from two shared secrets, one classical and one from ML-KEM.",
                "Without both secrets, nobody can compute those keys.",
                "At least one of the two key exchanges withstands the attacker.",
            ],
            conclusion: "Traffic recorded today stays confidential, even if the other key exchange is broken later.",
            defeater: "The two ends agree a classical group alone, or both key exchanges are broken.",
            sources: &[
                ("RFC 10024", "https://www.rfc-editor.org/rfc/rfc10024"),
                ("FIPS 203", "https://csrc.nist.gov/pubs/fips/203/final"),
            ],
        },
        sp800_53: &["SC-8", "SC-8(1)", "SC-12"],
        csf: &["PR.DS"],
        ai_rmf: E,
        owasp_llm: E,
        owasp_asi: E,
        atlas: E,
        etsi: &["P6"],
        other: &["NIST IR 8547", "RFC 9846"],
        checks: &["SAIT-UND-01", "SAIT-UND-05", "SAIT-SITE-UND-02"],
    },
    Control {
        id: "SAI-U-03",
        layer: Layer::Underlay,
        title: "Post-quantum SSH",
        statement: "Prefer mlkem768x25519-sha256, or an ML-KEM-1024 hybrid where available, for SSH key exchange, and remove finite-field and SHA-1 key exchange.",
        argument: Argument {
            grounds: &[
                "Whoever recovers the keys of a recorded SSH session can read it.",
                "With mlkem768x25519-sha256, recovering them means breaking both X25519 and ML-KEM-768.",
                "A large quantum computer breaks X25519 and is presumed not to break ML-KEM-768 (FIPS 203).",
            ],
            conclusion: "A session recorded today cannot be read with a later quantum computer.",
            defeater: "Either end falls back to a classical key exchange, or ML-KEM-768 proves weak. The argument covers what the session carried, not the host and user keys, whose signatures are still classical.",
            sources: &[
                ("RFC 10042", "https://www.rfc-editor.org/rfc/rfc10042"),
                ("FIPS 203", "https://csrc.nist.gov/pubs/fips/203/final"),
            ],
        },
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
        argument: Argument {
            grounds: &[
                "A certificate states that a laboratory tested one version of a module, on named platforms, in its approved mode.",
                "This system runs that version, on such a platform, in that mode.",
            ],
            conclusion: "The cryptography in use is the cryptography that was tested.",
            defeater: "The version, the platform or the mode differs from the certificate. A test is also not a proof: a validated module can still have a flaw.",
            sources: &[("FIPS 140-3", "https://csrc.nist.gov/pubs/fips/140-3/final")],
        },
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
        argument: Argument {
            grounds: &[
                "An algorithm that nobody has listed is not replaced.",
                "An algorithm that is fixed in the design cannot be replaced without a redesign.",
            ],
            conclusion: "A migration that leaves nothing behind needs both a complete inventory and replaceable algorithms.",
            defeater: "The inventory has a gap, such as a vendor's device, an old archive or a choice fixed by a protocol.",
            sources: &[("NIST IR 8547", "https://csrc.nist.gov/pubs/ir/8547/final")],
        },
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
        argument: Argument {
            grounds: &[
                "A private key that the hardware generated and does not export has no copy outside it, apart from the escrow.",
                "Using the key requires the device.",
                "Rotation ends each key's use on a known date.",
            ],
            conclusion: "A thief who copies every file still lacks the key, and what one key can expose is bounded by its lifetime.",
            defeater: "The key was imported, the escrow is easier to open than the hardware, or the attacker uses the device where it stands: there the key does whatever it is asked.",
            sources: &[(
                "NIST SP 800-57 Part 1 Rev. 5",
                "https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final",
            )],
        },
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
        argument: Argument {
            grounds: &[
                "Nobody can find two files with the same SHA-384 digest.",
                "Only the holder of the signing key can make a signature that verifies.",
                "The reader has the right public key and checks the digest, the signature and the provenance.",
            ],
            conclusion: "A file that passes is, bit for bit, the file that the publisher's build produced.",
            defeater: "The signing key or the build was compromised: a malicious artefact then verifies just as well. The argument covers origin, not quality.",
            sources: &[
                (
                    "FIPS 180-4",
                    "https://csrc.nist.gov/pubs/fips/180-4/upd1/final",
                ),
                ("SLSA 1.2", "https://slsa.dev/spec/v1.2/"),
            ],
        },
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
        argument: Argument {
            grounds: &[
                "The mechanism meets the definition of differential privacy for the stated epsilon and delta.",
                "The budget counts every result released from the same data.",
            ],
            conclusion: "Whatever else an attacker knows, one person's record changes the probability of any result by at most a factor of e to the power of epsilon, apart from delta.",
            defeater: "The code does not match the proof (rounding errors in the noise are enough), a release was left out of the budget, or one person has many records.",
            sources: &[(
                "NIST SP 800-226",
                "https://csrc.nist.gov/pubs/sp/800/226/final",
            )],
        },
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
        argument: Argument {
            grounds: &[
                "The generator was seeded with enough entropy (SP 800-90B).",
                "Without its state, nobody can tell an approved generator's output from chance (SP 800-90A).",
                "The state does not leak.",
            ],
            conclusion: "Nobody can predict the next key, nonce or token better than by guessing.",
            defeater: "The generator runs before it is seeded, a virtual machine is copied together with its state, or a program calls its language's general-purpose generator instead.",
            sources: &[
                (
                    "NIST SP 800-90A Rev. 1",
                    "https://csrc.nist.gov/pubs/sp/800/90/a/r1/final",
                ),
                (
                    "NIST SP 800-90B",
                    "https://csrc.nist.gov/pubs/sp/800/90/b/final",
                ),
            ],
        },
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
        argument: Argument {
            grounds: &[
                "TLS 1.3 removed static RSA key exchange and every cipher without authenticated encryption (RFC 9846).",
                "Both ends authenticate the whole handshake, so a change on the way is detected.",
                "Both ends refuse older versions.",
            ],
            conclusion: "An attacker on the network cannot steer the connection to anything that TLS 1.3 removed.",
            defeater: "One end still accepts an older version, or a proxy on the way ends the connection and opens a weaker one.",
            sources: &[("RFC 9846", "https://www.rfc-editor.org/rfc/rfc9846")],
        },
        sp800_53: &["SC-8", "SC-8(1)", "SC-13"],
        csf: &["PR.DS"],
        ai_rmf: E,
        owasp_llm: E,
        owasp_asi: E,
        atlas: E,
        etsi: &["P6"],
        other: &["RFC 9846", "NIST SP 800-52 Rev. 2"],
        checks: &["SAIT-SITE-UND-01"],
    },
    Control {
        id: "SAI-U-11",
        layer: Layer::Underlay,
        title: "Post-quantum migration timeline",
        statement: "Plan the migration against the published dates: CNSA 2.0 for new national security system acquisitions from 1 January 2027, and deprecation of quantum-vulnerable public-key algorithms after 2030 with disallowance after 2035 (NIST IR 8547).",
        argument: Argument {
            grounds: &[
                "An attacker can store what is recorded today until a quantum computer exists.",
                "Data is exposed if the years it must stay secret and the years the migration takes add up to more than the years until then (Mosca, 2015).",
                "NIST disallows quantum-vulnerable public-key algorithms after 2035 (NIST IR 8547).",
            ],
            conclusion: "The migration has to start by the earlier of two dates: the computer's arrival minus the years of secrecy and of migration, or 2035 minus the years of migration.",
            defeater: "The arrival date is wrong, and nobody knows it: plan with a range. An earlier duty, such as CNSA 2.0, also moves the start forward.",
            sources: &[
                (
                    "Mosca, IACR ePrint 2015/1075",
                    "https://eprint.iacr.org/2015/1075",
                ),
                ("NIST IR 8547", "https://csrc.nist.gov/pubs/ir/8547/final"),
            ],
        },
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

fn argument_json(a: &Argument) -> Value {
    let sources = a
        .sources
        .iter()
        .map(|(title, url)| obj([("title", Value::str(*title)), ("url", Value::str(*url))]))
        .collect();
    obj([
        ("grounds", Value::strs(a.grounds.iter().copied())),
        ("conclusion", Value::str(a.conclusion)),
        ("defeater", Value::str(a.defeater)),
        ("sources", Value::Arr(sources)),
    ])
}

fn control_json(c: &Control) -> Value {
    obj([
        ("id", Value::str(c.id)),
        ("layer", Value::str(c.layer.as_str())),
        ("locale", Value::str(c.layer.locale())),
        ("title", Value::str(c.title)),
        ("statement", Value::str(c.statement)),
        ("reasoning", Value::str(c.layer.reasoning().as_str())),
        ("argument", argument_json(&c.argument)),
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
            ("ns", Value::str(OSCAL_NS)),
            ("value", Value::str(c.layer.as_str())),
        ]),
        obj([
            ("name", Value::str("reasoning")),
            ("ns", Value::str(OSCAL_NS)),
            ("value", Value::str(c.layer.reasoning().as_str())),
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
                ("ns", Value::str(OSCAL_NS)),
                ("value", Value::str(*v)),
            ]));
        }
    }
    props
}

/// The argument as an OSCAL part with a part for each step.
fn oscal_argument(c: &Control, id: &str) -> Value {
    let step = |suffix: String, name: &str, prose: &str| {
        obj([
            ("id", Value::str(format!("{id}_arg.{suffix}"))),
            ("name", Value::str(name)),
            ("ns", Value::str(OSCAL_NS)),
            ("prose", Value::str(prose)),
        ])
    };
    let a = &c.argument;
    let mut steps: Vec<Value> = (1..)
        .zip(a.grounds)
        .map(|(n, g)| step(format!("g{n}"), "ground", g))
        .collect();
    steps.push(step("c".to_owned(), "conclusion", a.conclusion));
    steps.push(step("d".to_owned(), "defeater", a.defeater));
    let part = [
        ("id", Value::str(format!("{id}_arg"))),
        ("name", Value::str("argument")),
        ("ns", Value::str(OSCAL_NS)),
        ("class", Value::str(c.layer.reasoning().as_str())),
        ("parts", Value::Arr(steps)),
    ];
    // OSCAL allows no empty arrays, so a part without sources has no links.
    if a.sources.is_empty() {
        return obj(part);
    }
    let links = a
        .sources
        .iter()
        .map(|(title, url)| {
            obj([
                ("href", Value::str(*url)),
                ("rel", Value::str("reference")),
                ("text", Value::str(*title)),
            ])
        })
        .collect();
    let [id, name, ns, class, parts] = part;
    obj([id, name, ns, class, parts, ("links", Value::Arr(links))])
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
                            Value::Arr(vec![
                                obj([
                                    ("id", Value::str(format!("{id}_smt"))),
                                    ("name", Value::str("statement")),
                                    ("prose", Value::str(c.statement)),
                                ]),
                                oscal_argument(c, &id),
                            ]),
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
        s.push_str(&format!(
            "\n## {} ({})\n\nWhy each control holds, argued {}ly: [arguments](../{layer}/arguments.md).\n\n",
            layer.title(),
            layer.locale(),
            layer.reasoning(),
        ));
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

/// Title and opening of a layer's argument page, in its English variant.
fn arguments_opening(layer: Layer) -> &'static str {
    match layer {
        Layer::Core => {
            "\
# Core: why each control holds

The core reasons **abductively**. It looks at one system, where the signs are few and
someone has to decide today, and asks which explanation fits those signs best. Each
control below names two signs to look for, the explanation they point to, and what else
could have caused them. Rule those out first. The answer stays provisional, and a named
person decides what to do about it.
"
        }
        Layer::Overlay => {
            "\
# Overlay: why each control holds

The overlay reasons **inductively**, from attacks that were observed to the ones to expect
next. A rule drawn from cases is never certain, so each conclusion says how strong it is.
Each control below names the cases and their sources, the generalization they support, and
the evidence that should change it.
"
        }
        Layer::Underlay => {
            "\
# Underlay: why each control holds

The underlay reasons **deductively**: if the premises are true, the conclusion must be
true as well. The certainty lies in that step, not in the premises. Each control below
names its premises, says which are presumed rather than proved, and says what makes the
argument fail.
"
        }
    }
}

/// One layer's arguments as Markdown (`docs/<layer>/arguments.md`).
#[must_use]
pub fn arguments_markdown(layer: Layer) -> String {
    let [grounds, conclusion, defeater] = layer.reasoning().labels();
    let mut s = format!(
        "<!-- locale: {} -->\n<!-- reasoning: {} -->\n<!-- Generated by `sait controls --arguments --layer {layer}`; edit src/catalogue.rs instead. -->\n\n{}",
        layer.locale(),
        layer.reasoning(),
        arguments_opening(layer),
    );
    for c in CONTROLS.iter().filter(|c| c.layer == layer) {
        let a = &c.argument;
        s.push_str(&format!(
            "\n## {} {}\n\n> {}\n\n**{grounds}:**\n\n",
            c.id, c.title, c.statement
        ));
        for g in a.grounds {
            s.push_str(&format!("- {g}\n"));
        }
        s.push_str(&format!(
            "\n**{conclusion}:** {}\n\n**{defeater}:** {}\n",
            a.conclusion, a.defeater
        ));
        if !a.sources.is_empty() {
            let links: Vec<String> = a
                .sources
                .iter()
                .map(|(title, url)| format!("[{title}]({url})"))
                .collect();
            s.push_str(&format!("\nSources: {}\n", links.join(" · ")));
        }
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

    /// The shape of an argument. `tools/reasoning_lint.py` checks the wording.
    #[test]
    fn every_control_is_argued() {
        for c in CONTROLS {
            let a = &c.argument;
            assert!(a.grounds.len() >= 2, "{}: one ground is no argument", c.id);
            for text in a.grounds.iter().chain([&a.conclusion, &a.defeater]) {
                assert!(text.ends_with('.'), "{}: {text}", c.id);
                // The app and OSCAL show these as plain text, not Markdown.
                assert!(!text.contains(['`', '*', '<']), "{}: {text}", c.id);
            }
            for (title, url) in a.sources {
                assert!(!title.is_empty() && url.starts_with("https://"), "{url}");
            }
            // Signs are looked for on the system itself; observations and
            // published premises have to be open to checking.
            if c.layer != Layer::Core {
                assert!(!a.sources.is_empty(), "{} names no source", c.id);
            }
        }
    }

    #[test]
    fn generated_files_are_current() {
        // Run `sait controls --json|--oscal|--markdown|--arguments` (see
        // CONTRIBUTING.md) after editing the catalogue.
        for (layer, committed) in [
            (Layer::Core, include_str!("../docs/core/arguments.md")),
            (Layer::Overlay, include_str!("../docs/overlay/arguments.md")),
            (
                Layer::Underlay,
                include_str!("../docs/underlay/arguments.md"),
            ),
        ] {
            assert_eq!(committed, arguments_markdown(layer));
        }
        assert_eq!(include_str!("../controls/catalogue.json"), to_json());
        assert_eq!(include_str!("../controls/oscal-catalog.json"), to_oscal());
        assert_eq!(
            include_str!("../docs/compliance/crosswalk.md"),
            to_markdown()
        );
    }
}
