//! The vocabulary every check, report and catalogue entry shares.

use std::fmt;

/// One of the three layers of the Secure AI model.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Layer {
    /// Secure AI core: governance, identity, data and platform protection.
    Core,
    /// Overlay: bot protection and LLM / agent guardrails at the edges.
    Overlay,
    /// Underlay: cryptography and the mathematics underneath everything.
    Underlay,
}

impl Layer {
    /// Every layer, top to bottom of the report.
    pub const ALL: [Layer; 3] = [Layer::Core, Layer::Overlay, Layer::Underlay];

    /// Machine name (`core`, `overlay`, `underlay`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Layer::Core => "core",
            Layer::Overlay => "overlay",
            Layer::Underlay => "underlay",
        }
    }

    /// Human title.
    #[must_use]
    pub fn title(self) -> &'static str {
        match self {
            Layer::Core => "Secure AI core",
            Layer::Overlay => "Overlay",
            Layer::Underlay => "Underlay",
        }
    }

    /// The English variant each layer's documentation is written in
    /// (BCP 47 tag), from the original theory note.
    #[must_use]
    pub fn locale(self) -> &'static str {
        match self {
            Layer::Core => "en-US",
            Layer::Overlay => "en-GB-oxendict",
            Layer::Underlay => "en-GB",
        }
    }

    /// How the layer gets from what it knows to what it concludes
    /// (`docs/adr/0008-layer-reasoning.md`).
    #[must_use]
    pub fn reasoning(self) -> Reasoning {
        match self {
            Layer::Core => Reasoning::Abductive,
            Layer::Overlay => Reasoning::Inductive,
            Layer::Underlay => Reasoning::Deductive,
        }
    }

    /// What a PASS in this layer does and does not support, in the layer's
    /// English variant.
    #[must_use]
    pub fn pass_means(self) -> &'static str {
        match self {
            Layer::Core => {
                "A PASS is the best explanation of the signs on this system. Rule out the other explanations before you rely on it."
            }
            Layer::Overlay => {
                "A PASS means that nothing bad was observed this time. Attacks change, so check again."
            }
            Layer::Underlay => {
                "A PASS confirms one premise. The conclusion holds only while every premise does."
            }
        }
    }

    /// Parse a machine name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Layer> {
        match s.to_ascii_lowercase().as_str() {
            "core" | "secure-ai" | "secure_ai" => Some(Layer::Core),
            "overlay" => Some(Layer::Overlay),
            "underlay" => Some(Layer::Underlay),
            _ => None,
        }
    }
}

impl fmt::Display for Layer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A way of getting from grounds to a conclusion. Each layer uses one, because
/// each has a different kind of evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Reasoning {
    /// From premises to what must follow: certain, if the premises are true.
    Deductive,
    /// From observed cases to the next one: likely, and open to revision.
    Inductive,
    /// From signs to the explanation that fits them best: provisional until
    /// the other explanations are ruled out.
    Abductive,
}

impl Reasoning {
    /// Machine name (`deductive`, `inductive`, `abductive`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Reasoning::Deductive => "deductive",
            Reasoning::Inductive => "inductive",
            Reasoning::Abductive => "abductive",
        }
    }

    /// What this kind of argument calls its grounds, its conclusion and what
    /// would defeat it.
    #[must_use]
    pub fn labels(self) -> [&'static str; 3] {
        match self {
            Reasoning::Deductive => ["Premises", "Therefore", "Fails if"],
            Reasoning::Inductive => ["Observed", "Generalization", "Revise when"],
            Reasoning::Abductive => ["Signs", "Best explanation", "Rule out"],
        }
    }
}

impl fmt::Display for Reasoning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The result of one check. Ordered from best to worst so the worst status
/// of a set is its maximum.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Status {
    /// The control is in place.
    Pass,
    /// Informational: nothing to fix, or not applicable on this platform.
    Info,
    /// The state could not be determined (missing tool, privileges, platform).
    /// Never reported as a failure: an indeterminate state is not a bad state.
    Skip,
    /// Weaker than the target, or a risk the operator should review.
    Warn,
    /// A confirmed bad state.
    Fail,
}

impl Status {
    /// Upper-case label used in reports.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Pass => "PASS",
            Status::Info => "INFO",
            Status::Skip => "SKIP",
            Status::Warn => "WARN",
            Status::Fail => "FAIL",
        }
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a check concluded, before it is attached to its definition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// Overall status.
    pub status: Status,
    /// One line.
    pub summary: String,
    /// Supporting lines (never secrets: names and booleans only).
    pub details: Vec<String>,
}

impl Outcome {
    /// An outcome with no details.
    #[must_use]
    pub fn new(status: Status, summary: impl Into<String>) -> Self {
        Self {
            status,
            summary: summary.into(),
            details: Vec::new(),
        }
    }

    /// Add one detail line.
    #[must_use]
    pub fn detail(mut self, line: impl Into<String>) -> Self {
        self.details.push(line.into());
        self
    }

    /// Add several detail lines.
    #[must_use]
    pub fn details<I, S>(mut self, lines: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.details.extend(lines.into_iter().map(Into::into));
        self
    }

    /// Shorthand for [`Status::Pass`].
    #[must_use]
    pub fn pass(summary: impl Into<String>) -> Self {
        Self::new(Status::Pass, summary)
    }
    /// Shorthand for [`Status::Info`].
    #[must_use]
    pub fn info(summary: impl Into<String>) -> Self {
        Self::new(Status::Info, summary)
    }
    /// Shorthand for [`Status::Skip`].
    #[must_use]
    pub fn skip(summary: impl Into<String>) -> Self {
        Self::new(Status::Skip, summary)
    }
    /// Shorthand for [`Status::Warn`].
    #[must_use]
    pub fn warn(summary: impl Into<String>) -> Self {
        Self::new(Status::Warn, summary)
    }
    /// Shorthand for [`Status::Fail`].
    #[must_use]
    pub fn fail(summary: impl Into<String>) -> Self {
        Self::new(Status::Fail, summary)
    }
}

/// A finding: an [`Outcome`] attached to the check that produced it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// Check identifier, such as `SAIT-CORE-01`.
    pub id: &'static str,
    /// Layer the check belongs to.
    pub layer: Layer,
    /// Short title of the check.
    pub title: &'static str,
    /// Catalogue controls this check gives evidence for.
    pub controls: &'static [&'static str],
    /// What to do when the check does not pass.
    pub remediation: &'static str,
    /// The result.
    pub outcome: Outcome,
}

/// Counts per status, for summaries and exit codes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tally {
    /// Number of PASS findings.
    pub pass: usize,
    /// Number of INFO findings.
    pub info: usize,
    /// Number of SKIP findings.
    pub skip: usize,
    /// Number of WARN findings.
    pub warn: usize,
    /// Number of FAIL findings.
    pub fail: usize,
}

impl Tally {
    /// Count a set of findings.
    #[must_use]
    pub fn of(findings: &[Finding]) -> Self {
        let mut t = Tally::default();
        for f in findings {
            match f.outcome.status {
                Status::Pass => t.pass += 1,
                Status::Info => t.info += 1,
                Status::Skip => t.skip += 1,
                Status::Warn => t.warn += 1,
                Status::Fail => t.fail += 1,
            }
        }
        t
    }

    /// Process exit code: 1 on any FAIL (or any WARN when `strict`), else 0.
    #[must_use]
    pub fn exit_code(&self, strict: bool) -> i32 {
        i32::from(self.fail > 0 || (strict && self.warn > 0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worst_status_is_the_maximum() {
        let all = [Status::Info, Status::Fail, Status::Pass, Status::Warn];
        assert_eq!(all.iter().max(), Some(&Status::Fail));
        assert!(Status::Skip < Status::Warn);
    }

    #[test]
    fn layers_round_trip_and_carry_their_locale() {
        for l in Layer::ALL {
            assert_eq!(Layer::parse(l.as_str()), Some(l));
        }
        assert_eq!(Layer::Core.locale(), "en-US");
        assert_eq!(Layer::Overlay.locale(), "en-GB-oxendict");
        assert_eq!(Layer::Underlay.locale(), "en-GB");
        assert_eq!(Layer::parse("nope"), None);
    }

    #[test]
    fn each_layer_reasons_in_its_own_way() {
        assert_eq!(Layer::Core.reasoning(), Reasoning::Abductive);
        assert_eq!(Layer::Overlay.reasoning(), Reasoning::Inductive);
        assert_eq!(Layer::Underlay.reasoning(), Reasoning::Deductive);
        for l in Layer::ALL {
            assert!(l.pass_means().starts_with("A PASS "), "{l}");
        }
    }

    #[test]
    fn exit_code_follows_strictness() {
        let t = Tally {
            warn: 1,
            ..Tally::default()
        };
        assert_eq!(t.exit_code(false), 0);
        assert_eq!(t.exit_code(true), 1);
        let t = Tally {
            fail: 1,
            ..Tally::default()
        };
        assert_eq!(t.exit_code(false), 1);
    }
}
