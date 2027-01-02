# 0008. Each layer argues in its own way, stated per control and enforced in CI

- Status: accepted
- Date: 2027-01-02

## Context

The catalogue said what to do. It did not say why a control holds, or what would show that
it does not. Reports had the same gap: a PASS for a cryptographic self-test, for "no model
server is exposed" and for "the disk is encrypted" looked alike, although they support
very different conclusions.

The layers already differ in subject and language
([ADR 0004](0004-layer-locales.md)). They also differ in the evidence they have.
Mathematics has premises. Security at the edges has a record of attacks. An assessor of one
system has a handful of signs and a decision to make.

## Decision

Each layer reasons in the way its evidence allows:

| Layer | Reasoning | Its question | A control states |
|---|---|---|---|
| Underlay | Deductive | What follows, and on which premises? | Premises · Therefore · Fails if |
| Overlay | Inductive | What have attacks shown, and what comes next? | Observed · Generalization · Revise when |
| Core | Abductive | What explains the signs on this system best? | Signs · Best explanation · Rule out |

- Every control carries an `Argument` in `src/catalogue.rs`: at least two grounds, a
  conclusion, a defeater and, outside the core, sources. `controls/catalogue.json`, the
  OSCAL catalog, the app and a page per layer (`docs/<layer>/arguments.md`) show it.
- `sait check` and `sait site` say under each layer's heading what a PASS there supports.
- `tools/reasoning_lint.py` checks the wording in CI. An inductive conclusion has to say how
  strong it is and its cases have to name a source; a deductive conclusion may not hedge;
  neither the core nor the overlay may claim proof.

The core is abductive because neither of the other two fits it. A single system offers no
proof that it is sound, and too few cases to generalize from. What an assessor does is
find the explanation that fits the signs and rule out the others. That is also why a check
that cannot decide reports SKIP: the signs fit more than one explanation.

## Alternatives considered

- **The underlay inductive and the overlay deductive.** Rejected. No premises are known
  from which it follows that a guardrail holds, and no number of failed attacks shows that
  a cipher cannot be broken.
- **No reasoning of its own for the core,** which would borrow from the other two.
  Rejected: a borrowed proof or a borrowed trend would then stand in for looking at the
  system.
- **One form of argument for everything.** Rejected: it would hide the difference this
  decision is meant to show.

## Consequences

- A new control needs an argument, and an overlay control needs cases with sources.
- The JSON report and the SARIF output do not change. Each finding names its layer, and the
  layer decides the reasoning.
- The labels name each layer's main way of reasoning, not its only one. Trust in the
  underlay's first premise, that certain lattice problems are hard, is itself inductive: it
  rests on years of failed attacks. The underlay names it as a premise so that it stays in
  view.
- The linter reads words, not logic. Whether an argument is sound is for a reviewer to
  judge.
