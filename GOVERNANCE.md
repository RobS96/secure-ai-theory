# Governance

This page says who decides what in Secure AI Theory, how changes are accepted, and what a
user can rely on if the project stops.

## Roles

| Role | Who | Responsibilities |
|---|---|---|
| Maintainer | [@RobS96](https://github.com/RobS96) | Reviews and merges pull requests, publishes releases, handles security reports, and owns the repository settings. Code owner of every path (`.github/CODEOWNERS`). |
| Contributor | Anyone | Opens issues and pull requests under the [code of conduct](CODE_OF_CONDUCT.md) and the [contributing guide](CONTRIBUTING.md). |

The project has one maintainer. No second person can merge, publish a release or answer
a security report, so treat every promise in this repository as a single person's best
effort.

## How changes are accepted

- **Small fixes:** a pull request that passes CI. The maintainer reviews it and merges it.
- **Larger changes** need an issue first, so the approach is agreed before the work. That
  covers:
  - a new control, check or reference configuration;
  - a check whose verdict changes;
  - a new dependency;
  - anything that changes the JSON report, SARIF output or exit codes.
- **Lasting design decisions** are recorded as an architecture decision record in
  [`docs/adr/`](docs/adr/README.md). A decision is changed by a new record, not by editing
  the old one.
- **Controls and mappings** change only when their primary source changes or was misread
  (contributing ground rule 3). The notes in [`docs/research/`](docs/research/) record what
  was checked and when.
- **Disagreements** are settled from sources in the issue. The maintainer decides and
  writes down the reason.

`main` accepts only signed commits that pass the required CI checks.

## Releases and versions

- The software follows [Semantic Versioning](https://semver.org/). Before 1.0, a minor
  release may change the JSON report, SARIF output or exit codes; the
  [CHANGELOG](CHANGELOG.md) says when one does.
- The control catalogue has its own calendar version (`catalogue.rs`), which changes when a
  control or mapping changes.
- A release is a signed tag on `main`. CI builds it, publishes checksums, bills of
  materials and build provenance, and the release cannot be edited afterwards. A mistake
  is fixed by the next version. [docs/verify-downloads.md](docs/verify-downloads.md) shows
  how to check a download.
- Security fixes go to the latest release only, as [SECURITY.md](SECURITY.md) says.

## If the project stops

- Everything needed to build and release it is in this repository: the source, the
  lockfile, the vetted dependency records and the CI workflows. It is licensed MIT OR
  Apache-2.0, so anyone may fork it.
- A downloaded release stays verifiable without the maintainer. Its checksums and its
  Sigstore provenance bundle are release files, and checking them does not need this
  repository.
- If you depend on the project, pin a release, verify it, and watch the repository for
  releases and security advisories.

## Changing this document

By pull request, like any other change.
