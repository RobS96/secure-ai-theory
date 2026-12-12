# 0003. Minimal dependencies: hand-written JSON and argument parsing

- Status: accepted
- Date: 2026-12-11

## Context

Every dependency is code that runs with the reader's rights. The CLI's needs are small:
build JSON reports, parse a handful of flags, read a few file formats.

## Decision

The library and CLI use no serialization or argument-parsing framework. JSON is written by
a small module (`src/json.rs`) with full string escaping; arguments are parsed by hand.
The library's only runtime dependencies are the cryptography and TLS stack.

## Consequences

- A small, auditable dependency tree for the command-line tool.
- The JSON writer carries its own tests, including escaping of control and non-ASCII
  characters.
- The desktop app necessarily has a larger tree (windowing, OpenGL, accessibility); it is
  a separate crate so the CLI's tree stays small.
