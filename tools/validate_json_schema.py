#!/usr/bin/env python3
"""Validate JSON documents against a JSON Schema.

    python3 tools/validate_json_schema.py SCHEMA DOCUMENT [DOCUMENT ...]

A DOCUMENT of "-" is read from standard input. Exit status: 0 when every
document is valid, 1 when any is not (each error is printed with its JSON
path), 2 on a usage or read error.

CI runs this over sait's OSCAL output with the official NIST schema in
tests/schemas/. The draft (04, 06, 07, ...) comes from the schema's
"$schema" keyword. OSCAL's patterns use Unicode property escapes such as
\\p{L}, which Python's re module rejects, so "pattern" is checked with the
regex module instead. Needs the wheels pinned in
.github/workflow-tools/schema-requirements.txt.
"""

import json
import sys

import regex
from jsonschema import exceptions, validators

MAX_ERRORS = 25


def _pattern(validator, pattern, instance, schema):
    if validator.is_type(instance, "string") and not regex.search(pattern, instance):
        yield exceptions.ValidationError(f"{instance!r} does not match {pattern!r}")


def _load(path):
    if path == "-":
        return json.load(sys.stdin)
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def main(argv):
    if len(argv) < 2:
        print(__doc__.strip().splitlines()[2].strip(), file=sys.stderr)
        return 2
    schema_path, docs = argv[0], argv[1:]
    try:
        schema = _load(schema_path)
    except (OSError, ValueError) as e:
        print(f"{schema_path}: cannot read schema: {e}", file=sys.stderr)
        return 2
    base = validators.validator_for(schema)
    checker = validators.extend(base, {"pattern": _pattern})(
        schema, format_checker=base.FORMAT_CHECKER
    )
    failed = False
    for doc in docs:
        try:
            instance = _load(doc)
        except (OSError, ValueError) as e:
            print(f"{doc}: cannot read: {e}", file=sys.stderr)
            return 2
        errors = sorted(checker.iter_errors(instance), key=lambda e: list(e.absolute_path))
        if not errors:
            print(f"{doc}: valid against {schema.get('$id') or schema.get('id') or schema_path}")
            continue
        failed = True
        for e in errors[:MAX_ERRORS]:
            where = "/".join(str(p) for p in e.absolute_path) or "(root)"
            print(f"{doc}: {where}: {e.message}")
        if len(errors) > MAX_ERRORS:
            print(f"{doc}: ... and {len(errors) - MAX_ERRORS} more")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
