# Schemas

Official JSON Schemas that CI checks `sait`'s output against (the "Schemas" job in
`.github/workflows/ci.yml`, with `tools/validate_json_schema.py`). They are copied here
unchanged, so the check runs offline and a changed upstream file cannot change the result
without a reviewed commit.

| File | Source | SHA-256 |
|---|---|---|
| `oscal_catalog_schema.json` | [NIST OSCAL v1.1.3 release](https://github.com/usnistgov/OSCAL/releases/tag/v1.1.3) | `5e120afbd14c480a9498ab6388857ef32b3b880e458525e966ff7c7f59333d90` |

The OSCAL schema is a work of the U.S. National Institute of Standards and Technology and
is not subject to copyright in the United States (17 U.S.C. 105); see the
[OSCAL license](https://github.com/usnistgov/OSCAL/blob/main/LICENSE.md).

The SARIF 2.1.0 schema (OASIS) is not copied here: the job downloads it from
<https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json>
and checks SHA-256 `c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e`
(set in the workflow).

To update one, download it from its source, compare the hash, replace the file and this
table in one commit, and say why in the pull request.
