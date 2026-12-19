# Go OVAL Self-Assertion conversion fixes — 2026-12-19

## Exact qualification inputs

- Tools base: `28b42d70107ad6a2a43a2465d97d17abc5589b7a` (Tools `main`,
  merged Windows converter work from PR #153).
- Source: `OVAL-Community/SCAP-Self-Assertion` release `v1.0.1`, tag commit
  `bb166ef4d6ebaf91d9ce036673845c529d514ab5`.
- Source archive SHA-256:
  `3223fd48882836758df4e05d4e6e9442784d3ffcd15fccb53b07a2771fb6a9fd`.
- Scope: `agnostic/`, `unix/`, and `linux/` (63 XML files, 75 Definitions).
- Canonical SCAP-NG schema: `2d983fcbd7b2367d567ca8ccc689a378d08905e4`;
  family SHA-256:
  `dc650646a24e727e68de242027cca3058683accc531f07bf6ace217609755b24`.
- OVAL schema/defaults: `OVAL-Community/OVAL@2f140ee5c5dd1ed9606fcd5afc301f6baeb48706`.

The source archive was extracted without modifying XML. The conversion used
four workers and the production command documented in
`docs/qualification/SELF-ASSERTION-REGRESSION-SUITE.md`, with the exact OVAL
schema checkout supplied through `--oval-schema-root`.

## Before/after accounting

| Tools converter | Definitions | Converted | Held |
|---|---:|---:|---:|
| `28b42d701` baseline | 75 | 67 | 8 |
| focused branch after fixes | 75 | 70 | 5 |

This is source-accounting evidence, not RI execution or SCC equivalence.
Schema validation and native runtime qualification remain separate gates.

## Implemented generic fixes

1. A mapped fixed-result Test is handled before the ordinary one-Object
   invariant. The current canonical `independent.unknown` mapping is accepted
   only for `fixed_result: unknown`, `test_source.kind: none`, and an objectless
   source Test. It emits the required presence-only native requirement without
   fabricating an evidence item or PASS/FAIL result. Contradictory Object/State
   references and unsupported fixed-result values fail closed.
2. An OVAL `variable_object` used by an `object_component` is reduced to its
   named native Variable only for the exact source shape: `item_field=value`, a
   single direct `var_ref`, and no Set/Filter. This preserves the Variable's
   value population and status without inventing a collection Object.
   Variable-Object Set/Filter forms are deliberately not flattened.

Both changes are covered by positive, negative, and mutation-style Go tests.

## Remaining five holds

- `agnostic/oval-def_escape_regex_function.xml`: `escape_regex` is absent
  from the active `variable-expression.schema.json`; the separately present
  function-expression schema is inactive and not referenced by Assessment.
- `agnostic/oval-def_globtoregex_test.xml`: same active-schema boundary for
  `glob_to_regex`.
- `agnostic/oval-def_object_component.xml`: a source Variable-Object UNION
  remains; direct single-`var_ref` operands are handled, but the Set boundary
  cannot be represented by the current native Variable expression contract.
- `agnostic/oval_check_enumeration_object_state.xml`: source Variable-Object
  UNION is required to preserve object/result cardinality.
- `agnostic/oval_existence_enumeration.xml`: source Variable-Object
  INTERSECTION is required to preserve existence cardinality.

These holds are explicit language/mapping boundaries, not collector or ACL
failures. No source XML, native SCAP-NG semantics, or RI behavior was changed
to bypass them. No SCC/RI runtime equivalence claim is made by this receipt.
