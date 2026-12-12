# SCAP-NG Go normalizer qualification matrix

This matrix is the current implementation boundary for `scapng-normalize` on
canonical SCAP-NG 0.4.1. The normalizer is separate from conversion, editor
save, compilation, signing, and RI execution.

| Level | Current status | Evidence / hold |
|---|---|---|
| Level 1 serialization | Implemented | Deterministic JSON/YAML emission, schema validation, atomic output publication, bounded workers, reports, and idempotence tests |
| Numeric fidelity | Implemented for parser boundary | JSON uses `json.Number`; YAML integers are never coerced through `float64`; 2^53 and uint64 boundary tests; schema validation remains authoritative for range |
| YAML structure safety | Implemented | Duplicate YAML keys remain parser errors; non-string mapping keys are rejected; invalid content is never repaired |
| Package reference closure | Implemented for native catalog/condition/Assessment edges | Graph audit runs before publish; dangling-reference mutation tests | Full semantic result closure is not claimed |
| Level 2 structural normalization | Deliberately not enabled | Requires a normative equivalence matrix for SCAP-NG three/four-valued evaluation, cardinality, diagnostics, and ordered collections |
| Level 3 semantic normalization | Not implemented | No Test/Require/Variable/Assessment deduplication or logical rewriting is permitted until independently proved |
| Level 4 cross-Benchmark Assessment reuse | Not implemented | Requires graph-wide identity, bindings, applicability, tailoring, provenance, and result-comparator proof |

## Current guarantees

- Check mode is read-only.
- `--write` requires a new output directory and publishes only after every input
  document parses and validates.
- A validation, graph-closure, or serialization failure removes the staging tree
  and emits no partial normalized output.
- Large JSON integers are retained lexically through parsing and canonical
  serialization; they are not converted to `float64`.
- Applicability Assessment documents are classified as Assessments even though
  their filenames begin with `applicability-`; applicability catalog documents
  remain distinct.
- Output byte identity is not treated as semantic equivalence. The normalizer
  records hashes and changed status, while semantic result comparison remains a
  separate qualification task.

## Required next qualification increments

1. Add a graph audit for Rule-to-Assessment, Benchmark-to-Rule/Group/Profile,
   applicability, Variable, and Input references before publishing a normalized
   package directory.
2. Add an independent semantic comparator for allowed result differences
   (identifiers, durations, and redundant evidence only).
3. Build a normative transformation matrix from the canonical schema and RI
   evaluation semantics before implementing any Level 2 rewrite.
4. Add bounded truth tables and mutation tests for AND, OR, XOR, ONE, NOT,
   UNKNOWN, ERROR, NOT_EVALUATED, cardinality, collection incompleteness, and
   duplicate operands.
5. Compare historical Python behavior only as a differential inventory; never
   promote a Python transformation without an independent 0.4.1 proof.

No 0.5.0 grammar changes, direct/observation fallback, source repair, signing,
or policy-level cross-Benchmark consolidation belongs in this tool.
