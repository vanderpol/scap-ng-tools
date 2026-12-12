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
| Level 2 structural normalization | Partially qualified | One-child applicability `all_of`/`any_of` identity is enabled and independently tested across five outcomes; requirement simplification remains held |
| Level 3 semantic normalization | Partially qualified | Exact Assessment identity modulo local ID is enabled within a package with safe rewrites, post-transform schema validation, closure validation, mutation tests, and corpus evidence; logical/cardinality simplification remains held |
| Level 4 cross-Benchmark Assessment reuse | Explicitly held | Current packages require self-contained Assessment closure; shared reuse needs a versioned packaging contract and owner decision, so no implicit cross-package rewrite is performed |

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

## Latest Levels 2–4 evidence

See [NORMALIZER-LEVELS-2-4-20261211.md](NORMALIZER-LEVELS-2-4-20261211.md) and the durable [machine-readable receipt](../evidence/normalizer/normalizer-levels-2-4-20261211.json) for the 66-package run: 48,882 validated native documents, 3 exact logical Assessment deduplications, 6 reference rewrites, 48,876 emitted documents, and a zero-change idempotence rerun.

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
