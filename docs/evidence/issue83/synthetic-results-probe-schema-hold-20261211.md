# Synthetic XCCDF 1.2 result schema-hold receipt

The independent result-linkage probe was run against the 66-package full
schema-first conversion with OpenSCAP as the external validator.

- 66 packages / 9,293 source Rules
- 9,293 synthetic `rule-result` records, all `notchecked`
- 383 Rules without native mappings, retained as diagnostics
- Structural notchecked-only validation: **66/66 passed**
- Nested Benchmark/TestResult XCCDF validation: **66/66 invalid**
- Standalone TestResult validation: **66/66 invalid**

OpenSCAP reports that each `TestResult` is missing the required `score` or
additional result surface. The probe intentionally does **not** invent a score
for `notchecked` records. The result is therefore
`synthetic_notchecked_probe_with_schema_hold`, not a false compatibility pass.
The RI-owned exporter needs an approved, semantically justified XCCDF result
contract before backward-compatible result XML can be qualified.

This does not represent RI execution, compliance evidence, source semantic
equivalence, or signing.
