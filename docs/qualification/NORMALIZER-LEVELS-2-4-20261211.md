# Native normalizer Levels 2–4 checkpoint

**Date:** 2026-12-11

This checkpoint records the first non-serialization normalizer reductions on
SCAP-NG 0.4.1. It is development evidence, not converter replacement or RI
runtime qualification. The machine-readable receipt is
[`docs/evidence/normalizer/normalizer-levels-2-4-20261211.json`](../evidence/normalizer/normalizer-levels-2-4-20261211.json).

## Qualified transformations

### Applicability identity (Level 2/3)

A schema-valid `all_of` or `any_of` applicability expression with exactly one
child is replaced by that child. Under the native applicability contract, a
single-child conjunction or disjunction is the identity function. The
independent test exercises true, false, unknown, error, and not-evaluated
outcomes. Nested negation is not rewritten.

This pass does **not** simplify Assessment `and`, `or`, `one`, or `xor`
requirements. Those operators retain OVAL collection, cardinality, unknown,
error, and incomplete-collection behavior and require a separate runtime-backed
proof.

### Exact Assessment deduplication (Level 3)

Within one package, Assessments whose complete document body is identical
except for the local Assessment `id` are treated as one graph node. This is an
exact identity, not a title/procedure similarity heuristic. JSON/YAML files
with the same Assessment ID remain paired representations; they are not
mistaken for two Assessments. For distinct IDs, the lexically first package
path is retained, every reference is rewritten, and all representations of the
duplicate ID are removed. The transformed document set is schema-validated and
reference-closure validated before publication.

The mutation tests reject metadata differences and cross-package merges. No
cross-package rewrite is enabled: the current package closure requires all
Assessment targets to be present in the package, so a shared Assessment store
would be a separate versioned packaging contract rather than an implicit
normalizer behavior.

## Full-corpus result

The 66-package corpus contained 48,882 native documents (219,239,730 bytes). A separate cross-package audit found 374 exact-body candidate groups spanning distinct Assessment IDs (378 additional logical Assessments). They are recorded as candidates, but are intentionally not merged because every package is self-contained and no 0.4.1 shared Assessment namespace exists in this package layout.
All documents validated. The write run emitted 48,876 documents and removed 6
file representations corresponding to 3 exact logical Assessment duplicates;
6 Rule/catalog files had 6 reference rewrites. Input bytes decreased by
10,150 bytes. The output graph validated successfully.

A second check run over the normalized output validated all 48,876 documents,
reported zero changed documents, zero further deduplications, zero rewrites,
and passed graph closure. This is an idempotence result, not an RI execution
result.

## Explicit holds and dispositions

| Candidate | Disposition |
|---|---|
| One-child applicability `all_of`/`any_of` | Enabled; independently tested across five outcomes |
| Assessment exact identity modulo local ID | Enabled within package; schema/closure checked |
| JSON/YAML same-ID pair removal | Disabled; alternate representations are retained |
| Assessment title/procedure/reference similarity | Disabled; not exact executable identity |
| Assessment `and`/`or`/`one`/`xor` simplification | Disabled pending cardinality/collection/RI proof |
| Duplicate operands in requirements | Disabled; may change multiplicity and diagnostics |
| Cross-Benchmark Assessment reuse | Not representable under the current self-contained package closure; requires an owner-approved packaging contract |
| Python policy grouping and 0.5.0 transformations | Excluded; not a 0.4.1 native semantic authority |

The source tree manifest, native output manifest, schema pins, changed paths,
and qualification boundaries are recorded in the JSON receipt. Temporary full
per-file reports are not the authority; the receipt is the durable checkpoint.
