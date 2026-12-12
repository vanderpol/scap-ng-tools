# Python-to-Go authoring normalizer parity checkpoint

**Specification:** frozen SCAP-NG 0.4.1
**Canonical schema commit:** `2d983fcbd7b2367d567ca8ccc689a378d08905e4`
**Evidence:** [`docs/evidence/normalizer/python-go-parity-20261213.json`](../evidence/normalizer/python-go-parity-20261213.json)

The historical Python implementation and the Go implementation were compared
against the same 66-package native corpus. The comparison uses logical
Assessment instances, not the JSON and YAML serialization pair as two
Assessments.

## Matched exact normalization

| Metric | Python | Go |
|---|---:|---:|
| Packages | 66 | 66 |
| Native documents | 48,882 | 48,882 validated |
| Logical Assessment instances | 15,728 | 15,728 |
| Exact duplicate groups | 1,122 | 1,122 |
| Duplicate instances avoided | 2,944 | 2,944 |
| Definitions after exact normalization | 12,784 | 12,784 |
| Reduction | 18.72% | 18.72% |

Go uses language-neutral canonical JSON for fingerprints (`<`, `>`, and `&`
are not HTML escaped), retains only the historical non-semantic source-key
allow-list, and collapses same-ID JSON/YAML files into one logical source for
eligibility. These guards prevent representation-dependent or over-broad
merges.

## Go-only authoring and compilation behavior

Go rewrote 8,144 Rule/applicability references, emitted 1,122 stable shared
Assessment documents with source/consumer provenance, validated authoring
closure, and published transactionally. The separate compiler produced 66
self-contained bundles. All 66 manifests passed independent JSON Schema and
member hash checks; a repeat build produced identical bundle hashes. Duplicate
Benchmark IDs are disambiguated with deterministic package-qualified output
filenames instead of allowing overwrite.

## Advisory parity

The bounded Rule overlap analysis produced 59,466 Go candidates versus 59,455
historical Python candidates. The residual 11 candidates are retained in the
machine-readable report for differential review. Advisory candidates cannot
cause a rewrite or merge. Assessment near-duplicate analysis found no groups
in this corpus under the historical shape definition. Parameterizable content
is therefore review-only and no literal abstraction is used for executable
identity.

This checkpoint does not claim source-to-native equivalence, RI execution
qualification, production package release, or signing qualification. The
historical Python behavior remains a differential inventory; the canonical
0.4.1 profile and schema remain authoritative.
