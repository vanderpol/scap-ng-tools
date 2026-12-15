# Native normalizer Levels 2–4 checkpoint

**Specification:** frozen SCAP-NG 0.4.1
**Current parity evidence:** [NORMALIZER-PYTHON-GO-PARITY-20261213.md](NORMALIZER-PYTHON-GO-PARITY-20261213.md)

This document preserves the original package-scope checkpoint. The current Go
normalizer additionally has an explicit `--authoring-repository` mode, which
must not be confused with package-local normalization.

## Qualified transformations

### Applicability identity (Level 2/3)

A schema-valid `all_of` or `any_of` applicability expression with exactly one
child is replaced by that child. This is an identity for every native
applicability outcome. Assessment `and`, `or`, `one`, and `xor` requirements
remain untouched because OVAL collection and cardinality semantics require a
separate runtime-backed proof.

### Package-local exact identity (Level 3)

Within one self-contained package, distinct Assessment IDs with identical
executable bodies modulo the local ID may be rewritten to one graph node.
Same-ID JSON/YAML files are representations, not separate logical nodes. The
pass validates before and after mutation and checks package closure.

### Authoring-repository exact reuse (Level 4)

The authoring mode operates above package isolation. It fingerprints complete
Assessment semantics independently of non-semantic identity/title/provenance
fields, collapses JSON/YAML representations into logical source instances,
and promotes exact duplicates across Benchmark packages to
`shared/assessments/`. Rule and applicability references are rewritten with
source/consumer provenance and the graph is validated before publication.
The separate compiler resolves this shared store back into self-contained
Benchmark bundles. This does not change the distributed 0.4.1 package format.

Near-duplicate Assessments, parameterizable candidates, and near-duplicate
Rules are advisory review records only. They never cause an automatic merge.

## Current full-corpus evidence

The matched 66-package corpus contains 48,882 native documents and 15,728
logical Assessment instances. Historical Python and Go both identify 1,122
exact groups and avoid 2,944 duplicate logical instances (18.72%). Go emits
1,122 shared authoring Assessments, rewrites 8,144 references, and validates
schema and authoring closure. The independent parity receipt is durable at
[`docs/evidence/normalizer/python-go-parity-20261213.json`](../evidence/normalizer/python-go-parity-20261213.json).

The separate authoring compiler emits 66 self-contained bundles and is tested
for package manifest schema validity, object hash closure, deterministic repeat
builds, and duplicate Benchmark-ID filename safety. The independent
source-identity audit retained all 8,581 mapped Rule projections and 15,548
Assessment semantic fingerprints, with 0 differences after normalization and
compilation; 712 source Rules remain explicitly held without native IDs. See
`rule-semantics-audit-20261213.json`.

## Explicit holds and dispositions

| Candidate | Disposition |
|---|---|
| One-child applicability `all_of`/`any_of` | Enabled; independently tested |
| Package-local exact Assessment identity | Enabled; schema/closure checked |
| Authoring-repository exact Assessment reuse | Enabled in explicit authoring mode; compiler boundary required |
| JSON/YAML same-ID pair removal as executable rewrite | Disabled; representations are retained/collapsed only for logical analysis |
| Assessment title/procedure/reference similarity | Advisory only; never merged |
| Assessment `and`/`or`/`one`/`xor` simplification | Disabled pending cardinality/collection/RI proof |
| Duplicate requirement operands | Disabled; multiplicity and diagnostics may change |
| Near-duplicate Rule analysis | Advisory only; Go uses canonical 0.4.1 `namespace`/`text` identifiers and explicitly rejects the historical Python absent-field artifact |
| Runtime/RI equivalence | Unqualified; requires clean pinned RI execution |
| Python policy grouping and 0.5.0 transformations | Excluded; not a 0.4.1 semantic authority |

No direct/observation fallback, source repair, signing expansion, or 0.5.0
language change belongs in this workstream.
