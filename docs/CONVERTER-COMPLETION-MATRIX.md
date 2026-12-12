# Schema-first Go converter completion matrix

Status: development checkpoint for PR #149; this is not an authoritative
content release or a runtime-equivalence claim. The matrix is deliberately
split by proof boundary so a schema-valid artifact cannot be mistaken for
scanner qualification.

## Pins and evidence boundary

| Evidence | Current pin/status |
|---|---|
| Native language | SCAP-NG 0.4.1; canonical `scap-ng@2d983fcbd7b2367d567ca8ccc689a378d08905e4` |
| OVAL source language | OVAL 5.12.3; `OVAL-Community/OVAL@2f140ee5c5dd1ed9606fcd5afc301f6baeb48706` |
| Same-source Q4 ledger | 9,293 Rules; durable archive at `docs/evidence/issue83/ledger/` |
| Historical Go Q4 receipt | `docs/evidence/issue83/go-full-conversion-receipt-20261213.*`; comparison-only |
| Current branch | `codex/schema-first-go-converter-plan-20261211`; PR #149 draft |

## Completion matrix

| Area | Implemented | Semantically qualified | Runtime qualified | Disposition / blocker |
|---|---|---:|---:|---|
| Profile-driven schema loading and effective datatype compatibility | Yes; exact profile/file hashes and compatibility digest | Targeted guards and mutation tests | No | Full-corpus qualification remains separate |
| Deterministic worker conversion and source provenance | Yes; bounded workers, source hashes, sidecars, stable IDs | Determinism and source identity probes | No | Native execution is downstream |
| XCCDF metadata and ID linkage | Yes; Benchmark subtree, version/status/date, front/rear matter, Groups/Profiles/Values/Rules/check refs | Import and metadata regression tests | No | XCCDF result generation is RI-owned |
| Applicability source IR | Yes; Benchmark/Group/Rule inheritance, same-level alternatives, CPE logical-test AND/OR/negation | Unit tests plus one real OL8 conversion probe; schema-valid catalog output | No | Direct CPE URIs and unsupported OVAL definitions remain explicit RI-error holds |
| Applicability condition assembly | Yes; catalog conditions reference executable native Assessments when lowering succeeds | Structural/schema validation only | No | Requires RI condition truth/ERROR/UNKNOWN tests and target CPE policy |
| Multiple XCCDF checks | Yes for one OVAL plus non-OVAL alternatives: OVAL is default and manual alternative is retained | Targeted unit coverage | No | Multiple OVAL/compound semantics are held, never silently first-selected |
| XCCDF selection/inheritance/refinement | Effective Profile selection now flattens inheritance, group/rule selection, cycle/missing-id holds; refinements and value overrides retained as source-bound parameters | Targeted adversarial inheritance/selector/refinement tests; full-corpus semantic qualification remains pending | No | `refine-rule`/`refine-value` semantics are preserved but not claimed native-equivalent until independent audit/RI qualification |
| XCCDF check-export/Input binding | Partial; explicit datatype/cardinality/provenance guards | Targeted binding tests | No | 785 profile/cardinality holds remain in the frozen ledger |
| Atomic Rule/Assessment emission | Yes; complete document sets are validated before append; no partial pair emission | Negative/schema tests and real conversion probe | No | Package-level graph qualification still pending |
| OVAL source lowering | Broad schema/profile-directed implementation; standalone Self-Assertion lane emits complete validated Rule/Assessment sets | Source grammar, 138/167 Definitions converted; 29 holds durably classified | Smoke RI execution performed but rejected the current profile family; full RI qualification remains blocked | Rebuild/use an RI binary aligned to canonical profile family `dc650646...` and reconcile independent expectations |
| Python/Go semantic ledger | Yes; complete 9,293-row ledger archived and hash-bound | Difference classification exists | No | 3,664 qualification-only differences require disposition |
| Normalization | Separate tool boundary | Not converter replacement proof | No | Must be qualified independently; no direct/observation fallback |
| Reverse XCCDF/XML probe | Separate diagnostic tool | XML/schema validity probes | No | Equivalence is explicitly not proved |
| Bundle creation | Development functionality; requires explicit `qualified` run gate | Deterministic package tests | No | Production authorization must use independent signed evidence, not mutable `run.json` |
| Detached signing | Development functionality; soft cert and provider boundary | Software signing tests | No hardware qualification | Deferred until converter qualification |

## Current refreshed corpus checkpoint

The matched 66-package refresh used the same source hashes, schema pin, OVAL
schema commit, and options. It produced 9,293 source Rules, 24,441 native
documents, and 712 held Rules. The prior temporary matched receipt had 1,172
holds; 460 Rules recovered through duplicate identical OVAL Definition
reference handling and generic multiple-State lowering. No Rule became newly
held in the matched comparison. The 56 current Rules with genuinely distinct
OVAL check references remain explicit holds. Rule-level details are durable in
`docs/evidence/issue83/full-corpus-refresh-20261213.json`.

The Oracle Linux regression was reproduced exactly: the intermediate
checkpoint emitted 50 converted and 328 held from 378 Rules, all due to two
identical Definition references being mistaken for compound checks. The repair
returns the same source to 378 converted-with-hold and zero held Rules.

## Required next gates

1. Complete source-first applicability and XCCDF selection/check crosswalks,
   including compound/multiple OVAL checks and parameter inheritance. Selection
   inheritance is now implemented; independent corpus audit remains.
2. Re-run the full frozen Q4 corpus and regenerate the ledger after the
   applicability/atomic-emission changes; reconcile every changed Rule by
   source ID and source hash.
3. The 785 profile/cardinality holds and 3,664 qualification-only differences
   now have durable explicit dispositions in
   `docs/evidence/issue83/python-go-difference-disposition-20261213.*`; keep
   both groups held until their remaining source-owner/RI gates pass. Neither
   count may be hidden by a status relabel or universal string cast.
4. Convert the pinned OVAL Self-Assertion corpus through the Go path, emit
   native documents, and execute a separately pinned RI truth/evidence lane.
   Conversion evidence and all 31 hold causes are durable in
   `docs/evidence/issue83/oval-self-assertion-go-conversion-20261213.*`.
5. Replace mutable release authorization with an independently generated,
   hash-bound conversion gate and signed qualification receipt before any
   production packaging.
6. Keep 0.4.1 frozen. No 0.5.0 language changes or authoritative content
   replacement occur until these gates pass.

## Explicit non-claims

The current converter is not semantically qualified for the full SCAP 1.4
language, is not runtime-equivalent to Python or the RI, and does not authorize
release. Intentionally excluded behavior includes direct/observation conversion
fallbacks, invented applicability outcomes, implicit datatype casts, and
promotion of unsupported CPE/OVAL constructs to executable success.
