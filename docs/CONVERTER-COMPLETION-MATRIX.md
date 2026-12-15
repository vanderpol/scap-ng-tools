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
| Multiple XCCDF checks | Yes for one OVAL plus each distinct non-OVAL alternative: OVAL is default; manual, manual-2, ... are retained with selector/href/procedure | Targeted duplicate/QName/procedure tests | No | Multiple distinct OVAL/compound semantics remain held, never silently first-selected |
| XCCDF selection/inheritance/refinement | Effective Profile selection now flattens inheritance, group/rule selection, cycle/missing-id holds; refinements and value overrides retained as source-bound parameters | Targeted adversarial inheritance/selector/refinement tests; full-corpus semantic qualification remains pending | No | `refine-rule`/`refine-value` semantics are preserved but not claimed native-equivalent until independent audit/RI qualification |
| XCCDF check-export/Input binding | Partial; explicit datatype/cardinality/provenance guards | Targeted binding tests | No | Historical 785 profile/cardinality and 3,664 qualification-only records remain preserved; the current 9,293-Rule regeneration keeps unresolved bindings fail-closed pending a refreshed independent ledger |
| Atomic Rule/Assessment emission | Yes; complete document sets are validated before append; no partial pair emission | Negative/schema tests and real conversion probe | No | Package-level graph qualification still pending |
| OVAL source lowering | Broad schema/profile-directed implementation; standalone Self-Assertion lane emits complete validated Rule/Assessment sets | Source grammar, 146/167 Definitions converted; 21 holds durably classified | Corrected three-Test smoke plus 63 agnostic/Linux/UNIX Definition executions reach RI with Assessment execution family `56d6e0...`; full RI qualification remains unqualified | Complete family `dc650646...` is retained for converter provenance; execution closure `56d6e0...` is supplied at the RI boundary. 83 converted platform-specific Definitions still require appropriate fixtures/collectors and independent reconciliation |
| Python/Go semantic ledger | Yes; complete 9,293-row v7 ledger archived and hash-bound | Difference causes are explicitly classified in the v2 disposition | No | Historical 3,664 rows are retained in v5; v7 has 3,706 qualification-only rows, still uncredited until independent audit and RI execution |
| Normalization | Separate tool boundary | Not converter replacement proof | No | Must be qualified independently; no direct/observation fallback |
| Reverse XCCDF/XML probe | Separate diagnostic tool | XML/schema validity probes | No | Equivalence is explicitly not proved |
| Bundle creation | Development functionality; requires explicit `qualified` run gate | Deterministic package tests | No | Production authorization must use independent signed evidence, not mutable `run.json` |
| Detached signing | Development functionality; soft cert and provider boundary | Software signing tests | No hardware qualification | Deferred until converter qualification |

## Current refreshed corpus checkpoint

The final matched 66-package regeneration used the frozen source directory,
canonical schema `2d983fcbd7b2367d567ca8ccc689a378d08905e4`, and Go converter
commit `5cc69268d97db8110a87608233544e024fd00dd6`. It produced **9,293**
package-local source Rules and **26,037** native documents (**52,074 JSON/YAML
files**). **718 Rules remain held**: 343 unclassified, 173 schema-mapping, 113
owner-excluded, 41 unsupported-source, 37 source-invalid, 9 source-binding,
and 2 deprecated. The durable hash-bound summary is
`docs/evidence/issue83/full-corpus-regeneration-summary-20261211.*`.

Oracle Linux 8 specifically remains a matched regression success: all **378/378
Rules have native output** (converted-with-hold status where source/runtime
qualification is pending), with zero atomic Rule holds. No emitted benchmark ID
contains `direct slice`.

The 56 one-OVAL/two-OCIL source Rules are not counted as converted by emitting a
manual-only fallback. Their complete source dispositions are 47 owner-excluded
`sqlext_test`, 7 source-binding gaps for unbound external Variables, and 2
schema-mapping gaps for `user_test`. The generic choice path is implemented and
covered by adversarial tests, but all 56 remain atomically held until the OVAL
side is representable. The source hierarchy and exact Rule dispositions are in
`docs/evidence/issue83/one-oval-two-ocil-disposition-20261211.*`.

The pre-choice corpus diff records 20,378 changed native files across 8,575
source identities; the final exact-procedure refinement records 3,228 files
across 1,614 identities. Both changed-document receipts retain before/after
SHA-256 values and package+benchmark+Rule identity.

Historical 2026-12-13 counts remain available in the older receipts for audit
comparison only; they are not the current denominator.

## Remaining qualification gates

1. Applicability and XCCDF selection/check conversion are implemented in the
   schema-first path, including inheritance, compound applicability and effective
   parameter binding. The remaining gate is an independent full-corpus audit
   and RI execution; metadata retention alone is not executable-equivalence proof.
2. The final 66-package regeneration is durably hash-bound at
   `docs/evidence/issue83/full-corpus-regeneration-summary-20261211.*`; any
   subsequent behavior change must rerun the frozen corpus and reconcile every
   changed Rule by package, benchmark, source ID and source hash.
3. The historical 785 profile/cardinality rows and 3,664 qualification-only
   rows remain durably preserved in the prior disposition. They are historical
   evidence, not the current 9,293-Rule denominator. Keep unresolved binding and
   qualification records fail-closed until the dedicated independent ledger is
   refreshed; neither group may be hidden by a status relabel or universal string
   cast.
4. The pinned OVAL Self-Assertion corpus has been converted through the Go
   path: 146/167 Definitions converted and 21 held, with source-hash-bound hold
   causes durable in `docs/evidence/issue83/oval-self-assertion-go-conversion-20261211-v3.json`.
   The digest-scope smoke is recorded in
   `docs/evidence/issue83/schema-digest-scope-smoke-20261211.json`; it proves
   the execution closure is supplied at the RI boundary without replacing the
   complete converter family digest. A platform-scoped Definition smoke is
   recorded in `docs/evidence/issue83/oval-self-assertion-ri-definition-smoke-20261211.json`;
   63 agnostic/Linux/UNIX Definitions executed, but 83 platform-specific
   Definitions remain unexecuted and the observed 56 unresolved/mismatched
   rows remain qualification holds. Full pinned RI execution and reconciliation
   remain pending.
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

## Immediate Self-Assertion checkpoint after independent review

| Item | Implemented | Semantically qualified | Runtime qualified | Current disposition |
|---|---:|---:|---:|---|
| RI #439 titled Variable dependency planning | No Tools workaround | No | No | **External RI hold**: generic RI fix and permanent regression required; valid `title` must remain accepted under strict decoding |
| RI #440 binary32 arithmetic comparison | No Tools workaround | No | No | **External RI hold**: normative 0.4.1 float contract and RI regression required; converter must not round/cast authored operands |
| 33 valid converted agnostic Definitions | Yes; source expectation manifest and fail-closed gate | Source expectation manifest verified; conversion evidence retained | No | Await a clean RI build with no temporary patch; target is 33/33 exact agreements |
| Five binary lexical Definitions | Explicit source-invalid exclusion ledger | Normative OVAL lexical hold documented | No | Preserve original source; corrected fixtures/upstream correction tracked separately |
| Four corrected converter semantics in full STIG corpus | Independent source inventory | Source-shape inventory only | No | `docs/evidence/issue83/stig-source-regression-audit-20261211.*`: 66 archives, 56 unique multi-check Rules, 7 unique Rule IDs (14 archive-level links) linked to nested negation and 203 unique Rule IDs (406 archive-level links) linked to significant whitespace; no typed-IP or missing-datatype local Variables were present in this corpus |
| 56 one-OVAL/two-OCIL Rules | Complete hierarchy audit plus generic QName-aware choice lowering | Source hierarchy and hold categories verified; native choice equivalence not proved | No | 112 archive records collapse to 56 unique package-local Rules: 47 owner-excluded, 7 source-binding, 2 schema-mapping; no manual-only partial output |
| Platform fixture setup/cleanup | Isolated Linux/Windows staging script hashes and extracts authoritative support files; no implicit host mutation | Manifest/hash and traversal-negative tests | No | Actual host install and platform RI qualification remain separate |
| Permanent conversion/execution harness | Go conversion and RI-owned source-pinned runner documented | Conversion/source gate covered; runtime lane pending | No | No temporary RI patch may be used as qualification evidence |

The prior 63-Definition result remains diagnostic because its RI binary used a
temporary title-decode patch and therefore cannot satisfy the current runtime
qualification boundary. Historical counts remain provenance only; they are not
reclassified as PASS by changing a mutable status field.
