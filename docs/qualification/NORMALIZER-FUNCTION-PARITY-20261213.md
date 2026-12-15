# Python-to-Go normalizer function parity audit

**Contract:** SCAP-NG 0.4.1, pinned canonical commit
`2d983fcbd7b2367d567ca8ccc689a378d08905e4`.

This is a function-level differential audit, not a claim that the historical
Python implementation is normative. The Python reference is the implementation
in `vanderpol/scap-ng-research/tools/scap_ng_repo_normalizer.py` at the locally
reviewed research checkout; the Go implementation is `cmd/scapng-normalize`
on this branch. Historical Python policy-normalization code is excluded.

## Function-by-function matrix

| Historical Python function/behavior | Go implementation | Status and disposition |
|---|---|---|
| `canonical_json`, `digest` | `mustJSON`, `hashBytes`, `semanticAssessmentFingerprint` | **Matched for executable fingerprints.** Go disables HTML escaping and uses sorted JSON map encoding; the fixture test covers `<`, `>` and `&`. |
| `load_yaml`, `dump_yaml` | `parseNativeDocument`, `marshalNativeDocument` | **Equivalent semantic input, deliberately different output surface.** Go validates JSON/YAML pairs and preserves numeric types; it does not promise Python's PyYAML byte layout. |
| `normalize_value` | `normalizeAssessmentValue` | **Matched allow-list.** Root metadata and the six recursive source identity fields are excluded; arbitrary `source_*` keys are retained. |
| `assessment_fingerprints` | authoring fingerprint pass | **Matched population and exact groups:** 1,122 groups and 2,944 avoided instances on the 66-package corpus. Go fingerprints both JSON/YAML representations but collapses them as one logical source for promotion. |
| `safe_name`, `readable_slug` | `authoringSlug`, compiler `safeMember` | **Matched intent; bounded differences.** Go additionally enforces the native 64-byte ID and bundle path limits. |
| `neutralize_shared_title`, `shared_assessment_base_name` | `neutralizeSharedTitle`, `sharedAssessmentBaseName` | **Implemented and adversarially tested.** Test-title preference, platform-neutral labels, deterministic sorting and capability fallback are aligned. Python's `ng.shared.` ID prefix is not schema-valid under the frozen 0.4.1 pattern; Go correctly retains the schema-safe `ng-shared-` prefix and records this as an intentional correction. |
| `concise_shared_filename`, `shared_assessment_category` | `conciseSharedFilename`, `sharedAssessmentCategory` | **Implemented.** OS/subject is navigation-only; verified consumer families may refine a generic capability, never applicability or executable semantics. |
| `collect_corpus`, `rule_refs`, `applicability_refs` | native discovery and recursive reference collection | **Equivalent graph scope with a deliberate adapter.** Go consumes the JSON/YAML native pair layout and recognizes all canonical `assessment` references, including dependency references; Python consumes the historical `benchmark.yaml/rules/assessments` layout. |
| `validate_normalized_repository` | `authoringModelClosure`, package/compiler closure checks | **Stronger package boundary.** Go validates the authoring graph before publication and independently resolves it into each self-contained bundle. It does not reproduce Python's path-oriented report shape. |
| `rewrite_rules`, `rewrite_applicability` | `rewriteAssessmentReferences` | **Semantically covered, broader implementation.** Go rewrites canonical Assessment reference fields recursively, then schema-validates changed documents. It does not rewrite arbitrary text or IDs. |
| exact duplicate promotion | `applyAuthoringNormalizations` | **Matched at authoring scope.** Distinct logical source instances may be shared across Benchmarks; same-ID JSON/YAML pairs are not promoted by themselves. Conflicting same-ID bodies fail closed. |
| near-duplicate Assessment queue | `authoringNearDuplicates` | **Matched review-only policy.** Shape groups and literal abstraction are advisory; no near duplicate is merged. |
| `near_rule_candidates` | `authoringRuleCandidates` | **Intent matched; historical count not numerically identical.** Go supports canonical `namespace/text` identifiers and legacy `scheme/value`; Python's historical analyzer only reads `scheme/value` and can emit false absent-identifier matches. The canonical-schema correction is retained as an explicit difference. |
| persistent fingerprint cache | `loadAuthoringFingerprintCache`, `writeAuthoringFingerprintCache` | **Matched behavior.** Go reads the historical cache format and writes a stable version. Go keys JSON/YAML files separately because both are validated source representations; logical reduction counts remain identical. |
| dry-run / transactional rewrite | Go `--write` staging and atomic rename | **Matched and fail-closed.** No destination is replaced until validation and graph closure pass. Existing destination refusal is stricter than the historical default. |
| machine-readable report/change manifest | Go report plus `authoring-normalization-manifest.json` | **Implemented.** Go records aliases, shared IDs, source hashes, consumers, profile provenance, cache counts and closure status. |
| historical `scap_ng_content_compiler.py` path resolution and ZIP emission | `internal/authoringcompile`, `cmd/scapng-compile` | **Separate 0.4.1 compiler boundary.** It resolves shared IDs, validates dependency closure, hashes members and emits deterministic self-contained bundles. Historical experimental CMS/test-certificate behavior is intentionally not part of normalizer parity; signing remains separate. |

## Matched corpus result

The adapter-normalized Python and native-pair Go runs used the same logical
66-package corpus: 8,581 Rules, 15,728 logical Assessment instances and 31,456
JSON/YAML Assessment files in the Go representation. Both identified 1,122
exact groups, avoided 2,944 duplicate logical instances and retained 12,784
logical definitions after exact normalization.

The historical Python normalizer and compiler regression modules passed 24 tests in the reviewed checkout. This verifies the differential baseline, not canonical language authority.

The representations are not byte-identical: Python's adapter is YAML-only
(24,441 files / 58,410,400 bytes), while Go validates JSON and YAML pairs
(49,015 files / 891,277,040 bytes in the captured source tree). This is why
runtime and byte-size measurements are reported with the layout and file count,
not presented as a language-only speed claim.

## Remaining differences requiring explicit qualification

1. Python's historical report is path-oriented; Go's authoring manifest is
   identity/provenance-oriented and compiler manifests are package-oriented.
2. Go's broader recursive Assessment-reference rewrite must remain covered by
   schema fixtures so future metadata fields cannot accidentally become graph
   edges.
3. The Python compiler's signing/test-certificate path is not a normalizer
   feature and is intentionally replaced by the separate Go compiler/signing
   boundaries.
4. Neither implementation proves native RI result equivalence. Rule-level
   semantic retention and unnormalized-vs-normalized RI comparison remain open
   qualification work, not replacement criteria satisfied by this matrix.
