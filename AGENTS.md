## MANDATORY ALL-TASK CODEX SELF-AUDIT — OWNER POLICY 2026-11-21

Before claiming ANY SCAP-NG engineering task complete, perform an adversarial semantic self-review and correct defects: verify normative sources and actual inputs/outputs, challenge expectations independently of generators, use negative and mutation/metamorphic tests, reconcile source pins and current-head CI, and report explicit unqualified holds. A green test suite alone is not sufficient. Read and follow the shared [standing quality gates](https://github.com/vanderpol/scap-ng/blob/main/docs/engineering/CODEX-QUALITY-GATES.md). Human independent review still follows. This adds a mandatory step without superseding existing security, single-version, or prompt-mainline merge policies.

---

# PERMANENT OWNER MANDATE — SCHEMA-FIRST, LOSSLESS SCAP 1.4 → SCAP-NG (2026-11-19)

**This is the converter project's controlling technical objective.** It supersedes any older content-first, sample-driven, blocker-count, historical-PR or conversion-percentage tasking below. It complements the owner-directed mainline integration policy (preserve tested work promptly, but never claim a release based on unproved conversions).

> **Engineer a deterministic, general translator that preserves the complete in-scope, nondeprecated SCAP 1.4 source language and semantics in the single active SCAP-NG 0.4.1 language.** A corpus-green conversion is an acceptance sample, **not** evidence that the language is covered.

## Normative sources, not benchmark content, define requirements

1. **Start from XML Schema, Schematron and normative semantics—not from STIG examples.** Enumerate the pinned original OVAL XSD inheritance/extension/restriction, imports/includes, substitution groups, abstract elements, choice/sequence, attributes, defaults, nillability, type constraints, and deprecations. Include embedded Schematron and documented evaluation semantics that XSD alone cannot express. Apply the same source-first method to XCCDF 1.2 (Rule, Group, Profile, Value, check-export, applicability), CPE, OCIL and SCAP datastream semantics. Enumerate separately by source dialect/version; legacy OVAL CPE 5.11.2 must not be assumed identical to OVAL 5.12.3.
2. **Authoritative OVAL pin:** `OVAL-Community/OVAL@2f140ee5c5dd1ed9606fcd5afc301f6baeb48706` (OVAL 5.12.3, 54 XSD files). [Canonical schema-first coverage Issue #80](https://github.com/vanderpol/scap-ng/issues/80) owns the source-language coverage gate. [Canonical PR #81](https://github.com/vanderpol/scap-ng/pull/81) introduces the read-only grammar inventory. It is a first-pass declaration inventory, **not** proof that every field, state, function or runtime contract is mapped. **Do not equate unmapped source declarations with confirmed defects:** classify official deprecations, scope and aliases first.
3. **Maintain a comprehensive normative source→native crosswalk.** For every in-scope nondeprecated Test/Object/State/Item family, field/attribute, option/default, type, behavior, nested Object Set/Filter, Variable source/function/composition, checks/cardinalities, logical operator, reference, status, Profile/applicability/Input construct: record the original QName/XSD pointer, Schematron/prose meaning, exact source revision, canonical JSON Schema pointer and semantic mapping, converter function, validation, RI obligation, and evidence. Source constructs absent from the 65 STIGs **still require a disposition**. Source metadata maps are *not* complete because a mapping file exists.
4. **Separate specification, representability, implementation and proof.** Explicitly classify each feature as native-representable / canonical-language gap / converter adapter gap / runtime-or-collector gap / deprecated (with official version, replacement and original source evidence) / source-invalid / owner-explicitly-excluded / not-yet-proved. The presence or absence of a collector does not determine whether the native grammar is expressive. Unknown or partially mapped cases are **holds**, never silently converted. Do not invent new deprecations or treat a deprecated alias as though every operation sharing its name is deprecated.
5. **Design general native semantics before recovering individual Rules.** Preserve all nondeprecated source behavior: nested and directional Sets, include/exclude Filters at the correct stage, dynamic Variable Objects and multiple/ordered values, expression composition, typed literals and explicit source-defined conversion, record-valued State fields, status and incomplete-population propagation, original defaults and cardinalities, Boolean grouping, XCCDF input/profile/applicability inheritance and evidence/provenance. Reuse approved generic native constructs; do not add per-benchmark fixes, hardcoded Values, fake Items, implicit casts, altered XML or invented manual fallbacks. If canonical 0.4.1 cannot express a valid in-scope source construct, create a minimal owner-reviewed canonical requirement and coordinate Tools, RI and VS Code instead of quietly dropping it.
6. **Generate conformance from normative source grammar.** For every distinct supported production, legal choice, enum/default, field/attribute, function and semantic boundary, generate minimal original-XSD/Schematron-valid positive and invalid negative witnesses plus independently specified expected outcomes. Use bounded pairwise/targeted partitions for combinations rather than claiming exhaustive enumeration of all XML documents. Test original XML validity, source AST fidelity, native JSON Schema + semantic validation, deterministic YAML/JSON, nested graph/reference integrity, explicit negative holds, and RI/SCC behavior where available. Never infer runtime equivalence from source parsing or schema-valid output.
7. **Use the signed 65-benchmark archive set and the standalone OVAL Self-Assertion corpus only for regression and real-world qualification.** Preserve all original Rule/Definition/Test IDs, hashes, source dialects and manifests; compare same-denominator status by source identity and full exact pinned provenance. A new Rule blocker is a sign of a previously untested *language-level* contract; root-cause the source grammar and crosswalk first, then write a reusable source-valid regression. Do not use corpus counts to decide what features are required.
8. **Do not declare the converter done merely because blocked Rules reach zero.** A release claim of “lossless for in-scope nondeprecated SCAP 1.4” requires 100% **accounted-for** source-language grammar (with transparent approved exclusions), zero silent semantic drops or unsupported source features falsely labeled converted, passing independently sourced conversion semantics, and separate runtime/RI parity status. Report distinct metrics for (a) language features specified/dispositioned, (b) native representability, (c) converter source parity, (d) complete benchmark/standalone source accounting, and (e) runtime execution equivalence. Current historical converted/blocked/manual counts are *diagnostics*, not this acceptance criterion.
9. **Guard the primary mission against context loss in every Codex session.** Before changing converter code, read **this mandate**, canonical #80, Tools [release #71](https://github.com/vanderpol/scap-ng-tools/issues/71), live 0.4.1 schema, actual head/CI and the coverage crosswalk. State which normative source rule is being implemented, native mapping, generic tests, schema/RI impact, and remaining language-level gaps in the issue/PR receipt. Do not pivot to single-Rule blocker chasing, a second converter, old 0.4.0 grammar, outdated pinned snapshots or content-specific hacks without documented owner approval.

**Priority when deciding work:** normative schema/semantic audit → native-language gap closure → generic deterministic converter → generated source conformance → full corpus regression → qualified downstream RI/editor content. The active canonical SCAP-NG authoring version is **0.4.1 only**. Historical 0.4.0 remains in Git archives and must not be used for new production authoring or new editor builds.

**Coordination:** Tools owns converter; canonical `scap-ng` owns language; RI owns execution; VS Code owns authoring. Do not interrupt current RI work to perform this schema-first converter audit; request a bounded checkpoint/pause only when the owner directs. Keep real outstanding PR integrations and release gates visible.

---

## MANDATORY BRANCH AND PR LIFECYCLE — OWNER POLICY 2026-12-07

Before editing this repository, the agent **must audit the live repository state**:
fetch the current `origin/main`, enumerate open and recently merged PRs, inspect
all relevant branch heads and ancestry, check for stale or conflicting work, and
confirm that the proposed change is not already implemented on `main` or in an
existing PR. Never begin from a stale local branch or create a duplicate
implementation because another branch was overlooked. Record the reviewed base
SHA and relevant PR/branch dispositions in the task receipt.

After a bounded change is tested, the owning agent must promptly integrate it
into `main` through the repository's normal review/merge path. Verify that the
exact tested commit is reachable from `origin/main`; do not leave a tested fix
in an indefinitely open branch or PR. Once reachability is verified, delete the
merged remote branch and close/archive the corresponding PR when appropriate.
Delete stale or superseded branches only after proving their unique work is
reachable or explicitly documenting why it is superseded. If a qualification or
owner decision requires a temporary hold, label the PR/branch with the exact hold,
owner, and next action rather than silently accumulating branch debt.

This lifecycle applies to converter code, tests, documentation, generated-content
receipts, and cross-repository integration work. It does not authorize bypassing
branch protection, skipping review gates, rewriting history, or deleting evidence.

## MANDATORY CONVERSION GATE — OWNER POLICY 2026-12-07

A converter invocation is not successful merely because the process exits zero or
creates YAML/JSON files. The bulk converter intentionally supports diagnostic
partial output, so a partial output tree must never be passed to package
assembly, RI build, signing, or native qualification without an explicit
conversion gate.

For every content regeneration:

1. Start from freshly reviewed Tools `main`, the exact canonical 0.4.1 schema
   pin, and the exact source archive/hash. Record all three before conversion.
2. Use `--inventory-only` only for discovery; it produces no executable content.
   Use strict mode only when the source is expected to satisfy the strict
   source admission contract. Use `--recover-native` for owner-reviewed native
   recovery candidates, including the approved source-invalid OVAL path-recursion
   recovery. Never silently switch modes. Record the exact command and mode in
   the generation receipt.
3. Treat every `blocked`, omitted, conversion warning, source Rule-count
   mismatch, missing source identity, schema/semantic validation error, or
   capability-count regression as a conversion failure until an existing
   reviewed disposition proves it is intentional. The converter must stop the
   release pipeline at that point; do not build RI or run native qualification
   against the partial tree.
4. Compare the new coverage and source trace with the previous accepted
   disposition by original source Rule/Test identity and source hash. A Rule
   previously converted must not become blocked or disappear without a failed
   gate and an explicit reviewed disposition. Check capability counts for the
   affected platform (for example, `windows.file`) before packaging.
5. Only after the gate passes may the package adapter create `.scapng`
   packages. Validate package member/crosswalk counts, signatures, hashes, and
   trusted roots, then smoke-load the extracted packages with RI before any
   Windows/Linux qualification. A bad content release is not repaired by a
   newer scanner binary.

If the selected source genuinely contains an unsupported or source-invalid
construct, preserve the original source and emit the bounded diagnostic and
provenance warning, but fail the release gate unless that exact Rule/construct
was already present in the reviewed allowlist. Never hide the issue by editing
source regexes, dropping Tests, or treating a successful partial conversion as
complete.

## MANDATORY CONVERTER RELEASE SYNCHRONIZATION — OWNER POLICY 2026-12-07

Every merged change that can alter converter behavior or emitted authoring/package
bytes requires a new corresponding content release candidate in
[`vanderpol/scap-ng-content`](https://github.com/vanderpol/scap-ng-content). This
includes converter code, source mappings, semantic admission, output layout,
provenance generation, schema-driven lowering, and converter configuration that
changes generated YAML or JSON. A documentation-only or test-only change that
provably cannot affect emitted content is exempt, but the task receipt must state
why.

The synchronized update must regenerate the affected content (or the full pinned
corpus when the change is global), validate YAML/JSON pairing and package
admission, produce `.scapng` archives, and publish a content manifest recording
the exact Tools commit, canonical schema pin, source pin, authoring hashes,
package digests, archive hashes, conversion dispositions, and qualification
holds. The content release must remain explicitly unqualified or draft when
native RI/editor execution, signing, licensing, or source-equivalence gates are
not complete. Never silently let RI or the editor consume stale generated
content after a converter update.

The converter PR receipt must link the matching content release candidate or
explicitly record the bounded hold and owner of the regeneration. Content
regeneration must not modify signed source files or claim runtime/SCC
equivalence from conversion alone.

## OWNER-DIRECTED MAINLINE INTEGRATION POLICY — 2026-11-17 (takes precedence over older PR workflow)

The owner prioritizes **preserving implemented pre-alpha work in `main`** over accumulating open draft PRs. `main` is the active **development** baseline, not a claim of product readiness. This overrides older instructions to keep all development draft-only; security, source/provenance checks, test honesty, canonical version coordination, and release gates still apply.

- **Default: commit tested, reviewable increments promptly to `main`**, or open a short-lived PR targeting `main` and merge it at the end of the bounded task. Do not leave an implementation PR indefinitely unmerged just because broader runtime qualification is outstanding; document those known holds separately.
- **Maximum one dependent PR above a main-targeted integration PR** (stack depth two). Exception only with an explicit owner-approved dependency and a named consolidation date. Never start another stacked implementation when current stacked work could be integrated.
- **Check existing work before coding:** inspect `main`, open PR bases/SHAs and previous implementation before implementing a feature. Reconcile rather than duplicate. Every implementation must have a pushed commit, visible PR/merge receipt, tests/results, and disposition of related older PRs.
- **Merge promptly; review debt every working session:** inventory open PRs; for any older than 3 days, decide merge, repair, or explicit supersession. Treat more than five unmerged implementation PRs in one repo as an integration stop signal, not permission to begin more work.
- **Preserve ancestry when consolidating:** prefer merge commits over squash for long preexisting stacks, so Git commit reachability demonstrates what is in `main`. Never close or delete a branch merely because a newer PR exists; first verify the exact work is reachable or consciously superseded, record the evidence in PR comments, and retain divergent fixes.
- **No false green:** failing CI, pinned schema mismatches, external equivalence holds, and missing real-execution receipts remain visible open defects. A pre-alpha merge can be owner-authorized with such holds; a release qualification cannot. Do not disable tests/checks or fabricate evidence to get the merge through.
- **No silent cross-repo drift:** after changing canonical language, propagate exact schema digests to converter, RI and VS Code as a separate tracked integration issue. Avoid ad hoc pinned snapshots or parallel active versions.

Current integration checkpoint: **Converter 0.4.1 integrated via #73**. Read live GitHub state before acting; all older PR-specific SHA instructions are historical.

---

# AGENTS.md — SCAP-NG Tools autonomous converter and conformance handoff

## Historical implementation handoff (2026-11-14; subordinate to permanent mandate above)

Work autonomously on **the single owner-selected flat SCAP-NG 0.4.1** schema contract. See canonical [scap-ng#66](https://github.com/vanderpol/scap-ng/issues/66), converter [Issue #59](https://github.com/vanderpol/scap-ng-tools/issues/59) and current draft [PR #62](https://github.com/vanderpol/scap-ng-tools/pull/62), HEAD `eb03a8aaaa000a9486f2575e841cb79d5a01e49b` as of 2026-11-14. Its canonical source pin in the current stack is `aece827964c785be77b088c3c61255a2d07fd9a9`, Assessment-family SHA-256 `578315d1e00bd39449ed597ed3d39555384276bd36198a54ca0b1e3c17e72829`; verify the actual exact-head pack/release ledger before repinning. PR #65 of canonical is still draft. No active 0.4.0 fallback, alternate semantic pack, 0.3 syntax, hidden casts or a new generic OVAL-function envelope. Preserve historical source and goldens under Git/archive.

The owner wants **working end-to-end core features and 20–30 native gatherers in the RI**. Tools owns deterministic **fast conversion and authoring**, never scanner evaluation. Do not stop real RI work to inflate regression/audit numbers. Agents should not ask for permission after every routine commit; implement small source-preserving conversion increments, push draft PRs and proceed until a genuine owner decision is required.

## Mandatory conversion semantics

- Convert SCAP 1.4 source Benchmark/Rule and standalone OVAL 5.12.3 to native SCAP-NG 0.4.1, preserving source XML/check/Definition/Test IDs, dependencies and provenance. Original Rule policy and Assessment testing are separate. Prefer automated OVAL when OVAL+OCIL coexist, retaining OCIL as nondefault manual alternative. OCIL-only Rules -> manual Assessment. Four SQLEXT-dependent SQL benchmarks' 209 Rules remain excluded by owner decision. Obsolete source constructs do not become fake native equivalents or disappear silently.
- Historical PR #62 reported **8,892 source Rules; 6,732 converted/unverified; 507 blocked; 1,653 manual-only**; **do not use these outdated numbers as a current release status or as the target language's scope**. These are authoring/conversion counts, not scanner or SCC equivalence. Record independently validated outputs, semantic holds and all blocked reasons separately. Reconcile versioned old/new ledger and never promote schema validity into runtime proof.
- Preserve actual Variables, ordered multivalues, nested `concat`, `unique`, `merge`, `count` and source object/field references; no declaration-level datatype in approved native Variables, no coercion of numeric-looking source strings. Source expressions `foreach`, `else_if`, `values`, `regex_capture`, Set/Filter and arithmetic/legacy forms must map only when approved native semantics truly cover them; else explicit hold with source pointers. Do not silently discard entire source Tests or replace source collection with manual procedure without review.
- Real **CPE/platform applicability and shared applicability Assessments** must be converted as executable authored resources and correctly referenced by Rules/Benchmarks; no empty catalogs or hardcoded fixtures claimed as working. Profiles: Rules enabled by default, allow profile disable/re-enable. Preserve remediation, original Rule XML, input bindings, manual responses and publisher metadata.
- Full-65 corpus generation must be a **deterministic runnable script**, not repeated long AI editing sessions. Pin source ZIP/SHA and exact canonical converter/pack revisions; repeat generation and compare hashes. Large artifacts belong in evidence/Actions artifacts, not bloated commits. Validate JSON/YAML and produce per-Benchmark reproducibility receipts. Never silently update production content because schema changed.
- Maintain a clean audit of source->native edge cases and independent source test expectations (e.g. 0.3 304-vector historical evidence where relevant, without importing 0.3 grammar). Changed canon requires coordinated docs/metadata/pins, not a converter-only workaround.

## OVAL SCAP Self-Assertion breadth is a mandatory source-test index

Pinned original upstream `OVAL-Community/SCAP-Self-Assertion@e3538595c5083b9c34d937a81d319234df9bbfaa`, `SCAP_1.4/OVAL_Test_Content/`. It samples a large **breadth** of source language features, but examples often exercise only one shallow path. Tools [PR #62](https://github.com/vanderpol/scap-ng-tools/pull/62) reports **144 XML, 168 Definitions, 803 Tests** for its standalone-source accounting; independently recount per directory and distinguish older subset totals (76 Definitions/462 Tests). Preserve transitive `extend_definition`, duplicate IDs/collision scope, checks, `var_check`, Object/State/Variable refs, original XML SHA-256 and fixture identities.

- Export a fast machine-readable `tests.jsonl` / Definition index with original Test/Definition IDs and source file hashes; include all original source capabilities/functions, not just currently converted/executed examples. Join source to native output via Test ID **plus XML SHA**, preserving `conversion_status`, `native_test_ids`, `schema_validated`, and `qualification=not_run` unless RI/reference scanner actually ran.
- For every feature family provide source-witness count, native expression/selector mapped, unsupported/blocked reason and missing coverage; do not count one passing source Definition as full operator conformance or a proof that its nested Tests independently returned true.
- Source expected-result authority: structured metadata first, explicit source title/description next, README default true only if unspecified; explicit exceptions false/unknown/error/not_applicable must not become true. Original Test 180 source expected true is independently derived, but native RI production still holds unsupported regex execution; no fake success.
- Shared support.zip /opt-path fixture staging occurs in RI; never edit original XML or assume path substitutions preserve path-regex semantics. Comparison against actual OVAL/RI outcomes is post hoc. Expected answers must not reach evaluator inputs.
- The native normative docs must be understandable without OVAL; OVAL mapping and source trace live in separate compatibility documentation.

## Boundaries, delivery and proof

`scap-ng` owns normative 0.4.1 schemas/semantics, `scap-ng-tools` conversion, `scap-ng-ri` scanner/collector/scale, `scap-ng-vscode` YAML-preserving authoring. Do not mutate another repo, private research dependency or frozen historical corpus. For implementation start at exact current PR stack, read related Issues, inspect worktree and existing tests/fixtures, then make a cohesive executable PR. A real incompatibility should be a pinned issue and explicit hold, not a silent conversion success. Do not merge/release or change owner-approved grammar without approval.

A good converter receipt states actual Rules/Tests converted and source feature families covered, validated schema SHA, emitted source IDs/hashes, loss/unsupported reasons, deterministic generation commands, downstream scanner execution status **not proved**, and remaining semantic decisions. Passing tests count only as secondary validation.

