# Schema-first Go converter and normalizer plan

**Date:** 2026-12-11  
**Repository:** `vanderpol/scap-ng-tools`  
**Starting main:** `7d604c13fbc8ba8012bf4e193411144f73485909`  
**Working branch:** `codex/schema-first-go-converter-plan-20261211`

## Implementation checkpoint — 2026-12-11

The working branch now has a profile-directed lowering slice: embedded OVAL
components are indexed with inheritance and duplicate-ID holds; mapped
Test/Object/State closures lower to native Assessment and Rule JSON; source
constant/local Variables, Object set/filter forms, file traversal behaviors,
check-export Input bindings, and CPE applicability provenance are retained
where the 0.4.1 schema can represent them; non-OVAL checks produce traceable
manual Assessments; and a source-linked native Benchmark graph is emitted. Native
JSON is validated offline against the pinned local schema `$id` graph and
package artifacts are written atomically by bounded workers. This remains
partial: external component resolution, unsupported variable functions and
field semantics, complete Group/Profile/Value semantic lowering, executable applicability
Assessments, external component closure, and semantic/RI parity remain held. The independent reverse-XML probe reports
those omissions rather than claiming equivalence.

## Decision requested

Build the next converter as a standalone Go implementation in
`scap-ng-tools`. It must be a profile-driven, schema-first translator and must
not import, invoke, or reproduce the existing direct/observation converter
runtime.

The existing Python/direct implementation and existing 0.4.1 output files may
be retained as historical evidence or read-only comparison fixtures, but they
are not dependencies, semantic authorities, or execution paths for the new
converter.

## Non-negotiable boundaries

1. **No direct/observation logic.** The new Go module must not import or call
   `direct04`, `_v04_runtime`, `manual04`, observation helpers, benchmark-specific
   adapters, or an external research checkout. CI will reject references from
   the new Go tree to those paths.
2. **Schema-first, not example-first.** Requirements begin with the pinned
   source XSD/Schematron/normative semantics and the canonical SCAP-NG 0.4.1
   schema/profile. The 65--100 benchmark corpus is regression evidence, not the
   definition of the supported language.
3. **No implicit semantic repair.** No universal string casts, fake Items,
   hardcoded Values, invented manual fallbacks, silent field drops, or
   benchmark/Rule-ID special cases.
4. **Fail closed.** Every source construct receives a disposition: converted,
   converted-with-explicit-hold, manual-only, unsupported, source-invalid, or
   blocked. An unsupported construct must never be labeled converted.
5. **Separate proof boundaries.** Schema validation, source-to-native semantic
   equivalence, RI execution, and scanner/evidence qualification remain
   separate statuses.
6. **Versioned profiles.** The first profile is the exact active SCAP-NG 0.4.1
   profile. A future 0.5.0 profile is additive/versioned and must not silently
   reinterpret 0.4.1 documents.

## Proposed architecture

```text
SCAP 1.4 XML + source manifests
              |
              v
  namespace-aware lossless source AST
              |
              v
  resolved source graph and provenance index
              |
              v
  typed, version-neutral conversion IR
              |
              v
  schema/profile-directed lowering
              |
              v
  native SCAP-NG document graph
              |
              +--> JSON Schema and semantic validation
              +--> deterministic YAML/JSON emission
              +--> XCCDF 1.2 compatibility sidecar
              +--> source-to-native receipt and diagnostics
```

The profile is more than JSON Schema. It contains or references the generated
machine-readable contracts for source QNames, capability mappings, datatypes,
cardinalities, defaults, operators, functions, selectors, applicability,
variable composition, and unsupported/hold dispositions. The Go engine is
generic over those contracts; it must not contain a second handwritten
capability registry.

Suggested layout:

```text
cmd/scapng/
pkg/converter/
pkg/normalizer/
internal/source/
internal/ir/
internal/profile/
internal/lower/
internal/validate/
internal/diff/
internal/receipt/
profiles/0.4.1/
conformance/source-witnesses/
```

One binary should expose `convert`, `normalize`, `diff`, `validate`, and
`profile inspect` subcommands. The Go library must be usable without VS Code.
Assessment Studio will consume the binary/library and structured diagnostics;
it will not own conversion semantics.

## Converter versus normalizer

These are intentionally separate operations:

- **Converter:** source SCAP/XCCDF/OVAL/OCIL -> native SCAP-NG.
- **Normalizer:** native SCAP-NG -> semantically equivalent deterministic
  native representation, with graph/reference and ordering rules supplied by
  the profile.

The normalizer must not be a general-purpose fixer. It must validate before
rewriting, emit a complete diff/receipt, and require an explicit write mode.
Assessment Studio's lossless editor remains responsible for comment- and
source-preserving document edits; the normalizer must not be inserted into
ordinary editor save operations.

### Compile and signing boundary

Compilation and digital signing are later, separate stages:

```text
source -> convert -> normalize/validate -> compile -> canonical JSON bundle
                                                     |
                                                     v
                                             sign exact bundle + manifest
                                                     |
                                                     v
                                             verify before RI execution
```

The converter produces authoring content, provenance, compatibility sidecars,
and explicit qualification statuses. It must not contain signing keys, invoke a
signing service, or claim that schema-valid authoring content is executable.

A separate compiler/package builder consumes validated native content and emits
a deterministic executable SCAP-NG JSON bundle. The compiled bundle should
include or hash-bind the native content, schema/profile pack, compatibility
sidecar, source manifest, compiler version, and build inputs. Compilation must
fail closed on schema/profile mismatch or unresolved blocking diagnostics.

A separate signing tool or release service then signs the exact canonical bundle
bytes plus its manifest. The signature authenticates artifact provenance and
integrity; it does not assert compliance PASS/FAIL or scanner equivalence.
Private signing keys must never be present in the converter, Assessment Studio,
content authoring workspace, or ordinary CI test jobs.

The signing service must support interchangeable credential backends behind one
signing interface:

- **Smart card/HSM:** PKCS#11 or the approved platform crypto provider, signing
  with a non-exportable token key and selecting the certificate/key by an
  explicit slot or key identifier;
- **software certificate:** PEM plus protected key, PKCS#12/PFX, or an approved
  operating-system certificate store, with passwords supplied through an
  interactive secret provider or secret manager rather than command-line
  arguments or receipts.

Both backends must produce the same canonical signature-envelope contract and
bind the certificate chain, signing-certificate fingerprint, algorithm, key
identifier, payload digest, and manifest digest. The private key must never be
copied into the bundle or emitted in logs. Smart-card access should be isolated
in the signer process so the compiler and converter can remain key-agnostic.

The cryptographic envelope format, algorithm allow-list, certificate key-usage
policy, trust-root distribution, expiration/revocation behavior, and offline
verification policy are separate security decisions. If X.509 interoperability
is required, the selected envelope must carry the certificate chain without
requiring the RI to export or access a private key.

The RI verifies the signature, trust root, artifact digest, compiler/profile
compatibility, and any signed sidecar before execution. Unsigned development
bundles may be used only in an explicitly unqualified development mode. If the
compatibility sidecar is distributed separately, its digest must be included in
the signed manifest and the RI must reject a mismatched sidecar.

The exact compiler/signing ownership and cryptographic format are a separate
cross-repository contract. The converter plan owns the handoff manifest and
integration tests, not the compiler or release signing implementation.

## Efficiency and concurrency design

Performance must be measured by phase rather than guessed. Every run records
wall time, CPU time, peak memory, input bytes, output bytes, cache hits, and
counts for:

- archive discovery and I/O;
- XML parsing and source AST construction;
- reference resolution and graph indexing;
- schema/profile loading;
- lowering;
- native validation;
- normalization;
- serialization and hashing.

The initial execution design is:

1. Load and verify the immutable profile once.
2. Parse each source archive once and retain a typed immutable AST.
3. Build a dependency graph and schedule independent Benchmarks concurrently.
4. Within a Benchmark, schedule independent Rule/Definition closures only
   after shared indexes are complete; do not oversubscribe the machine.
5. Use a bounded worker pool, configurable concurrency, and a serial mode for
   debugging and reproducibility checks.
6. Cache only content-addressed, immutable stages. Cache keys include source
   bytes, source manifest, profile/pack hashes, tool build, and options.
7. Sort all emitted identities and fields according to profile rules. Parallel
   execution must never change output bytes or receipt ordering.
8. Write each result to a temporary destination and atomically publish only a
   complete result. Preserve sibling diagnostics when one worker fails.
9. Make full normalization an explicit phase. Do not assume it is cheaper than
   conversion; benchmark conversion and normalization independently on the
   same 65--100 benchmark set.

The first performance target is not a premature throughput number. It is
linear scaling with benchmark count, bounded memory, reproducible output, and
no worker-induced semantic differences. A benchmark report will establish
whether normalization is the dominant cost before optimization work begins.

## Differential and conformance strategy

Existing 0.4.1 files are comparison baselines, not normative truth. For every
source Rule/Test/Definition, the new tool produces a row containing:

- original source ID, QName, source file hash, and source location;
- profile and schema pack identity;
- conversion status and native IDs;
- source feature families exercised;
- native output hashes;
- diagnostics and unresolved holds.

The differential harness compares, in order:

1. source identity and provenance preservation;
2. graph/reference closure;
3. native schema validity;
4. typed semantic IR equivalence;
5. normalized native equivalence;
6. byte equality only where byte stability is an explicit contract.

Every difference is classified as formatting/order, expected normalization,
semantic change, missing/extra content, datatype/cardinality change, or
unsupported/held behavior. There must be no unexplained source-ID loss.

### Independent reverse-XML conformance probe

A separate, non-production conformance tool will optionally perform a bounded
reverse projection:

```text
SCAP source XML -> native SCAP-NG -> SCAP 1.2/OVAL XML
```

This probe is useful for detecting illegal XML choices, namespaces,
cardinalities, datatypes, and loss in representable constructs. It must not be
called by the converter, must not reuse converter lowering code, and must
validate reconstructed XML against authoritative XSD/Schematron independently.

The probe reports one of:

- `exact-roundtrip`;
- `semantic-roundtrip`;
- `representable-but-normalized`;
- `expected-noninvertible`;
- `unsupported`;
- `invalid`.

It compares source identity, typed semantics, operators, datatypes,
cardinalities, variables, applicability, inheritance, status, and provenance.
Schema-valid reconstructed XML alone is not an equivalence result. Original XML
must never be embedded and replayed merely to make the probe pass. Byte equality
is required only for an explicitly defined representable subset.

### Benchmark identity and presentation guard

Benchmark identity is data, not an execution-mode label. The converter must
keep these fields distinct:

- canonical source Benchmark ID;
- native SCAP-NG Benchmark ID;
- source title and version;
- human-readable display name;
- conversion status, profile, and provenance metadata.

Internal labels such as `direct slice`, `inventory`, `converted`, `unverified`,
`manual`, `legacy`, worker names, or output-directory names must never be
appended to or substituted into a normative Benchmark ID, Rule ID, title,
version, or native reference. Execution mode and status belong only in receipts,
diagnostics, and explicit provenance fields. A missing source identity must
produce a stable generated identity with an explicit provenance marker, never a
pipeline label.

The conformance suite must include negative identity tests that inject each
historical pipeline label and verify that the emitted native identity/title is
rejected. It must also verify that two runs with different worker counts,
output directories, or conversion modes produce identical normative IDs and
references.

### XCCDF 1.2 backward-compatibility sidecar

The converter must establish backward-compatible XCCDF 1.2 result support now,
even though the compatibility metadata is not necessarily serialized into
native SCAP-NG YAML. Retrofitting this after native IDs and graph relationships
are established would be risky and could make faithful result reconstruction
impossible.

Each converted Benchmark package should optionally include a versioned,
hash-pinned external compatibility bundle, for example:

```text
native/...
compatibility/xccdf-1.2/metadata.json
compatibility/xccdf-1.2/source-trace.json
```

The sidecar is conversion metadata, not an execution result. It must retain,
when present in the source, a semantically lossless representation of the
complete XCCDF Benchmark metadata and an explicit versioned sidecar schema,
including:

- Benchmark ID, version and version element, every status/date, title and
  description, publisher, metadata, notices, references, front matter, rear
  matter, platform/applicability, scoring, and source attributes;
- complete Profile, Group, Value, selection, refinement, and inheritance data;
- complete Rule ID/version/title/description, role, severity, weight,
  identifiers, group path, selected state, remediation, check references, and
  source attributes;
- mappings from every source Benchmark, Profile, Group, Value, Rule, check,
  Definition, Test, Object, State, and Variable identity to the corresponding
  native Benchmark, profile, group, input, Rule, Assessment, Test, and
  applicability resources, with explicit `unmapped`/`held` statuses until the
  native ID exists;
- XCCDF check-system and check-reference metadata, including OVAL Definition,
  Test, Object, State, Variable, and source-file identities;
- source dialect/version, archive hash, exact converter/profile/schema pins,
  and a sidecar schema/version identifier.

A complete source-tree representation is retained alongside convenient
structured fields so that fields not yet modeled explicitly cannot silently
disappear. Source archive/XML hashes and exact source locations remain attached
to each linkage row.

The sidecar must not contain fabricated result values. The RI will later join
native evaluation outcomes to these mappings and own XCCDF result status,
score, and policy semantics. The converter owns extraction, identity mapping,
completeness validation, deterministic sidecar emission, and provenance.
Assessment Studio may display the metadata but must not become its authority.

If the source inputs do not contain enough information for a faithful XCCDF
1.2 result, the sidecar must say `incomplete` with actionable diagnostics and
XCCDF export must remain held. It must not reconstruct missing source metadata
from lossy native YAML or require a network lookup. Licensed source XML may be
referenced by exact hash where appropriate, but source preservation must not be
used to bypass the mapping and validation checks.

The sidecar is tested independently with deterministic hashes, missing-source
negative cases, duplicate/collision cases, native-ID mutation cases, and a
synthetic RI-result join that validates the resulting XCCDF 1.2 XML against the
authoritative XCCDF schema. This proves compatibility serialization and mapping,
not scanner or runtime equivalence.

Conformance is generated from the pinned normative source grammar, not from
benchmark frequency. It includes positive and negative witnesses, malformed
XML, namespace and inheritance cases, duplicate IDs, missing references,
filters and nested Sets, ordered/multiple values, typed literals, functions,
logical operators, applicability, profiles, Inputs, manual alternatives, and
status/incomplete-population propagation. Mutation/metamorphic tests include
operator changes, datatype changes, selector changes, reference removal,
input reordering, and equivalent source ordering.

## Delivery phases and gates

### Phase 0: freeze contract and repository hygiene

- Confirm exact canonical 0.4.1 schema/profile/pack pins.
- Inventory source grammar and build the source-to-native crosswalk.
- Define profile manifest, IR, receipt, diagnostic, diff, XCCDF 1.2
  compatibility-sidecar, compiled-bundle manifest, and backend-neutral
  signature handoff formats.
- Define smart-card/PKCS#11 and soft-certificate credential policy without
  putting credentials in converter or editor configuration.
- Decide the minimum source metadata required for faithful result export and
  make its absence an explicit hold.
- Quarantine old implementation paths and add a no-import/no-invocation CI
  guard for the new Go tree.
- Close or explicitly supersede stale PRs; retain divergent commits until
  their disposition is recorded.

**Gate:** clean main-based branch, no unresolved ownership of old PR work, and
reviewed 0.4.1 profile contract.

### Phase 1: Go foundation

- Implement profile loading and exact hash verification.
- Implement source AST, provenance, diagnostics, receipt, and deterministic
  serialization.
- Emit a deterministic XCCDF 1.2 compatibility sidecar for the vertical
  slice, without adding compatibility fields to native YAML.
- Implement one small end-to-end capability family using only generated
  profile contracts.
- Implement `validate`, `diff`, and serial execution modes.
- Implement source/native Benchmark identity separation and reject pipeline
  labels from normative IDs, titles, versions, and references.

**Gate:** positive/negative source witnesses, identity and sidecar negative
tests, no legacy runtime imports, stable
repeated hashes, and an independently reviewed semantic expectation.

### Phase 2: generic 0.4.1 conversion

- Implement source graph resolution and typed IR.
- Add generic lowering for each dispositioned source production.
- Add applicability, profiles, Inputs, Variables, OCIL/manual alternatives,
  remediation, and provenance without benchmark-specific branches.
- Emit explicit holds for canonical-language or runtime gaps.

**Gate:** complete source-language accounting for the selected scope; every
source ID accounted for; no silent semantic loss.

### Phase 3: normalizer

- Implement profile-directed native graph normalization separately from
  conversion.
- Add check-only and explicit-write modes.
- Add semantic equivalence and idempotence tests:
  `normalize(normalize(x)) == normalize(x)`.
- Measure normalization independently from conversion.

**Gate:** deterministic bytes, idempotence, no invalid repair, complete diff and
receipt, bounded memory.

### Phase 4: corpus scale and differential qualification

- Run the pinned 65--100 benchmark set with worker pools and serial replay.
- Repeat runs and compare output/receipt hashes.
- Compare candidate output with existing 0.4.1 files and classify every
  difference.
- Run the independent reverse-XML conformance probe on the bounded
  representable subset.
- Run the synthetic XCCDF 1.2 results-linkage probe with only `notchecked`
  statuses; the production exporter remains an RI-owned separate tool.
- Run identity/provenance audits across every emitted Benchmark and reference.
- Run synthetic RI-result joins through the XCCDF 1.2 sidecar and validate the
  generated result XML, without claiming scanner execution equivalence.
- Publish performance and disposition reports.

**Gate:** zero unexplained differences, no worker-dependent output, no pipeline
labels in normative identities, and
explicit holds for all unresolved source features.

### Phase 5: Studio and downstream integration

- Coordinate the RI-side XCCDF 1.2 result exporter contract: it consumes the
  versioned sidecar and native evaluation outcomes. Result generation remains
  owned by RI, not the converter or editor.
- Coordinate compile/package/sign/verify handoff tests for both a protected
  software certificate and a PKCS#11/smart-card backend. The compiler and
  signing service remain separate tools with separate ownership and keys.
- Add a thin Assessment Studio adapter and offline binary packaging.
- Keep editor save/undo and lossless YAML handling outside the normalizer.
- Integrate generated profiles and receipts, not private converter internals.
- Coordinate schema, RI, content, and editor pins in separate reviewed changes.

**Gate:** installed offline Studio can invoke the pinned tool and report
conversion, schema, semantic, and runtime statuses distinctly.

### Phase 6: future 0.5.0 profile

Only after the normative 0.5.0 schema and semantics are pinned:

- add `profiles/0.5.0`;
- add explicit migration diagnostics and, if approved, a separate migration
  command;
- retain 0.4.1 conversion behavior and fixtures unchanged;
- do not use 0.5 research normalization artifacts as 0.4.1 production logic.

## Branch and PR policy

The implementation branch is based directly on current `origin/main`, not the
old detached checkout or any historical stacked branch:

```text
codex/schema-first-go-converter-plan-20261211
```

The stable implementation should use one main-targeted PR, with at most one
explicitly named dependent PR. Each increment must have tests, receipts, and a
clear disposition of remaining qualification holds. No direct push to `main`,
no force-push over another worktree, and no long-lived stacked recovery PRs.

## Current repository cleanup audit

Live GitHub state was checked on 2026-12-11:

- `origin/main` is `7d604c1` (`docs(converter): record role-fix disposition`).
- The local detached checkout contains uncommitted historical edits and must
  not be reset or used for this worktree.
- There are 25 open PRs and 102 remote branch refs.
- PRs #13, #15--21, #35, #38--43, #46, #49, #51, #53, #67, #99, #104,
  #105, and #110 are stale or stacked historical work and are superseded by
  this schema-first redesign. Their commits must remain available for audit,
  but they should not be merged into the new converter.
- PR #140 was a small clean, non-draft `.gitattributes` fix; it was closed
  rather than merged so the redesign starts from an unambiguous main baseline.
- PR #142 was a draft, five-commit XCCDF compatibility change with explicit
  unqualified holds; it was closed as independent work and must not be pulled
  into the new converter without separate qualification.

Cleanup completed on 2026-12-11: all 25 pre-existing open PRs (#13, #15--21,
#35, #38--43, #46, #49, #51, #53, #67, #99, #104, #105, #110, #140,
and #142) were closed with this disposition. The only remaining open PR is
#149, this plan. No remote branch refs were deleted: the repository now has
103 remote branches, retained as historical evidence until an explicit archival
or deletion decision is recorded. Closing a PR does not imply that its
implementation was correct or that its commits are reachable from `main`.

## Latest implementation receipt (2026-12-11)

The current Go vertical slice is on draft PR #149, branch
`codex/schema-first-go-converter-plan-20261211`, based on Tools
`origin/main@7d604c13fbc8ba8012bf4e193411144f73485909`. It consumes the pinned
SCAP-NG 0.4.1 schema commit
`2d983fcbd7b2367d567ca8ccc689a378d08905e4` and the Oracle Linux source ZIP
SHA-256 `31ae6bb6d37920e2fac7451ff116719f87072132c1499a4af5c4def9c6b02d96`.

The Oracle run produced 758 native documents for 378/378 Rules; schema-declared
variable Test lowering resolved the two earlier Oracle holds. The full 66-package smoke with the pinned OVAL schema checkout produced 17,952
native documents for 8,910/9,293 Rules, with 383 explicit holds. Embedded
SCAP data-stream components are recognized as present, so this run has no
source-component closure holds. Without the
source-schema checkout, the converter conservatively retains six additional
default-related holds. No held Rule is emitted as executable native content.

The independent reverse probe, run with `/usr/bin/oscap` as an external
validator, produced XCCDF-schema-valid XML for all 66 packages and projected
8,910/9,293 Rules. It reports `equivalent: false` because OVAL
Definitions/Tests/Objects/States are not synthesized from native Assessments and
held source Rules cannot retain their Group memberships. This is conformance
evidence, not runtime or semantic equivalence.

The 17 former collection-parameter mapping holds were resolved generically
at Object Set boundaries. Known remaining conversion holds include
`accesstoken_test`, legacy `wmi_test`/`wmi_object`, and `user_test` families;
owner-excluded `sqlext_test`; duplicate source IDs; four source-invalid IIS
`appcmd_test` references to `variable_object`; unsupported Object `var_ref`;
source constructs without pinned defaults or mappings; and the
separate need for complete normative source-language dispositions.

### Normative inventory checkpoint

The current pinned source crosswalk produced
`docs/evidence/issue83/normative-completion-matrix-20261212.*` from OVAL
5.12.3 `2f140ee5c5dd1ed9606fcd5afc301f6baeb48706`, canonical mapping commit
`2d983fcbd7b2367d567ca8ccc689a378d08905e4`, and crosswalk SHA-256
`fc2258e372d890f01d6e1a876b3a91dd00b8c34b5bd4db7771ca3373eddae447`. It records
1,426 structural declarations, 42,567 grammar rows, and 1,017 top-level source
features: 227 officially deprecated, 381 mapped-but-unproven, and 409 exact-
mapping review holds. The matrix is source-grammar evidence only; it does not
promote mappings into converter or RI proof. A separate pinned Self-Assertion
witness run validated 803/803 bounded positive source closures and rejected
803/803 negative check mutations, with zero unresolved closures; its compact
receipt is `docs/evidence/issue83/source-witness-receipt-20261212.*`. This
witness gate does not imply converter or runtime equivalence. The generated
`go-hold-matrix-20261212.*` joins all 383 hard holds to exact source closure
IDs and mapping candidates; it is an audit artifact, not a support decision.
The converter now preserves a bounded source-graph identity closure on every
Rule record, including held Rules, so each disposition can be joined to exact
source Definition/Test/
Object/State/Variable IDs.

### Hold disposition checkpoint

A source-schema audit of the current 389-hold inventory (383 holds when the
pinned OVAL defaults contract is supplied) distinguishes converter gaps from
source/mapping decisions:

- `sqlext_test` remains owner-excluded SQL content; it is not silently lowered
  as a generic capability.
- `accesstoken_test`, legacy `wmi_test`/`wmi_object`, and `user_test` are
  formally deprecated in the pinned OVAL 5.12.3 schemas; their replacements
  have different source contracts, so they remain explicit
  `deprecated-source-construct` holds rather than being guessed into a native
  capability.
- The `linux.rpmverifyfile` `nomd5` behavior is explicitly marked as a
  migration error/deprecated in the pinned mapping; it remains a
  `deprecated-source-construct` hold rather than being guessed into
  `skip_file_digest`.
- Missing `shell` values in `shellcommand_object` are source-invalid for the
  pinned OVAL schema: the element is `minOccurs=1`; prose describing a bash
  default does not authorize inventing a missing XML element.
- `include_group` has an OVAL XSD default of `true`, but the current canonical
  `windows.sid`/`windows.sid_sid` mappings expose it as a required native
  collection parameter without a machine-readable materialized default. The
  converter now materializes this only when the exact pinned OVAL schema
  checkout is supplied; without that contract it remains an explicit hold.
- Duplicate OVAL IDs and Tests with no `object_ref` remain source-admission
  holds.

The source-default increment is implemented in PR #149: it consumes only
unambiguous defaults from the exact pinned OVAL schema checkout and records the
checkout commit in `run.json`. It does not parse mapping prose or add
benchmark-specific Go defaults. The CLI `--strict` gate exits nonzero whenever
any source Rule remains held, preventing diagnostic partial output from entering
release/package workflows.

## Completion claims

This plan is complete only when the implementation can show separate evidence
for:

1. normative source grammar coverage and dispositions;
2. profile and schema integrity;
3. source-to-native conversion semantics;
4. deterministic, efficient 65--100 benchmark processing;
5. normalizer correctness and performance;
6. independent reverse-XML conformance and identity audits;
7. XCCDF 1.2 compatibility-sidecar and RI result export;
8. compile/package/sign/verify handoff integrity for smart-card and soft-cert
   backends;
9. Assessment Studio integration; and
10. RI/scanner execution, which remains a separate downstream qualification.

A green Go test suite or a schema-valid corpus alone is not a converter release
claim.

## PR #149 typed-compatibility review checkpoint — 2026-12-11

The independent review requested for the typed compatibility change is now
implemented as a fail-closed gate, not as a new cast table. The effective
profile requires explicit contracts for `state_operator`, Test
`check_existence`, guard/value `entity_check` and `check_existence`, guard
`var_check`, and the permitted `var_check` values for singleton-constant
Variable inlining. A compatibility rule without those lists is invalid. The
0.4.1 schema itself is unchanged; the contract remains a profile overlay and
canonical mapping promotion is deferred to 0.5.0.

The effective profile digest is recorded in `run.json`, each XCCDF sidecar, and
each source inventory. Current digest:
`4f690cfbae868e3f4cdb36331a0c0254f904a34235369d5361d87c94f7932dc7`.

The lowering proof now holds on a non-profiled state operator/cardinality or
Variable matching boundary. Singleton constant Variable replacement is allowed
only for the explicitly profiled `all` case; `one_or_more`, `exactly_one`, and
`none` mutations remain held. The Go tests cover wrong state operators,
entity/existence mutations, unresolved guards, noncanonical/out-of-range
literals, wrong operations, and pipeline-label identity regressions.

The independent audit is `scripts/audit_go_numeric_string.py` (format 3). It
compares source lexical operand/datatype, schema-crosswalked/native operand and
type, operation, guard operand and cardinality, parser/range, and
Rule/Test/State provenance. Boolean and floating-point lexical values are
independently typed before comparison, and schema-owned enum crosswalks are
applied without using converter output as the oracle. The audit mutation tests
are in `tests/test_audit_go_numeric_string.py` and do not call converter
lowering. Its complete 10,952-comparison report is retained outside Git at
`/tmp/scapng-go-typed-20261211e/typed-audit-v4.json` (SHA-256
`4fb5166c4b4cb719dabd5d49ba57f72b851849e1ed6864f143dd413ae6b89726`) and
summarized in
`docs/evidence/issue83/typed-datatype-compatibility-audit-20261211-v3.json`.
The corrected audit reports 939 semantic mismatches: 709 are attached to
`converted_with_hold` diagnostic output and classified as
`legitimate_conversion_hold`, while 230 are explicitly
`source_invalid_lexical`; no fully converted Rule is credited with a
mismatch-free semantic result. The 5,713 unlinked rows remain fully
dispositioned: 4,783 are duplicate observations from the consolidated archive
and 930 are consolidated or nested source states not reachable from an XCCDF
Rule definition.

The Python-versus-Go ledger is generated by
`scripts/build_python_go_semantic_ledger.py`, keyed by source archive SHA,
Benchmark ID, and Rule ID. Raw receipt differences remain visible, but
implementation-specific AST hashes, native IDs, artifact hashes, and status
labels are not falsely treated as semantic fields. The same 66 Q4 ZIP inputs
were run through the isolated historical Python converter (65 packages
completed; the consolidated duplicate was explicitly rejected by that CLI) and
Go. The 9,293-Rule ledger has 3,641 equal semantic projections; 3,664 Go
qualification-only holds; 785 profile/cardinality holds; 433 source
closure/provenance differences; 712 Python automated-subset omissions; 36
consolidated duplicate omissions; and 22 source/owner disposition holds. The
summary and ledger digest are recorded in
`docs/evidence/issue83/typed-datatype-compatibility-audit-20261211-v3.json`;
The complete 9,293-row JSON ledger is durably archived in
`docs/evidence/issue83/ledger/python-go-ledger-v5.json.gz`; the prior temporary
path is retained only as historical provenance. This is comparison evidence
only, not parity, runtime equivalence, or
authoritative replacement.

### Separate readiness decisions

- **Development integration:** reviewable after the profile guard, provenance,
  audit, mutation, and ledger tooling gates pass.
- **Authoritative Go converter replacement:** **HOLD** pending same-source
  Python/Go semantic difference disposition and source-language coverage.
- **RI/runtime equivalence:** **HOLD**; no runtime execution is inferred from
  schema validation or source/native comparison.
- **Content release qualification:** **HOLD** pending synchronized content
  regeneration, package/signature checks, and downstream RI qualification.

No 0.5.0 language or canonical mapping metadata change is included in this
checkpoint.

## Studio integration surfaces — import, bundle, and signing

The first standalone integration surfaces are now implemented without changing
SCAP-NG 0.4.1 language semantics:

- `cmd/scapng-import-xccdf` admits one native XCCDF 1.2 Benchmark XML and uses
the shared schema-first lowering boundary. Manual STIG checks remain manual
Assessments; referenced executable source is optional and explicit.
- `cmd/scapng-bundle` creates a deterministic `.scapng` archive only from an
explicitly `qualified` converter run, with sorted member hashes and a
profile-bound `bundle-manifest.json`; prototype/partial output is refused.
- `cmd/scapng-sign` and `cmd/scapng-verify` operate on detached signatures.
Software certificates and PKCS#11 smart-card keys use the Go `crypto.Signer`
boundary; PINs are read from an environment variable and never enter the
bundle or signature envelope. Verification explicitly separates mathematical
signature validation from trust-root validation; CGO-free builds retain
software signing and fail explicitly for PKCS#11 requests.

These commands are packaging and integration boundaries, not runtime
qualification. PKCS#11 middleware, certificate trust roots, Windows smart-card
providers, and RI execution require target-environment qualification. Assessment
Studio should invoke the commands as separate stages and preserve each receipt
and hold independently. Bundling preserves provenance, including source paths
when emitted by the converter; it is not a privacy-redaction operation.

## Selection/inheritance and qualification disposition checkpoint — 2026-12-13

XCCDF Profile lowering now resolves the effective selection across `extends`
chains, rejects inheritance cycles, missing Profile IDs, repeated or invalid
selectors, and unresolved Rule/Value references, and applies group selection to
all descendant Rules without allowing a disabled ancestor Group to be bypassed
by a Rule selector. `refine-rule`, `refine-value`, `set-value`, and
`set-complex-value` are retained as source-bound Profile parameters; they are
not silently treated as native equivalent. Targeted tests cover inherited group
selection, child overrides, disabled-ancestor protection, cycle/missing target
holds, and refinement retention.

The full frozen Python/Go ledger is now accompanied by the durable
`docs/evidence/issue83/python-go-difference-disposition-20261213.{json,md}`.
It classifies all 785 profile/cardinality rows as explicit fail-closed holds
(486 multiple-state, 263 typed-compatibility guard, 34 object-cardinality,
2 other explicit cardinality/operator holds). All 3,664 qualification-only
rows have only `status_class` as a semantic difference: both implementations
emit Rule/Assessment native presence, but Go correctly remains
`converted_with_hold` pending independent semantic and RI proof. These are
resolved dispositions, not release qualification.

The standalone OVAL Self-Assertion receipt is durable at
`docs/evidence/issue83/oval-self-assertion-go-conversion-20261213.{json,md}`:
167 Definitions were admitted, 136 converted through the schema/profile path,
and 31 held with explicit categories (deprecated source, native schema gap,
schema mapping gap, source-invalid, or unsupported source construct). Actual
native RI execution and expected-result reconciliation remain externally
blocked. No mutable `run.json` status can authorize packaging.

## Regression, multi-State, and corpus refresh checkpoint — 2026-12-13

The Oracle Linux reduction was reproduced with the exact source SHA
`31ae6bb6d37920e2fac7451ff116719f87072132c1499a4af5c4def9c6b02d96`, the
canonical 0.4.1 profile and identical no-OVAL-default options. The intermediate
checkpoint produced 50 converted and 328 held Rules. Every newly held Rule had
two XCCDF OVAL references naming the same Definition (empty/default selector
and `automated` selector); it was incorrectly classified as compound semantics.
The repair deduplicates only identical Definition IDs and returns 378 converted
with zero Rule holds. The complete 328-Rule explanation is durable in
`docs/evidence/issue83/oracle-regression-full-corpus-20261213.json`.

Native SCAP-NG 0.4.1 can represent multiple OVAL State references without a
schema change. The converter now lowers each State to a complete `fields`
condition and combines them under native `and`/`or` groups according to
`state_operator`; explicit per-field `entity_check` is retained as
`values_matching`, and Test `check` maps to `items_satisfying`. Source State
IDs remain in NativeIDs/provenance. Targeted tests and the Oracle regression
show the 486-category hold was not solved by selecting the first State.
Distinct OVAL Definition references remain held because their XCCDF-level
check composition still requires an explicit source-semantic decision.

The refreshed full 66-package run used the same pinned inputs/options and
produced 9,293 Rules, 24,441 native documents, and 712 held Rules. Against the
matched historical temporary run, 460 Rules recovered (`held` to
`converted_with_hold`) and none became newly held. The current v6 ledger is
archived at `docs/evidence/issue83/ledger/python-go-ledger-v6.json.gz` and the
full transition receipt is `docs/evidence/issue83/full-corpus-refresh-20261213.json`.
The output remains development/qualification evidence, not authoritative
content. A post-fix replay at Tools commit `3bcc2fa` regenerated the same
native tree byte-for-byte (excluding run metadata); the durable receipt is
`docs/evidence/issue83/full-corpus-replay-20261211.json`.

Self-Assertion rerun now converts 146/167 Definitions and holds 21; all 21
causes are source-hash-bound in
`docs/evidence/issue83/oval-self-assertion-go-conversion-20261211-v3.json`. The
standalone probe now accepts the exact pinned OVAL schema checkout so XSD
attribute defaults are materialized by source identity rather than mapping
prose.
A real smoke execution through the available RI binary was attempted, but the
binary reports schema-family `56d6e0...` while the current canonical profile
requires `dc650646...`; all three tests were rejected before collection with
`schema_pin_mismatch`. The reconciliation plan and exact binary hash are in
`docs/evidence/issue83/oval-self-assertion-ri-reconciliation-20261213.json`.
This is now a genuine cross-repository RI rebuild/pin boundary, not a converter
implementation hold. Expected results were not sent to the evaluator.

The earlier 785/3,664 hold disposition is retained as a historical pre-repair
snapshot. The final v7 ledger updates the corresponding groups to 356 explicit
profile/cardinality holds and 3,706 qualification-only status differences;
`docs/evidence/issue83/python-go-difference-disposition-20261213-v2.*` is the
current disposition artifact.
