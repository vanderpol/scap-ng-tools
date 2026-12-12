# Schema-first Go converter prototype

**Status:** first command-line vertical slice; not a native-content release.  
**Branch:** `codex/schema-first-go-converter-plan-20261211`  
**Current implementation:** `scapng-go` at the branch tip.

This prototype deliberately does **not** import or invoke the historical
`direct04`, `_v04_runtime`, `manual04`, observation, or research converter
paths. It verifies the exact canonical SCAP-NG 0.4.1 profile, parses SCAP 1.4
ZIP/XML inputs, records source identity/provenance, emits XCCDF 1.2
compatibility metadata, and processes independent source packages with a
bounded worker pool.

It now includes deterministic native JSON/YAML pair emission for every
written native document. The YAML writer first passes through the JSON-tagged
data model so `omitempty` and field names cannot diverge. YAML is serialization only; the pinned JSON Schema gate
and lowering semantics remain authoritative.

It now includes a profile-directed native-lowering slice. XCCDF Rule
`<version>` element data is kept distinct from the optional `@version`
attribute and is used for native Rule versioning; source linkage records both.
The independent reverse probe emits that Rule version element and preserves
Rule `requires`/`conflicts` clauses. XCCDF Rule `requires`/`conflicts` clauses
are preserved in the native Rule contract;
Group relationships remain explicit benchmark holds because the pinned Group
contract has no equivalent field. OVAL Definitions with nested
`and`/`or`/`one`/`xor` criteria, single inheritance, representable
Object/State predicates, source Variables, representable set/filter forms, file traversal behavior,
XCCDF check-export Inputs, and CPE applicability provenance emit native
Assessment plus Rule JSON. OCIL and other non-OVAL check references are
dispatched to explicit schema-valid manual Assessments; this is not the old
direct/observation converter path. A source-linked native Benchmark graph is
also emitted.
Every emitted native resource is validated against the pinned local schema
graph. Unsupported source features remain explicitly `held`; this is not yet
a complete conversion or native-content release.

## Prerequisites

- Go 1.23 or newer;
- an exact checkout of canonical `vanderpol/scap-ng@`
  `2d983fcbd7b2367d567ca8ccc689a378d08905e4`;
- the pinned OVAL-Community 5.12.3 checkout at
  `2f140ee5c5dd1ed9606fcd5afc301f6baeb48706` when source-schema defaults are
  to be materialized;
- the pinned source ZIP/XML input on disk.

The command refuses a schema directory whose pinned files or Git commit do not
match `canonical-schema-pin.json`. Add `--strict` for a fail-closed conversion
gate: it writes diagnostic package output but exits nonzero if any source Rule
remains held. The strict diagnostic aggregates the total held Rules, affected
packages, and hold classes, so partial output cannot be mistaken for a releasable
content tree.

## Run source discovery without native lowering

Inventory mode is a discovery-only gate. It writes source inventories,
compatibility sidecars, and explicit `inventory_only` provenance records, but
never writes native Assessment/Rule/Benchmark documents. It is not a partial
conversion release.

```sh
go run ./cmd/scapng \
  --input /path/to/source.zip \
  --schema-root /path/to/scap-ng/schema \
  --pin-file ./canonical-schema-pin.json \
  --oval-schema-root /path/to/oval-v5.12.3 \
  --inventory-only --output /tmp/scapng-inventory
```

Run one source package

From the Tools repository root:

```sh
go run ./cmd/scapng \
  --input /path/to/U_Oracle_Linux_8_V2R10_STIG_SCAP_1-4-Benchmark-signed.zip \
  --schema-root /path/to/scap-ng/schema \
  --pin-file ./canonical-schema-pin.json \
  --oval-schema-root /path/to/oval-v5.12.3 \
  --workers 4 \
  --output /tmp/scapng-go-prototype
```

Run the locally available current source library:

```sh
go run ./cmd/scapng \
  --input /path/to/scap-content-library-q4/Current \
  --schema-root /path/to/scap-ng/schema \
  --pin-file ./canonical-schema-pin.json \
  --oval-schema-root /path/to/oval-v5.12.3 \
  --workers 8 \
  --output /tmp/scapng-go-prototype-current
```

The output contains a compact run/inventory report, one complete
compatibility sidecar per source Benchmark, and (when the vertical slice
matches) native Assessment documents:

```text
run.json
package-001/source-inventory.json
package-001/compatibility/xccdf-1.2/metadata-001.json
package-001/native/assessment-<stable-id>.json
package-001/native/rule-<stable-id>.json
```

The inventory report is summary-only. Each package summary also records
`held_count`, missing source-component holds, and deterministic
`hold_class_counts`; the sidecar is the authoritative metadata/linkage artifact
and carries the complete source Benchmark tree and source component identity
rows, avoiding duplicate full trees in `run.json`. Missing referenced XML is
never silently treated as a successful conversion: strict mode reports it as a
separate source-closure gate failure.

Compatibility sidecar format `/3` carries the complete XCCDF Benchmark subtree (including
Rules, Groups, Profiles, Values, metadata, and front/rear matter) plus the
compact full source-entity index and component provenance. It deliberately does
not duplicate the full embedded OVAL/CPE AST into each sidecar; source IDs,
source hashes, component references, and bounded Rule closures retain the
linkage without turning every per-Benchmark metadata file into a second full
SCAP datastream. It also carries explicit structured fields for version,
status/date, metadata, front matter, rear matter,
notices, references, profiles, Groups, Values, Rules, checks, source hashes, and
source-to-native linkage rows for Benchmark, Profile, Group, Value, Rule,
check, Definition, Test, Object, State, Variable, and manual-questionnaire
identities. Every Rule inventory record also carries a bounded, sorted source
closure of check, Definition, Test, Object, State, and Variable IDs, including
held Rules, so a hold is auditable without guessing from its diagnostic text.
Native linkage IDs are populated for the lowered Rule and its OVAL
Definition/Test/Object/State closure; the linkage status remains
`converted_with_hold` because semantic equivalence and runtime qualification
are not proved. Unlowered source entities remain explicitly `unmapped` or
`held`.
Pipeline labels such as `direct slice`, `inventory`, or `unverified` are not
used as normative IDs or titles.

## Current local smoke result

Using the local Q4 `Current` directory, the prototype processed 66 SCAP 1.4
ZIP packages, 66 Benchmarks, and 9,293 source Rules with eight workers. The
latest full smoke with the pinned OVAL schema checkout completed in approximately
9 seconds and emitted 17,952 native documents for 8,910 Rules; 383 Rules
remain explicit holds. Embedded SCAP data-stream components are now recognized
as present rather than incorrectly reported as unavailable external files, so
this run has zero source-component holds. Without
`--oval-schema-root`, conversion conservatively retains six additional
source-default holds. The hard-hold inventory is now
classified as 169 formally deprecated source constructs (`accesstoken_test`,
legacy `wmi_test`/`wmi_object`, and `user_test`), 113 owner-excluded
`sqlext_test` Rules, 86 source-invalid Rules, zero remaining
schema-mapping gaps, 9 source-binding gaps, and 6 unsupported source constructs.
Required collection parameters are now enforced on concrete Object Set operands
rather than on the enclosing set expression; this removed 17 generic
shellcommand, file, and textfilecontent mapping holds without inventing values.
The four IIS `appcmd_test` cases that reference `variable_object` remain
source-invalid, consistent with the pinned OVAL Windows schema assertion that
appcmd tests reference `appcmd_object`. Hierarchical capabilities without a
canonical `recurse.*` vocabulary now use only their
source direction/depth semantics; no file-recursion token is invented. All emitted resources
that reached the writer passed the local native schema gate; held Rules are
never passed as executable native output. This is a smoke measurement, not a
qualification or performance claim. A worker-schedule determinism check on the
Oracle package produced identical hashes for all 760 output files (excluding
run.json) with one and four workers. The output was approximately 776 MB uncompressed; the per-Benchmark compatibility sidecars are
sharded (66 files, largest approximately 30 MB), not one monolithic metadata file.
Compression and further memory/scale optimization remain release holds. The
latest machine-readable full receipt is
`docs/evidence/issue83/go-full-conversion-receipt-20261211.*`; the older
20261213 receipt remains historical evidence for the earlier sidecar run.

## Current normative source inventory

The current schema-first inventory is recorded in
`docs/evidence/issue83/normative-completion-matrix-20261212.md` and its
machine-readable companion. It is generated from source crosswalk
`fc2258e372d890f01d6e1a876b3a91dd00b8c34b5bd4db7771ca3373eddae447`, the
pinned OVAL 5.12.3 schema, and canonical 0.4.1 mapping commit
`2d983fcbd7b2367d567ca8ccc689a378d08905e4`. It inventories 1,426 structural
declarations, 42,567 grammar rows, and 1,017 distinct top-level features:
227 deprecated, 381 mapped-but-unproven, and 409 unmapped review holds.
These are normative coverage dimensions, not converter success counts; the
matrix explicitly leaves converter parity, RI execution, and equivalence
unproved.

A separate pinned OVAL Self-Assertion witness run is summarized in
`docs/evidence/issue83/source-witness-receipt-20261212.*`: 803/803 bounded
positive witnesses passed the pinned source-schema/key-reference checks, and
803/803 negative check mutations were rejected, with zero unresolved closures.
This is source grammar evidence only; the standalone OVAL corpus was not
promoted to converter or runtime equivalence.

The held-Rule audit matrix is generated by `scripts/build_go_hold_matrix.py`
and recorded in `docs/evidence/issue83/go-hold-matrix-20261212.*`. It joins
all 383 hard holds to exact source closure IDs and schema-owned mapping
candidates; 0 records lack source Test names, while 219 intentionally have no
candidate because they are deprecated, excluded, source-invalid, or otherwise
outside the active mapping contract.

## Current vertical-slice receipt

The latest Oracle Linux 8 source package emitted 758 native documents for
378 of 378 Rules (378 Assessment/Rule pairs, one native Benchmark graph, and
one CPE applicability catalog). The two previous Oracle holds were resolved by
schema-declared variable Test lowering. This is an evidence sample, not a
completeness claim. Native Inputs retain dynamic check-export bindings; no
XCCDF default is substituted into an Input. The current eight-worker smoke
produced approximately 776 MB of uncompressed output; per-Benchmark metadata
is sharded, while compression and further scale optimization remain release
holds.

The independent synthetic XCCDF 1.2 results-linkage probe is also runnable
against any output tree:

```sh
go run ./cmd/scapng-results-probe \
  --input /tmp/scapng-go-prototype-full-20261213c \
  --output /tmp/scapng-go-results-probe-20261213f \
  --xccdf-validator /usr/bin/oscap
```

It emits only `notchecked` results and records missing native mappings. When
OpenSCAP validates the generated XML, the probe reports the actual XCCDF
`TestResult` schema hold (the required score/result surface) instead of
misclassifying it as a validator limitation or fabricating a score. This is
not an RI exporter or compliance result generator; the latest receipt is
`docs/evidence/issue83/synthetic-results-probe-schema-hold-20261211.*` and the
earlier 20261213 receipt remains historical evidence for the prior probe
behavior.

The independent reverse probe is now runnable against any output tree:

```sh
go run ./cmd/scapng-reverse \
  --input /tmp/scapng-go-prototype \
  --output /tmp/scapng-go-reverse \
  --xccdf-validator /usr/bin/oscap
```

It emits a well-formed XCCDF 1.2 projection and a `reverse-report.json`. The
validator is optional; when supplied, the probe records its exit status and
bounded diagnostics independently of the converter. The projection now emits
source Rule `<version>` elements separately from Rule `@version` attributes and
re-emits source Rule `requires`/`conflicts`; these are tested independently and
are not inferred from pipeline labels. The Oracle reverse run
projected 378 of 378 Rules and produced XCCDF-schema-valid XML under OpenSCAP,
but remained `equivalent: false` because OVAL Definitions/Tests/Objects/States
are not synthesized from native Assessments.

The full 66-package reverse probe produced 66 well-formed and XCCDF-schema-valid
XML documents, projecting 8,910 of 9,293 source Rules. No package has a missing-component issue in this run; held Rules/groups and
the other noninvertible surfaces are reported separately. All 66 packages are
still `equivalent: false` because the reverse probe intentionally does not
reconstruct the complete native-to-OVAL semantics.
The report identifies omitted Rule metadata, check content, Group metadata, Profile controls, Value content, and the intentionally
absent OVAL semantic reconstruction. Reverse XML remains a diagnostic and
conformance probe, not a semantic or release-equivalence gate.

## Separate native normalizer

The converter and normalizer are separate command-line boundaries.
`scapng-normalize` currently implements Level 1 serialization normalization. It
validates native JSON and YAML against the exact pinned 0.4.1 schemas, emits
deterministic bytes in the same format, and preserves large integer lexemes
without a float64 intermediate. It does not repair invalid content, infer
defaults, reorder arrays, resolve conversion holds, or modify editor documents.
Level 2-4 transformations remain explicit holds until a normative 0.4.1
equivalence matrix and independent result comparator exist. Check mode is
read-only; publishing requires a new output directory and explicit `--write`.
See `docs/qualification/NORMALIZER-QUALIFICATION-MATRIX.md`.

```sh
go run ./cmd/scapng-normalize \
  --input /tmp/scapng-go-prototype \
  --schema-root /path/to/scap-ng/schema \
  --pin-file ./canonical-schema-pin.json \
  --workers 4 \
  --write --output /tmp/scapng-normalized \
  --report /tmp/scapng-normalized-report.json
```

The Oracle JSON/YAML vertical slice validated 1,516/1,516 native documents
(758 JSON plus 758 YAML) with zero byte changes; a second read-only pass over
the normalized output also validated 1,516/1,516 with zero changes. This
demonstrates idempotent canonical serialization for the tested native
documents, not semantic equivalence or RI execution. The earlier JSON-only
probe remains historical; the current pair receipt is
`docs/evidence/issue83/normalizer-pairs-probe-20261211.*`.

## Historical differential probe

`scapng-diff` is a diagnostic comparator for the existing pinned 0.4.1
content, not a conversion dependency and not a semantic oracle. It joins only
on the source archive SHA-256 and original XCCDF Benchmark/Rule IDs. Historical
native IDs, output paths, execution-mode labels, and old lowering decisions are
never copied into the candidate or treated as normative.

```sh
go run ./cmd/scapng-diff \
  --candidate /tmp/scapng-go-prototype \
  --historical /path/to/0.4.1-q4-20261205-current \
  --output /tmp/scapng-differential.json
```

The report distinguishes source identity preservation, missing/added source
Rules, conversion-status changes, candidate native mapping presence, and
historical native-ID non-reuse. A status difference is not itself a semantic
failure: the historical corpus is a comparison baseline and the new converter
has an independent explicit-hold contract. The comparator fails closed when a
candidate sidecar lacks its source archive hash or Benchmark identity and
rejects a source-hash collision between historical packages.

The comparator was exercised against the Oracle Linux 8 package using the
read-only historical Q4 corpus. The source archive SHA-256 matched; all 378
original Rule IDs joined; the candidate had 378 `converted_with_hold` mappings;
and the report recorded 378 historical status differences and 378 expected
native-ID non-reuse differences. Candidate mapping rows now also carry a
`source_rule_ast_sha256` and source XML member path. That is a deterministic
parsed-AST provenance hash, explicitly distinct from the source archive/XML
byte hash and not a semantic-equivalence claim. This proves the differential
join and provenance audit only, not source semantic equivalence.

## Windows typed-value acceptance follow-up

Commit `6a242e7` adds a generic, schema-owned Registry type proof for the
Windows `REG_DWORD` conversion failure found in the owner scan. A source
`dword`/`dword_big_endian` guard plus canonical decimal constant is emitted as
an integer comparison; unsafe or unresolved cases remain explicit holds. The
source lexical/datatype remains in the compatibility sidecar. See
`docs/evidence/issue83/windows-registry-dword-typed-lowering-20261211.*` for
fixture, Chrome, full-corpus, and independent reverse-probe receipts. This
does not establish RI replay or semantic equivalence.
