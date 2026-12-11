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

It now includes a profile-directed native-lowering slice. OVAL Definitions
with nested `and`/`or`/`one`/`xor` criteria, single inheritance, representable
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
- the pinned source ZIP/XML input on disk.

The command refuses a schema directory whose pinned files or Git commit do not
match `canonical-schema-pin.json`.

## Run one source package

From the Tools repository root:

```sh
go run ./cmd/scapng \
  --input /path/to/U_Oracle_Linux_8_V2R10_STIG_SCAP_1-4-Benchmark-signed.zip \
  --schema-root /path/to/scap-ng/schema \
  --pin-file ./canonical-schema-pin.json \
  --workers 4 \
  --output /tmp/scapng-go-prototype
```

Run the locally available current source library:

```sh
go run ./cmd/scapng \
  --input /path/to/scap-content-library-q4/Current \
  --schema-root /path/to/scap-ng/schema \
  --pin-file ./canonical-schema-pin.json \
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

The inventory report is summary-only. The sidecar is the authoritative
metadata/linkage artifact and carries the complete source Benchmark tree and
source component identity rows, avoiding duplicate full trees in `run.json`.

The versioned sidecar carries the complete source Benchmark tree plus explicit
structured fields for version, status/date, metadata, front matter, rear matter,
notices, references, profiles, Groups, Values, Rules, checks, source hashes, and
source-to-native linkage rows for Benchmark, Profile, Group, Value, Rule,
check, Definition, Test, Object, State, Variable, and manual-questionnaire
identities. Native linkage IDs are populated for the lowered Rule and its OVAL
Definition/Test/Object/State closure; the linkage status remains
`converted_with_hold` because semantic equivalence and runtime qualification
are not proved. Unlowered source entities remain explicitly `unmapped` or
`held`.
Pipeline labels such as `direct slice`, `inventory`, or `unverified` are not
used as normative IDs or titles.

## Current local smoke result

Using the local Q4 `Current` directory, the prototype processed 66 SCAP 1.4
ZIP packages, 66 Benchmarks, and 9,293 source Rules with eight workers. The
current full smoke completed in approximately 12.6 seconds and emitted 14,844
native documents for 7,356 Rules; 1,937 Rules remain explicit holds. The
principal holds are missing pinned mappings for `accesstoken_test`,
`sqlext_test`, `wmi_test`, and `user_test`, duplicate source IDs, unsupported
Object `var_ref`, and a small set of native schema/literal/default defects.
This is a smoke measurement, not a qualification or performance claim;
normalization and complete source-component resolution are not yet included.
The artifact size and memory footprint remain explicit optimization holds:
publication should use reviewed per-Benchmark sharding/compression without
dropping metadata or linkages.

## Current vertical-slice receipt

The latest Oracle Linux 8 source package emitted 754 native documents for
376 of 378 Rules (376 Assessment/Rule pairs, one native Benchmark graph, and
one CPE applicability catalog). The remaining 2 Rules are explicit holds for
a pinned capability-mapping gap (`var_ref` on an OVAL Object field). This is
an improvement over the earlier Variable/set slice, not a completeness claim. Native Inputs retain dynamic check-export bindings; no XCCDF default is
substituted into an Input. This is a schema-valid authoring result only; no RI execution or
source-equivalence claim is made. The current eight-worker smoke produced approximately 975 MB of uncompressed
output; scale optimization and metadata sharding remain release holds.

The independent reverse probe is now runnable against any output tree:

```sh
go run ./cmd/scapng-reverse \
  --input /tmp/scapng-go-prototype \
  --output /tmp/scapng-go-reverse
```

It emits a well-formed XCCDF 1.2 projection and a `reverse-report.json` that
projects retained status/title/description/front matter/rear matter/notices/
references, while reporting partial Rules, Group membership, Profile/Value
limitations, absent OVAL reconstruction, and the lack of authoritative XCCDF
XSD/Schematron validation. The latest Oracle run emitted 376 of 378 source Rules;
`equivalent` is false. It is a conformance probe, not part of conversion and
not an equivalence claim. The latest reverse report is well-formed XML with
376 of 378 source Rules projected, but `equivalent` is false: two Rules remain
held, Group membership is not reconstructed, Profile selections are partial,
OVAL Definitions/Tests/Objects/States are not synthesized, and only
well-formedness (not authoritative XCCDF XSD/Schematron validity) was checked.
The full 66-package reverse probe produced 66 well-formed XML documents and
projected 7,356 of 9,293 source Rules. No package was equivalent: the report
contains 50 source-Rule omissions, 66 Group-membership/profile/OVAL
reconstruction holds, seven Value-content omissions, and 66 explicit XCCDF
XSD/Schematron-validation holds. Reverse XML remains a diagnostic probe, not a
release or semantic-equivalence gate.
