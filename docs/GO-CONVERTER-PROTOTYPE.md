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

It now includes the first bounded native-lowering vertical slice for the
schema-pinned `linux.rpminfo` capability. Direct and single-inheritance OVAL
Definitions are resolved through the source graph, and representable
`rpminfo_test` Object/State predicates emit native Assessment JSON. All other
constructs remain explicitly `held`; this is not a complete conversion or
native-content release.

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
observed conversion/inventory stage was approximately 2.1 seconds on the
current host and produced approximately 285 MB of complete sidecar metadata.
This is a smoke measurement, not a qualification or performance claim; native
lowering and normalization are not yet included. The artifact size is now an
explicit optimization concern: publication should use a reviewed compressed
package format without dropping metadata or linkages.

## Current vertical-slice receipt

The Oracle Linux 8 source package produced 23 `linux.rpminfo` native
Assessments from 378 Rules; the other Rules remain held for compound criteria,
unsupported capability mappings, missing references, or non-OVAL checks. The
23 emitted documents were independently checked offline against the pinned
0.4.1 `assessment.schema.json` and its local `$id` reference closure. This is
a schema-valid authoring result only; no RI execution or source-equivalence
claim is made.

The next implementation step is to make that offline schema validation a
first-class Go gate (with local `$id` resolution), add native output hashes and
source-identity mutation tests, then expand the same generic lowering path to a
second capability family. Normalization, reverse-XML probing, compilation,
and signing remain separate stages.
