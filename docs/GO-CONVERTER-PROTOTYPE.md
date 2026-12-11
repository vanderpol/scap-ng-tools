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

It currently stops before native Assessment/Rule lowering. Every source Rule is
therefore explicitly recorded as `held`; no schema-valid-looking native output
is fabricated.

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

The output contains a compact run/inventory report plus one complete
compatibility sidecar per source Benchmark:

```text
run.json
package-001/source-inventory.json
package-001/compatibility/xccdf-1.2/metadata-001.json
```

The inventory report is summary-only. The sidecar is the authoritative
metadata/linkage artifact and carries the complete source Benchmark tree and
source component identity rows, avoiding duplicate full trees in `run.json`.

The versioned sidecar carries the complete source Benchmark tree plus explicit
structured fields for version, status/date, metadata, front matter, rear matter,
notices, references, profiles, Groups, Values, Rules, checks, source hashes, and
source-to-native linkage rows for Benchmark, Profile, Group, Value, Rule,
check, Definition, Test, Object, State, Variable, and manual-questionnaire
identities. Native linkage IDs remain null with explicit `unmapped` status until
native lowering is implemented.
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

## Next vertical slice

The next implementation step is a generated-profile-directed native lowering
for one capability family, with positive/negative source witnesses, native
schema validation, deterministic output hashes, and a real native mapping in
the compatibility sidecar. Until that gate passes, this prototype remains
inventory/provenance-only.
