# Go OVAL conversion qualification receipt — RHEL 9 — 2026-12-20

The current Go-only converter head was exercised against the pinned
OVAL-Community SCAP Self-Assertion v1.0.1 RHEL/UNIX/agnostic corpus before
rebuilding signed Compass packages.

## Pins and conversion

- Converter: `ce5ab349c7839de230cd7732357e90e05f56b192`
- SCAP-NG schema: `219abd88de7578239d17059fb2e89d1624c67d29`, schema family
  `c1da5406d31da69f925a621a7d9c323951a7a1367fccc73a4a22fd14a61c0406`
- OVAL schema: `2f140ee5c5dd1ed9606fcd5afc301f6baeb48706`
- Source pin: `bb166ef4d6ebaf91d9ce036673845c529d514ab5`
- Exact command:

```text
go run ./cmd/scapng-oval-self-assertion \
  --input /tmp/rhel9-oval-input-current-a \
  --schema-root /tmp/scap-ng-schema-219-current/schema \
  --pin-file canonical-schema-pin.json \
  --oval-schema-root /tmp/oval-2f140ee5 --workers 4 \
  --output /tmp/rhel9-go-converter-current-20261220-5/native
```

Result: 63 XML files, 75 Definitions, 75 converted, 0 held. `go test ./...`
and `go vet ./...` passed. The Python converter was not used or modified.

## Autonomous fixes

1. Finite Variable Object `UNION` operands retain source Item grouping rather
   than being flattened into one literal population.
2. `systemdunitdependency` preserves OVAL State `entity_check="at least one"`
   against the native collector's dependency Item granularity.
3. OVAL field `check_existence="none_exist"` becomes the native field-local
   `values_found: none` predicate. It is not lowered to an empty-string
   comparison. This corrected the textfilecontent no-match/`filepath_exists`
   self-assertion without changing SCAP-NG semantics.

A fresh signed 75-package archive was installed and executed by Compass as
root on RHEL 9.9; all 75 package scans exited 0. The item-level SCC comparison
receipt is in the RI repository at
`docs/qualification/RHEL9-OVAL-SCC-CURRENT-20261220.json`.

## Qualification boundary

Conversion/schema qualification is complete for this corpus. Native parity
holds for 440/450 joined Test outcomes; ten status differences and eleven SCC
detail omissions are dispositioned in the RI receipt. The converter does not
silently convert DPKG absence or unsupported AppArmor into a compliance result.
