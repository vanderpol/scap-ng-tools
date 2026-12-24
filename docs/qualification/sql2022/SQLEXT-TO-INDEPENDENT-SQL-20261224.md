# SQL Server 2022 STIG SQLEXT to `independent.sql` conversion receipt

Date: 2026-12-24. This is a converter and schema-admission receipt, not a
claim of Compass/SCC runtime equivalence.

## Exact inputs

- Converter branch: `codex/sql512-sqlext-conversion-20261223` (commit is
  recorded in the adjacent JSON receipt).
- Canonical SCAP-NG 0.4.1 schema: `c97a477d4f12214e1f0bc290ed6a5573edde4913`;
  flat schema-family SHA-256:
  `934e5e560bb2ab70561732924a0138620280956340a63b6bb719fc632c86a5c4`.
- OVAL 5.12.3: `2f140ee5c5dd1ed9606fcd5afc301f6baeb48706`.
- Signed source ZIPs are the NIWC V9 archives under
  `scap-content-library-q4/Current/`; exact ZIP/XML hashes are in the JSON.

The Go converter recognizes the signed independent-namespace
`sqlext_test`/`sqlext_object`/`sqlext_state` family as a narrowly scoped alias
to canonical `independent.sql`; it does not create a second native capability.
The authored SQLEXT `context` is retained as compatibility provenance, while
the actual database selector is preserved even when SCC supplies the
non-contradictory `context=instance` plus database selector combination.

## Conversion result

| Benchmark | Source Rules | Converted with hold | Held | Remaining hold |
|---|---:|---:|---:|---|
| SQL Server 2022 Instance | 79 | 78 | 1 | deprecated `user_test` only |
| SQL Server 2022 Database | 23 | 23 | 0 | none |

All 33 database and 64 instance executable SQLEXT tests are represented by
native `independent.sql` Assessments, subject to the source Rule's explicit
manual alternatives. Record-valued SQL results retain `record_field` member
projections rather than flattening records. Unbound OVAL external Variables
now become required, typed native Inputs and corresponding Benchmark
parameters: no default is invented and omission remains a runtime input
failure. The instance benchmark emits 11 such Inputs and the database
benchmark emits 14.

The only remaining Rule hold is the pinned OVAL 5.12.3-deprecated
`user_test` closure (`SV-271349`). It is not silently converted. The output
remains a prototype conversion until RI execution and SCC item-level
qualification are independently completed.

## Adversarial checks

- Positive and negative Go tests cover unbound external Inputs, unsupported
  Input datatypes, SQL context/selector coexistence, and record-member
  projection.
- Full Go test suite passed: `go test ./...`.
- Current source conversion used `--workers 1` against each signed ZIP and the
  pinned OVAL schema checkout. Source inventories and output hashes are in
  the JSON receipt.
- No SQL was executed by the converter; query text and source IDs remain
  provenance-bound.

## Runtime boundary

The canonical schema now admits `independent.sql`, but the Windows RI branch
still needs its downstream embedded schema-pack repin and ordinary SQL registry
activation. Therefore this receipt does **not** claim Compass/SCC parity.
After that downstream repin, run the existing SQL Server 2022 Express typed
row challenge and SCC comparison with supplied organizational Inputs, then
compare Rule, Test, Item, field, Input, and outcome identities.
