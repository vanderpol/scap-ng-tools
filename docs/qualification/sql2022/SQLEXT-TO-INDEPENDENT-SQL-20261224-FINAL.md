# SQL Server 2022 SQLEXT to `independent.sql` final 0.4.1 receipt

Date: 2026-12-24. This receipt supersedes the earlier same-day conversion
receipt for the focused Go-converter branch. It is not a merge or a claim of
runtime parity by itself.

## Pins and exact artifacts

- Qualified converter implementation commit: `624d7605485f3267d740d783d61236d33ae8f305` (SQLEXT-only version translation).
- Converter binary SHA-256:
  `799108368085cffb66ea9cf9f2e23adfd83ffc9f4664cdda1fb10f6672c6952b`.
- Canonical SCAP-NG 0.4.1: `c97a477d4f12214e1f0bc290ed6a5573edde4913`;
  Tools semantic-pack SHA-256 `934e5e560bb2ab70561732924a0138620280956340a63b6bb719fc632c86a5c4`
  (RI embedded flat-schema family SHA-256: `60b4dd33aa402f42a3247721efff30c11c1dfe675bb025f6258821ae7f0c412a`).
- OVAL 5.12.3: `2f140ee5c5dd1ed9606fcd5afc301f6baeb48706`.
- Signed source ZIP SHA-256: Instance
  `f806d9bc6b64e19c8587605918a1be413249259d1f99cfee5b512f0031e6bd64`;
  Database `005b6f3b0a965b188b2fe4eb3852c7489264f19aa60a2297e29c67bcf524e95c`.

## Fresh conversion

| Benchmark | Rules | Native documents | Rule holds |
|---|---:|---:|---:|
| SQL Server 2022 Instance | 79 | 262 | 1 |
| SQL Server 2022 Database | 23 | 100 | 0 |

The only Rule hold is the approved deprecated OVAL `user_test` closure
`SV-271349`. All other converted SQL tests preserve SQL selectors, structured
record fields, record-member projections, and required organizational Inputs.
The converter translates only statically proven SQL Server compatibility-year
selectors: `2016|2017|2019|2022` becomes the product-version regex
`^(?:13\\.|14\\.|15\\.|16\\.)`. It rejects ambiguous, unsupported, reused,
negated, or unproven selectors instead of guessing.
Canonical OVAL `sql512_test`/`sql512_object` inputs are explicitly excluded from this translation and retain their authored product-version selector and operation. A fresh conversion of the signed Instance and Database XMLs after this correction reproduced 79/23 Rules, 262/100 native documents, and the same single deprecated `user_test` hold.

The prior `acceptedNative` defect was corrected: generated Benchmark Inputs
are retained after complete Rule/Assessment validation. Fresh output contains
11 instance Inputs and 14 database Inputs. Conversion is Go-only; the Python
converter is not used.

## Verification and boundary

- `go test ./...` passed.
- `go vet ./...` passed.
- Fresh conversion output is deterministic apart from run timing metadata.
- Source XML signatures were present; the converter does not sign generated
  native output. Production signed-content admission remains a separate gate.
- RI and SCC item-level qualification is recorded in the RI receipt
  `WINDOWS-SQL512-0.4.1-FINAL-20261224.md`; this receipt does not claim the
  deferred 0.5.0 context aggregation/scoring semantics.
