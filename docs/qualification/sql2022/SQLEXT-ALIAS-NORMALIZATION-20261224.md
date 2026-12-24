# SQLEXT to SQL512 alias-normalization receipt

Date: 2026-12-24. This receipt documents a generic converter correction; it is
not a claim that the SQL2022 benchmark is fully converted or runtime qualified.

## Contract and source

- Tools branch base before this change: `1d619457e8e5fb8e0813af681f934884da46e0b4`.
- Canonical SCAP-NG schema: `219abd88de7578239d17059fb2e89d1624c67d29`.
- OVAL 5.12.3 source schema: `2f140ee5c5dd1ed9606fcd5afc301f6baeb48706`.
- Source ZIPs are the signed NIWC V9 SQL Server 2022 Instance and Database
  archives recorded in `SQLEXT-TO-INDEPENDENT-SQL-20261223.json`.

The OVAL 5.12.3 `sql512` schema requires explicitly named SQL result columns,
unique field names, and lowercase record field names. The signed SQLEXT source
contains valid SQL Server aliases such as `AuditName`, `Audit Name`, and
`[Stored Procedure]`; SQL Server accepts these labels, but they are not valid
OVAL SQL512 record names as authored.

## Correction

The Go converter now lexically scans only top-level SELECT lists in literal
`independent.sql` queries and canonicalizes result aliases to lowercase
underscore names (`AuditName` -> `audit_name`, `Audit Name` -> `audit_name`). It
preserves values, predicates, strings, comments, nested SELECTs and alias
quoting. A normalized collision is rejected as a conversion hold rather than
silently losing a record field. Variable-backed queries are not rewritten by
guessing at runtime values.

This is an adapter required to represent the source query under the pinned
SQL512 record contract; it does not change SQL predicates or scanner semantics.

## Verification

- Focused alias tests: passed, including positive aliases, comments/strings,
  nested SELECT protection, and normalized-collision rejection.
- Full Go Tools suite (`go test ./...`): passed.
- Current converter binary SHA-256:
  `67d3124605b8f0539eabfe132234a9a35b511db084a3def2eab20a9f13684726`.
- Fresh deterministic conversion of the signed Instance ZIP with `--workers 1`:
  79 source Rules; 62 `converted_with_hold`; 17 held; no source Rule was
  silently omitted. Fresh Database conversion: 23 source Rules; 8
  `converted_with_hold`; 15 held. Both remain `prototype_partial_native`.
- Native corpus replay after conversion/alias correction: 44 successful rows,
  zero errors, 37 Items on the Windows SQL2022 Express instance. Independent
  typed SQL challenge and SCC exposed-value comparison are recorded in the RI
  receipt `WINDOWS-SQL512-SCC-COMPARISON-20261224.md`.

## Remaining holds

The SQLEXT compatibility alias is still only a conversion path. Source-bound
XCCDF inputs, unsupported record/source constructs, and one deprecated closure
remain explicit holds. The embedded RI 0.4.1 schema pack does not yet admit
`independent.sql`, and the SQL2022 content's `2016|2017|2019|2022` version
selector conflicts with SQL512's required DBMS product-version representation
(`16.0.1000.6` on the test instance). No partial output was packaged or
signed as production content.
