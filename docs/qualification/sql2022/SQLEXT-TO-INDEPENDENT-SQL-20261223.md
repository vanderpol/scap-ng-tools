# SQL Server 2022 STIG SQLEXT to `independent.sql` conversion receipt

Date: 2026-12-23. This is a conversion and qualification receipt, not a
release or a claim of RI execution equivalence.

## Inputs and pins

- Go converter branch commit: `73470bbdc9333ff1ab88246ba668cc6ead5f46c3`
- Converter binary SHA-256:
  `f791f73f6d793feff3455b81c3ab45a2e7c0e8403b317c35a88918716eae46d7`
- Canonical schema: `219abd88de7578239d17059fb2e89d1624c67d29`
- OVAL schema: `2f140ee5c5dd1ed9606fcd5afc301f6baeb48706`
- Source ZIPs are the signed NIWC V9 archives under
  `scap-content-library-q4/Current/`; their exact ZIP/XML hashes and all
  machine-readable counts are in the adjacent JSON receipt.

The converter now recognizes the signed benchmark's independent-namespace
`sqlext_test`, `sqlext_object`, and `sqlext_state` family as a narrowly scoped
migration alias to the canonical `sql512_test`/`sql512_object`/
`sql512_state` mapping and emits capability `independent.sql`. It does not
create a second native capability. SQLEXT's `context=instance|database` is
validated as source scope metadata; a contradictory context/database selector
is held rather than silently discarded. Record-valued `result` is inferred
from the pinned SQL capability contract and its `field` children when the
signed source omits the lexical `datatype="record"` attribute.

## Conversion result

| Benchmark | Source Rules | `converted_with_hold` | Held | Emitted SQL Tests | Hold classes |
|---|---:|---:|---:|---:|---|
| SQL Server 2022 Instance | 79 | 62 | 17 | 39 | 12 source-binding, 4 unsupported-source, 1 deprecated-source |
| SQL Server 2022 Database | 23 | 8 | 15 | 2 | 14 source-binding, 1 unsupported-source |

The output is intentionally `prototype_partial_native`. Holds remain visible;
no partial tree was packaged, signed, or presented as production content.
The principal remaining source-binding holds are unbound external XCCDF Input
Variables used in database/result predicates. Other holds include unsupported
record-field object components, one contradictory SQLEXT context selector,
and one deprecated `user_test` closure. The full source Rule records and
reasons are in each source-inventory hash recorded in the JSON receipt.

## SCC run and comparison boundary

SCC 5.16 was installed from the local bundle on `10.152.10.6`; the two signed
benchmarks were already present and validated. The run used Administrator,
forced benchmark applicability (`--applicableToAll`) only to test the content,
and preserved the original SCC options file afterward. The report says the
content signature was `VALID`.

SCC produced these Rule totals:

| Benchmark | Pass | Fail | Not applicable | Not checked | SQL SQLEXT tests |
|---|---:|---:|---:|---:|---:|
| Instance | 3 | 11 | 34 | 31 | 64, all `not applicable` |
| Database | 1 | 4 | 11 | 7 | 33, all `not applicable` |

This target is Windows Server 2025 SQL Server `17.0.1000.7`, not SQL Server
2022. The SQL2022 SQLEXT selectors only admit versions `2016|2017|2019|2022`.
Forcing XCCDF benchmark applicability does not bypass those OVAL version
predicates, so SCC collected **no SQL SQLEXT Item population** on this target.
There is therefore no honest per-instance/per-database SQL row set to aggregate
against NG in this run. SCC's signed XCCDF/XML and all-settings HTML hashes are
in the JSON receipt.

The SCC and Compass item-level comparison remains explicitly **not qualified**:
Compass/RI ordinary execution is blocked independently because the current
embedded 0.4.1 Assessment schema closure has no `independent.sql` Object branch,
and `RegisterWindowsSQL` fails closed. The canonical schema commit has the SQL
mapping file but does not yet admit that capability in
`assessment-language.schema.json`. This requires a coordinated schema + RI +
Tools decision, not a converter-only workaround.

## Reproduction

From the focused Tools worktree, use the exact schema and OVAL checkouts and
run the Go command twice, once per ZIP, with `--workers 1`; the exact commands,
source hashes, output inventory hashes, SCC hashes and hold counts are captured
in `SQLEXT-TO-INDEPENDENT-SQL-20261223.json`. Do not use the obsolete Python
converter, alter signed XML, or treat `--applicableToAll` as SQL version
applicability.

## Adversarial before/after check

The exact current `origin/main` converter (`be36ed0ae`) was run before the
alias change. It held 44/79 Instance Rules and 16/23 Database Rules on the
first SQLEXT mapping lookup (`no pinned capability mapping for OVAL Test
"sqlext_test"`). The focused change reduced those to 17/79 and 15/23 held,
while preserving explicit holds for source-binding and unsupported constructs.
The before/after counts are recorded in the JSON receipt; the reduction is not
being treated as proof of semantic or runtime equivalence.
