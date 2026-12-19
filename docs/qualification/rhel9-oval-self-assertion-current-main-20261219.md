# RHEL 9 OVAL Self-Assertion conversion receipt — 2026-12-19

Status: **authoring conversion qualification; native RHEL/SCC execution not
completed in this receipt**.

## Exact inputs

- Tools base: `9300c1e63589ef72dcdf025d221b31acf9cb9303` (current
  `origin/main`, including Go OVAL lowering PR #154).
- Source: `OVAL-Community/SCAP-Self-Assertion` release `v1.0.1`, immutable tag
  commit `bb166ef4d6ebaf91d9ce036673845c529d514ab5`.
- GitHub tag archive SHA-256:
  `5c99f9150662ad4025b26f09141c858bfa520c8cf9e8cf1cb099573b8b0c0305`.
- Canonical SCAP-NG schema: `2d983fcbd7b2367d567ca8ccc689a378d08905e4`;
  family SHA-256:
  `dc650646a24e727e68de242027cca3058683accc531f07bf6ace217609755b24`.
- OVAL schema/defaults:
  `OVAL-Community/OVAL@2f140ee5c5dd1ed9606fcd5afc301f6baeb48706`.
- `support.zip` SHA-256:
  `09dff17dbd73b1bf3a1d6c933c2b569463907acc9f2712503580fb7a3aa18f16`.
- `unix_symlink_support.tarz` SHA-256:
  `45a26e739d0aa77de9c448f29e66797f5ff4c683cacfbe932b9ed4852d1fb148`.

The source XML was not modified. Support files were extracted to an isolated
Linux qualification directory with the prescribed `support/` and symlink
fixture layout. The target VM was unavailable during this local conversion
pass, so `/opt/support` was not modified.

## RHEL-applicable source conversion

Scope was `agnostic/`, `unix/`, and `linux/`: 63 XML files and 75 Definitions.
Command:

```text
go run ./cmd/scapng-oval-self-assertion \\
  --input <staged-agnostic-unix-linux-root> \\
  --schema-root /tmp/scap-ng-schema-2d983fc-20261218-a1/schema \\
  --pin-file ./canonical-schema-pin.json \\
  --oval-schema-root /tmp/oval-5.12.3-qualification \\
  --workers 4 --output <unique-output>
```

Result: **70 converted, 5 held**, exit 0. The probe intentionally labels the
run `prototype_oval_native_runtime_pending`; held source definitions remain
explicit and are not treated as executable release content. The run receipt
SHA-256 was `3634c98c0f62107d38adffa456c5b2a1eb47c7add5753e258fd872b9a69c7736`.
A full-corpus replay (143 XML files, 166 Definitions) produced 161 converted
and the same five holds.

An independent current-branch replay on `a47163212` (the converter implementation
remains `db628f984`) used a newly staged copy of the 63-file RHEL scope and
produced the same **70 converted / 5 held** result. Its exact `run.json`
SHA-256 was `6fb15dde5b14ea1451d4030aea7533fa409a0bdb72d86e8e5ab2ee284635cc35`.
The five hold IDs and reasons were unchanged.

## Generic correction

The current Go lowering path now ignores inherited OVAL `notes` metadata while
retaining it in the source graph/provenance. Notes are descriptive metadata,
not selectors or collection parameters; requiring a native `notes` field would
change neither collection nor evaluation semantics. A positive regression test
proves executable selectors remain and metadata is not emitted into the native
Object.

## Remaining five holds

1. `escape_regex` is present in OVAL 5.12.3 and the Self-Assertion source, but
   is absent from the active `variable-expression.schema.json`. The separate
   `variable-function-expression.schema.json` is explicitly inactive and is
   not referenced by Assessment; no converter-only workaround is safe.
2. `glob_to_regex` has the same active-schema boundary.
3. `oval-def_object_component.xml` uses a Variable-Object UNION. Direct
   single-`var_ref` Variable-Objects are lowered, but the Set boundary is not
   representable without changing population/status semantics.
4. `oval_check_enumeration_object_state.xml` uses a Variable-Object UNION for
   object/result cardinality and remains held.
5. `oval_existence_enumeration.xml` uses Variable-Object INTERSECTION and
   remains held; native `unique` is not an intersection substitute.

These are explicit canonical-language/mapping boundaries, not RHEL collector,
ACL, SCC, or content-signing failures. Resolving the two function holds or the
Set/Filter holds requires an owner-approved canonical contract plus coordinated
Tools/RI changes; this receipt does not make that architectural decision.

## Verification

- `go test ./...`: PASS.
- `go vet ./...`: PASS.
- `go test ./internal/convert ./internal/profile`: PASS.
- Negative source-shape tests for unsupported Variable-Object Set forms remain
  PASS; no source XML was rewritten and no expected result was supplied to the
  converter or evaluator.
- No RI native execution, SCC item comparison, RHEL host scan, or compliance
  equivalence claim is made here.
- Full local Python regression: `558` tests passed, `18` skipped under the
  exact canonical schema pin. The Windows-file recursion regression assertion
  was corrected on this branch to address the flat 0.4.1 Object shape; no
  production conversion semantics changed.
