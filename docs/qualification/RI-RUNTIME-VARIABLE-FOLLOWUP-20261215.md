# RI variable-lowering follow-up — 2026-12-15

## Scope

This is a generic converter correction for the root Ubuntu 24.04 RI diagnostic
lane. It remains a development qualification artifact. It does not claim
runtime equivalence, content release qualification, or an RI defect.

Reviewed base: `origin/main` at `7d604c13fbc8ba8012bf4e193411144f73485909`.
Implementation branch: `codex/ri-bundle-compatibility-20261215`.
Canonical SCAP-NG: `2d983fcbd7b2367d567ca8ccc689a378d08905e4`.
OVAL schema: `2f140ee5c5dd1ed9606fcd5afc301f6baeb48706`.

## Source/Python comparison and corrections

The root receipt identified three remaining converter-visible classes:

1. A Variable-backed `independent.shellcommand.command` was emitted as an
   `equals` selector. The Python/native baseline and RI contract use a direct
   `{"variable": ...}` execution operand. The Go lowering now consumes the
   profile's `allow_variable`, collection-parameter source map, and authored
   operation. Equality-capable execution parameters use the direct form;
   predicate parameters (for example a regex `pattern`) retain their typed
   predicate operation and `value_match`.
2. OVAL `local_variable/@datatype="int"` over lexical collected fields was
   emitted without the source-defined conversion. The Go lowering now proves
   the source expression domain from the OVAL graph and pinned mapping, then
   emits canonical `to_integer` only for a proven string-producing expression.
   Typed integer `count`, arithmetic, time-difference, and integer literal
   expressions are not cast. No declaration-level datatype or implicit cast
   was introduced.
3. OVAL `unique` has a lexical-string result. Native `unique` preserves its
   operand domain, so the Go lowering now uses the canonical empty-prefix
   `concat` projection before `unique`, preserving values, order, multiplicity,
   and status semantics.
4. OVAL `recurse_file_system` has an XSD default of `all` even when the source
   omits `<behaviors>`. The Go lowering now materializes that default only from
   the pinned source-schema defaults and an explicit mapping crosswalk, and
   never adds it to Object Set composition nodes.

These are schema/profile/source-driven changes, not Ubuntu or Rule-specific
exceptions. The emitted native documents remain 0.4.1 documents.

## Tests

Added converter tests for:

- direct collection-parameter Variable operands;
- predicate Variable operands for regex parameters;
- explicit integer conversion for polymorphic lexical collected fields;
- no cast for typed integer `count` expressions;
- source-schema filesystem default materialization.

Validation completed with the Go toolchain at `/home/u1239716047117002/go/bin`:

```text
go test ./...  PASS
go vet ./...   PASS
go run ./cmd/scapng ...                       PASS
go run ./cmd/scapng-compile ...               PASS
go run ./cmd/scapng-package-validate ...      PASS
```

## Regenerated package

The exact source ZIP and schema pins were retained. The regenerated package is:

```text
/tmp/scapng-go-variable-fix-final-20261215-3223907-package/xccdf_mil.disa.stig_benchmark_CAN_Ubuntu_24-04_STIG-package-001.scapng
SHA-256: 1a779ca1311094ed11a56171f03a8befe467418ea53e7ab86523faeb0cc68a13
```

Local package admission passed. The package contains 195 Rules and 381
Assessment references in 578 manifest objects.

The prepared root-test handoff is:

```text
/home/u1239716047117002/Documents/ChatGPT/ri-go-converter-variable-fix-final-1a779ca-root-test/package/package.scapng
```

The root wrapper was not executed because `sudo` requires the operator's
interactive password in this session. Run the existing wrapper with the exact
package after copying/using this path. Runtime diagnostics and expected-result
agreement remain unqualified until that run is complete.

## Remaining diagnostic disposition

The non-root execution of the regenerated package no longer emitted the prior
shell-command `command must be a string or one equals selector` diagnostic. It
still emitted `variable_dependency_collection_incomplete` for titled Variable
declarations. Independent RI evidence already identifies the cause: the RI
variable dependency planner strict-decodes only `kind` and `expression` and
rejects the schema-valid optional `title` member (RI #439). The native
0.4.1 `variable-expression.schema.json` explicitly permits `title`, and the
converter must retain source comments rather than strip valid metadata merely
to satisfy a mutable RI implementation. This is therefore an RI hold, not a
converter workaround opportunity. The root run must be repeated after RI #439
(and the related #440 path) is integrated.
