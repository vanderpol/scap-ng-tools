# Go OVAL function and Variable-Object qualification — final 0.4.1 replay — 2026-12-19

This receipt covers the **Go** converter only. The obsolete Python converter and
normalizer are not an implementation or qualification dependency.

## Exact inputs

- Tools integration: `scap-ng-tools` main at `64d80f9025f375d4a96827def0694e249feef0a7`
  (implementation commits `285d7e877` and `965506ce7`).
- Canonical SCAP-NG schema: `scap-ng` main at
  `219abd88de7578239d17059fb2e89d1624c67d29` (PR #150 merged).
- SCAP-NG flat schema family SHA-256:
  `04bffe4d5eefd7a2f6b01ae46ee999a0235621913437f7bb045f22bc8433c58a`.
- Assessment execution family/closure used by the current RI schema pack:
  `c1da5406d31da69f925a621a7d9c323951a7a1367fccc73a4a22fd14a61c0406`.
- OVAL v5.12.3 schemas: `2f140ee5c5dd1ed9606fcd5afc301f6baeb48706`.
- OVAL Self-Assertion v1.0.1 source scope: exact source checkout used by the
  prior receipt; the conversion input directory is
  `/tmp/oval-windows-agnostic-scope-20261219`.

## Go changes qualified

- Lowers OVAL `escape_regex` and `glob_to_regex` as typed native expressions.
- Preserves explicit `glob_noescape` and rejects malformed boolean source values.
- Materializes only finite, unfiltered, constant Variable-Object
  `UNION`/`INTERSECTION`/`COMPLEMENT` populations as typed native constants.
- Rejects dynamic, filtered, mixed-datatype, cyclic, and oversized Set shapes.
- Ignores inherited OVAL `notes` metadata for executable Object lowering while
  retaining it in source provenance.

## Final replay results

Using the exact Go command `scapng-oval-self-assertion` over the shared
agnostic/windows scope:

- 60 XML files
- 82 Definitions
- **82 converted / 0 held**
- `run.json` SHA-256:
  `29faef679f267fabc31879bb10b719b4bfd23117349aaa9deded745b85f6ad86`
- Reproducible replay archive SHA-256:
  `9ba0a15bba69181297c4e0cb4bf842a1771e6a105c3f810d55e7f1b8c04857a5`

The replay is authoring/conversion qualification, not native host evaluation. RI
runtime execution and SCC item-level equivalence remain separate gates.

## Tests

- `go test ./...`: PASS
- `go vet ./...`: PASS (prior implementation qualification; rerun on the final
  repin branch before merge)
- Python active-pin, semantic-pack provenance and operation-coverage tests: PASS
- Positive, negative, mutation-style and bounded-population tests remain in
  `internal/convert/lower_test.go`.

## Explicit remaining hold

The two functions are now admitted by the merged 0.4.1 schema and converted by
Go with zero corpus holds. The RI native schema pack has the matching
`c1da5406...` execution identity in the qualification worktree, but its runtime
branch still requires final independent RI tests and receipt publication before
claiming native evaluator equivalence.
