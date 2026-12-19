# Go OVAL function and Variable-Object qualification — 2026-12-19

This receipt covers the **Go** converter only. The obsolete Python converter and
normalizer are not an implementation or qualification dependency.

## Inputs

- Converter commit: `285d7e877` (`codex/go-oval-functions-qualification-20261219`)
- OVAL Self-Assertion source: v1.0.1, source commit
  `bb166ef4d6ebaf91d9ce036673845c529d514ab5`
- Raw source corpus SHA-256: `e43bb4a1bcc8a313d1942802221a497980d49422969222481561d06b425a9082`
- OVAL schema/defaults: `2f140ee5c5dd1ed9606fcd5afc301f6baeb48706`
- Canonical SCAP-NG schema candidate: `scap-ng#68f030c4ae728604b9969175cfa62171dccc771e`
  (schema PR #150; not yet on `scap-ng/main` at receipt time)

## Go changes qualified

- Lowers OVAL `escape_regex` and `glob_to_regex` as typed native expressions.
- Preserves `glob_noescape` when explicitly present and rejects malformed boolean
  source attributes.
- Materializes only finite, unfiltered, constant Variable-Object
  `UNION`/`INTERSECTION`/`COMPLEMENT` populations as typed native constant
  Variables.
- Rejects dynamic, filtered, mixed-datatype, cyclic, and oversized Set shapes.
- Ignores inherited OVAL `notes` metadata for executable Object lowering while
  retaining it in source provenance.

## Results

Using the exact Go command `scapng-oval-self-assertion` over the shared
`agnostic/` plus `windows/` scope:

- 60 XML files
- 82 Definitions
- **82 converted / 0 held**
- `run.json` SHA-256:
  `2b22e23d9c4b0a721aac20b003d1574ae49a69a07e6fdf0fc07f57093aba2107`
- Packaged replay SHA-256:
  `d0e67c78decf0224d1af94b173a2cdfc03a1e0cc870723e72bf9aee8500f5f81`

The same Go commit against the current `scap-ng/main` schema pin remains
**80 converted / 2 held**, because that pinned schema predates the admitted
`escape_regex` and `glob_to_regex` branches. This is an explicit cross-repository
integration dependency, not a converter failure.

## Tests

- `go test ./...`: PASS
- `go vet ./...`: PASS
- `git diff --check`: PASS
- Positive, negative, mutation-style and bounded-population tests are in
  `internal/convert/lower_test.go`.

Native RI execution and SCC item-level equivalence remain separate gates from
this conversion receipt.
