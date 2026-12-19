# Windows OVAL Self-Assertion conversion receipt — 2026-12-19

Status: **authoring conversion qualification; native Windows execution is a
separate gate**.

## Scope correction

The Windows platform directory is not the complete Windows applicability
scope. OVAL `independent` tests and generic variable-function tests live in
the shared `agnostic/` directory and must be included for Windows just as for
Unix/Linux. The earlier Windows-only conversion pass used only `windows/`, so
it correctly found no regex-function cases but was incomplete as a Windows
qualification corpus.

The corrected scope is:

- `agnostic/`: 35 XML files;
- `windows/`: 25 XML files;
- total: 60 XML files and 82 Definitions.

The agnostic source is shared, not rewritten or duplicated per platform. The
platform-specific independent files (`ind-def_*_windows.xml` versus
`ind-def_*_unix.xml`) are intentionally different where the native object
requires Windows or Unix collection semantics; they are not substitutes for
the shared agnostic function tests.

## Exact inputs

- Tools: `147e46a86f86552bca93b54f33928da99ea764ac`
  (`codex/oval-schema-sync-20261219`).
- Source: OVAL-Community SCAP Self-Assertion v1.0.1, pinned source commit
  `bb166ef4d6ebaf91d9ce036673845c529d514ab5`.
- SCAP-NG schema: `68f030c4ae728604b9969175cfa62171dccc771e`.
- OVAL schema/defaults: `2f140ee5c5dd1ed9606fcd5afc301f6baeb48706`.
- RI execution schema family in the active pin:
  `c1da5406d31da69f925a621a7d9c323951a7a1367fccc73a4a22fd14a61c0406`.
- Conversion receipt SHA-256:
  `219001762a769362369d34409bf0b54eb5c722838081c74e7f0eab7fa6e31636`.

Command:

```text
go run ./cmd/scapng-oval-self-assertion \
  --input <staged-root-containing-agnostic-and-windows> \
  --schema-root <schema-68f030c4> \
  --pin-file ./canonical-schema-pin.json \
  --oval-schema-root <oval-2f140ee5> \
  --workers 4 --output <unique-output>
```

Result: **77 converted, 5 held**, exit 0. The five holds are unchanged
canonical-language boundaries:

1. `escape_regex` not represented by the active variable-expression schema;
2. `glob_to_regex` not represented by the active variable-expression schema;
3. variable-Object UNION in `oval-def_object_component.xml`;
4. variable-Object UNION in `oval_check_enumeration_object_state.xml`;
5. variable-Object INTERSECTION in `oval_existence_enumeration.xml`.

These are now proven to be in the shared Windows applicability scope, not
RHEL-only artifacts. The converter successfully lowered the shared
`regex_capture` Definition; no converter hold was reported for that function.

## Function-location audit

The generic function cases are in `agnostic/`, including:

- `oval-def_regex_capture_function.xml` — converted;
- `oval-def_escape_regex_function.xml` — held at the active schema boundary;
- `oval-def_globtoregex_test.xml` — held at the active schema boundary;
- `oval-def_split_function.xml`, `oval-def_concat_function.xml`, and related
  functions — converted where represented.

Therefore Windows and Unix/Linux qualification must both consume the same
agnostic function conversion results, then add their platform-specific
`windows/` or `unix/` and `linux/` files. A Windows scan of only the
`windows/` directory cannot qualify these functions and must not be reported
as evidence that Windows lacks them.
