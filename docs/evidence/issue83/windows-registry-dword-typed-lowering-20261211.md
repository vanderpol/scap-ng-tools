# Windows Registry typed-lowering follow-up (2026-12-11)

This receipt addresses the Windows owner finding that prior Python-converted
Rules compared integer `REG_DWORD` evidence against string operands. The Go
converter now performs a bounded, source-only narrowing step: it requires a
same-State `type` equality whose schema-owned crosswalk proves `dword` or
`dword_big_endian`, and a single source constant with canonical unsigned
32-bit decimal lexical form. It emits a JSON number and removes the
Variable-only `value_match` modifier when the reference has been statically
replaced.

It does not inspect host evidence, use value-name allowlists, universally cast
strings, or add benchmark-specific exceptions. Leading-zero values,
out-of-range values, unresolved or multi-valued Variables, mixed types,
unguarded values, and non-equality operations remain held or source-faithful.
The original lexical/datatype and source closure remain available through the
XCCDF compatibility sidecar and provenance records.

Pinned Chrome source verification:

- 46 source Rules, 94 native JSON/YAML pair documents plus Benchmark and
  applicability documents;
- 32 statically proven DWORD rows, all 32 emitted integer comparison values;
- zero statically proven DWORD rows emitted as strings;
- `reg_sz` string controls remain strings;
- all emitted documents passed the pinned 0.4.1 schema gate.

Full current corpus verification with the same commit processed 66 packages and
9,293 Rules, emitted 17,864 native documents, and held 427 Rules. The increase
in explicit holds versus the previous receipt is intentional: unresolved
Registry type guards are no longer allowed to pass as apparently converted
string comparisons. The independent reverse probe produced 66/66
well-formed and OpenSCAP XCCDF-valid XML files, projected 8,866/9,293 Rules,
and marked all packages non-equivalent (29 unsupported, 37 expected-
noninvertible).

This is conversion/schema and reverse-conformance evidence only. Windows RI
replay, semantic equivalence, package compilation, signing, and release
qualification remain separate holds.
