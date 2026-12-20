# VS Code Assessment Studio toolchain contract

This document defines the editor-facing command boundary for SCAP-NG 0.4.1.
The editor invokes the Go tools; it does not import converter or normalizer
libraries, infer source semantics, or fall back to the historical Python
converter.

## Default commands

| Editor operation | Default executable | Required output boundary |
|---|---|---|
| Upgrade SCAP 1.4 content | `scapng` | New converter output directory containing `run.json`, source inventories, compatibility metadata, and native documents where representable |
| Import XCCDF 1.2 | `scapng-import-xccdf` | New schema-validated native authoring output; manual checks remain explicit |
| Normalize authoring repository | `scapng-normalize` | New transactional output directory plus normalization manifest |
| Compile shared authoring repository | `scapng-compile` | Self-contained `.scapng` package set |
| Package converted output | `scapng-bundle` | One RI-admissible `.scapng` package |
| Validate package | `scapng-package-validate` | Fail-closed package/reference/schema report |
| Sign package | `scapng-sign` | Detached signature; software certificates and PKCS#11 are supported |
| Verify package | `scapng-verify` | Signature and trust-root verification report |

The first three commands are the current Repository Maintenance page actions.
Compilation, package admission, signing, and verification should be exposed as
separate editor actions rather than hidden inside conversion or normalization.

## Invocation rules

Every authoring operation must supply:

- the exact canonical SCAP-NG 0.4.1 `schema/` root;
- the matching `canonical-schema-pin.json`;
- an input and a distinct new output directory;
- an explicit worker count for conversion/normalization;
- an optional source root only when referenced external SCAP XML is not
  embedded in the selected input.

The editor must invoke executables without a shell, display stdout/stderr and
exit status, retain the output receipt, and never treat process exit zero as
runtime or compliance qualification.

## Status boundaries

| Result | Editor treatment |
|---|---|
| `qualified`/validated output with no holds | Allow the next local development action, still show qualification boundary |
| `prototype_partial_native`, `held`, or incomplete output | Show an actionable hold; do not package or sign automatically |
| Schema/profile/reference failure | Fail closed and preserve the original input |
| Successful normalization | Offer the new output root; never overwrite the source repository |
| Successful package validation | Permit explicit compile/sign/verify actions; do not claim RI execution |
| RI `DIAGNOSTIC_ONLY` or runtime result | Display as runtime evidence, not authoring validation or compliance proof |

## Python boundary

`scapng-convert-v04` and historical Python normalization are retained only for
pinned differential qualification and migration evidence. They are not editor
fallbacks and must not be selected by default. New editor features must target
the Go command contracts above.

The Python baseline may be archived after the Go converter and authoring
normalizer satisfy the complete frozen 0.4.1 corpus parity gates. Its removal is
not part of the current editor integration change.

## Integration sequence

1. Bundle the platform-specific Go executables with the VSIX or resolve an
   explicitly configured external toolchain.
2. Add version/commit/schema-pin reporting to the tool discovery diagnostics.
3. Keep conversion, normalization, compilation, package validation, signing,
   and verification as separate commands and receipts.
4. Add editor-host tests for missing executables, stale schema pins, held output,
   transactional output, and nonzero exit diagnostics.
5. Add RI package admission only as a separate opt-in qualification action.

The editor remains an orchestrator and presentation layer. Schema semantics,
conversion, normalization, packaging, and runtime evaluation remain owned by
the Go tools, canonical schema, and RI respectively.
