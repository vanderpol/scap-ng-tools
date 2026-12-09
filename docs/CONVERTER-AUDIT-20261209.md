# Converter status and direct-converter fix audit

**Audit date:** 2026-12-09  
**Tools `main`:** `37e795aa050ced0a3694a91e62952eb5c328d454`

## Executive result

There is no separate schema-to-schema converter executable in this repository.
The supported 0.4.1 conversion entry point is:

```text
scapng-convert-v04
  -> scap_ng_tools.converter.direct04:main
  -> package-local _v04_runtime/v04_direct_converter
```

`direct04.py` is the current wrapper and admission boundary. It selects the
pinned flat canonical schema, installs the reviewed 0.4.1 adapters, loads the
source-pinned conversion engine, validates generated native JSON/YAML, and
writes source/provenance receipts. The package-local `_v04_runtime` engine is
an internal implementation dependency of that supported converter; it is not a
second user-selectable converter.

The conversion is **SCAP 1.4 XCCDF/OVAL source to SCAP-NG 0.4.1 native
JSON/YAML**, with schema and semantic admission. It is not a trivial structural
JSON-schema transform. The historical standalone research checkout, its CLI,
and direct invocation of `v04_direct_converter.py` are **DO NOT USE** for
content generation.

The `authoring/direct-slice` path name is an output-layout compatibility name;
it does not identify a second converter. It should not be used as evidence that
an obsolete CLI was selected.

## Fix audit: 2026-11-24 through 2026-12-09

The active `main` contains most of the implementation changes below. A few
changes exist only on parallel branches and require an explicit merge review.
There is no separate schema-to-schema target into which these fixes can
currently be ported; the merge target is the active `scapng-convert-v04`
pipeline itself.

| Commit | Change | Active path | Disposition |
|---|---|---|---|
| `a5bf152d` | Preserve source identity for production collisions | runtime/source trace | Present in active converter |
| `ac8b88f1` | Admit canonical finite OVAL floats | semantic admission/runtime | Present in active converter |
| `12bfd2b0` | Amortize serialized schema validation | `direct04.py` validation | Present in active converter |
| `f426fc2c` | Resolve stale CPE component hrefs by definition identity | source/applicability | Present in active converter |
| `63788adf` | Preserve explicit source record-member cardinality | runtime authoring projection | Present in active converter |
| `6877daf4` | Preserve WMI projection spelling | runtime WMI projection | Present in active converter |
| `0771a17b` | Align WMI projections with trailing predicates | runtime WMI projection | Present in active converter |
| `2813588` | Preserve empty Windows user-right populations | runtime user-right projection | Equivalent logic is present through `dc79edc` on `main`; original commit is not an ancestor |
| `dc79edc` | Preserve empty user-right populations in the Windows path | runtime user-right projection | Present in active converter |
| `e32bcde` | Restore OVAL lowercase record fields after correction review | runtime compatibility | Present in active converter |
| `0933fce` / `6203182` | Preserve XCCDF Rule roles and repin the canonical schema | schema/source projection | Role behavior ported in `8a45e28`; broad schema-pin branch remains unmerged |
| `d3dcb7f` | Add opt-in XCCDF compatibility sidecar | `direct04.py` | **Not on `main`; optional compatibility feature, pending review** |
| `7c2963b9` | Preserve pattern populations and generic Cmdlet inputs | runtime authoring projection | Present in active converter |
| `3fa431ff` / `e7b48131` | Preserve typed Cmdlet property-list cardinality | runtime Cmdlet projection | Present in active converter |
| `c6403bd1` | Lower Cmdlet unique property lists | runtime Cmdlet projection | Present in active converter |
| `d55629c9` | Project XCCDF fixes into Rule remediation | runtime Rule projection | Present in active converter |
| `6661194a` | Project XCCDF metadata into Rules | runtime Rule projection | Present in active converter |
| `90c1728d` | Bound authoring artifact filenames | runtime/output writing | Present in active converter |
| `37e795aa` | Publish readable benchmark identities | runtime/output manifest | Present in active converter |

The two duplicate-looking pairs reflect the actual merge/review history.
`2813588` was superseded in the active source by `dc79edc`. The source-faithful
role behavior from `6203182` was ported as `8a45e28`; its broad schema-pin
branch and the compatibility-sidecar change remain separate review items. No fix was
found on a separate, newer schema-to-schema converter branch.

## Important release finding

The converter fixes and package applicability qualification are separate
boundaries. A conversion can be current and schema-valid while the resulting
`.scapng` package is still unable to establish a compliance score. The package
release builder must add and validate:

```text
manifest.build_provenance.applicability_assembly.condition_maps
```

That field is required for RI platform-applicability provenance. It is a
release/package assembly gate, not a reason to select the historical direct
CLI or to revert converter fixes.

## Required operational rule

Before any future content generation, record all of the following in the
release receipt and fail closed if any are missing:

- Tools commit and `scapng-convert-v04` entry point;
- canonical schema commit and aggregate digest;
- source archive commit and SHA-256;
- generated package count and per-package converter commit;
- applicability assembly condition maps;
- signature and trust-root verification;
- package installation destination and resulting content-store digest.
