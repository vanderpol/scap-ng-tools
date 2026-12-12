# OVAL Self-Assertion Go conversion evidence

This durable receipt records the standalone OVAL conversion probe through the
schema-first Go lowerer. It is a conversion audit, not a runtime qualification
or release receipt. The complete per-hold record is in the adjacent JSON file;
no hold was relabeled as a successful conversion.

| Measure | Result |
|---|---:|
| Source XML files | 144 |
| Source Definitions | 167 |
| Native Definitions converted | 136 |
| Definitions held | 31 |
| Runtime evaluation | **Not run; external RI lane required** |

## Hold classification

| Classification | Count | Disposition |
|---|---:|---|
| `deprecated-source-construct` | 2 | Preserve as explicit holds; do not invent replacement semantics. |
| `native-schema-gap` | 4 | Native projection does not satisfy the pinned 0.4.1 schema; fix or hold. |
| `schema-mapping-gap` | 5 | Required schema-owned parameter has no source value/default; remain held. |
| `source-invalid` | 5 | Preserve source-invalid diagnostic; do not repair source silently. |
| `unsupported-source-construct` | 15 | Mapping/language coverage is absent or the construct is not representable; owner/schema decision or future bounded mapping work. |

The 31 held Definitions therefore have an explicit cause. The 136 converted
Definitions passed the local native schema gate only. Expected-result
comparison and actual RI execution remain an external qualification boundary.

> Superseded conversion rerun: `oval-self-assertion-go-conversion-20261213-v2.json`
> records the current 138 converted / 29 held result after generic multiple-State
> lowering. The original 136 / 31 receipt remains retained as historical evidence.
