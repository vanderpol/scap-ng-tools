# OVAL Self-Assertion Go conversion evidence

This durable receipt records the standalone OVAL conversion probe through the
schema-first Go lowerer. It is a conversion audit, not a runtime qualification
or release receipt. The complete per-hold record is in the adjacent JSON file;
no hold was relabeled as a successful conversion.

| Measure | Result |
|---|---:|
| Source XML files | 144 |
| Source Definitions | 167 |
| Native Definitions converted | 146 |
| Definitions held | 21 |
| Runtime evaluation | **Not run; external RI lane required** |

## Hold classification

| Classification | Count | Disposition |
|---|---:|---|
| `deprecated-source-construct` | 2 | Preserve as explicit holds; do not invent replacement semantics. |
| `source-invalid` | 5 | Preserve source-invalid diagnostics; do not repair source silently. |
| `unsupported-source-construct` | 14 | Mapping/language coverage is absent or the construct is not representable; owner/schema decision or future bounded mapping work. |

The current 21 held Definitions have explicit source-linked causes. The 146
converted Definitions passed the local native schema gate only. The v3 receipt
also binds every hold to its input XML SHA-256 and binds the complete 144-file
source manifest. Actual expected-result comparison and RI execution remain an
external qualification boundary.

> Historical receipts remain retained: the original 136 / 31 receipt and v2
> 138 / 29 receipt are comparison evidence. The current source-hash-bound
> receipt is `oval-self-assertion-go-conversion-20261211-v3.json`; the added
> OVAL schema-default lane and canonical datatype/var-check fixes account for
> the current 146 / 21 result.
