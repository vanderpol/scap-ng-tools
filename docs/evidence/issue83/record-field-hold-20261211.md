# OVAL `record_field` canonical-language hold

Six corpus Rules use an OVAL Variable `object_component` with
`record_field` (`name` or `data`). The active pinned SCAP-NG 0.4.1
`variable-expression.schema.json` represents a collected-values expression as
`values: {object, field}` with `additionalProperties: false`; it has no
record-member selector. The inactive migration-candidate schema is not an
authoring contract and cannot authorize a conversion.

The Go converter therefore retains these Rules as explicit
`unsupported-source-construct` holds. It does not flatten record data, append
`record_field` to the native expression, or substitute a shell/registry value.
A valid implementation requires a canonical-language decision plus matching RI
collection/evaluation semantics, not a converter-only workaround.
