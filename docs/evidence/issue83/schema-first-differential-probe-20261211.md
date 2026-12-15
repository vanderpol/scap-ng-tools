# Schema-first differential and reverse probe receipt

This receipt records an independent diagnostic run of the Go converter and
reverse-XCCDF probe against the Oracle Linux 8 source package. The existing
0.4.1 Q4 corpus was used only as read-only comparison evidence; its historical
`direct-slice` paths and native IDs were not imported or promoted.

- Candidate profile: SCAP-NG 0.4.1 at `2d983fcbd7b2367d567ca8ccc689a378d08905e4`
- OVAL schema: `2f140ee5c5dd1ed9606fcd5afc301f6baeb48706`
- Source archive SHA-256: `31ae6bb6d37920e2fac7451ff116719f87072132c1499a4af5c4def9c6b02d96`
- Source Rules: **378**
- Source Rule IDs joined by the source identity contract: **378/378**
- Candidate native mappings: **378**
- Historical status differences: **378**; this is expected because the candidate uses a separate schema-first status/hold contract.
- Historical native-ID non-reuse differences: **378**; this is expected and prevents old generated IDs from becoming normative.

The independent reverse projection produced **378/378** well-formed Rules and
passed OpenSCAP XCCDF validation. It reported `equivalent: false` with
`expected-noninvertible`, because the probe does not synthesize OVAL
Definitions/Tests/Objects/States and does not reconstruct all Rule metadata,
Group metadata, Profile controls, or check content. This is useful conformance
and loss evidence, not a runtime or semantic-equivalence claim.

The Oracle package was also converted with one and four workers. All **760/760** non-`run.json` output files matched SHA-256, with no missing or extra files.
