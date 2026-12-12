# Schema-first Go full conversion receipt (2026-12-13)

The pinned Q4 `Current` directory was converted with eight workers using the
canonical SCAP-NG 0.4.1 schema and OVAL 5.12.3 schema pins.

- 66 packages / Benchmarks
- 9,293 source Rules
- 17,952 native documents for 8,910 Rules
- 383 Rules held explicitly
- 0 source-component closure holds
- 771,570,821 bytes of output
- 66 per-Benchmark compatibility sidecars; largest: 31,045,177 bytes
- Sidecar `source_tree` is the XCCDF Benchmark subtree; OVAL/CPE identity and
  component provenance remain in compact linkage structures.

Hold classes are 169 deprecated, 113 owner-excluded, 86 source-invalid, 9
source-binding, and 6 unsupported. No schema-mapping-gap holds remain.
All emitted native documents passed the pinned local schema gate. The strict
conversion gate remains intentionally failing while held Rules exist.

This receipt does not establish RI execution, runtime equivalence, semantic
source equivalence, signing, or release qualification. Legacy direct and
observation conversion logic was not used.
