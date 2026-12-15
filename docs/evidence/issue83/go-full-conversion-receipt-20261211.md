# Schema-first Go full conversion receipt (2026-12-11)

The pinned Q4 `Current` directory was converted with eight workers using the
canonical SCAP-NG 0.4.1 and OVAL 5.12.3 pins.

- 66 packages / Benchmarks
- 9,293 source Rules
- 17,952 native JSON documents for 8,910 Rules, with matching YAML documents
- 35,904 native JSON/YAML files
- 383 Rules held explicitly
- 0 source-component closure holds
- 859,408,973 bytes of output including native JSON/YAML pairs
- 66 per-Benchmark compatibility sidecars

Hold classes remain explicit: 169 deprecated, 113 owner-excluded, 86
source-invalid, 9 source-binding, and 6 unsupported. All emitted native
documents passed the pinned local schema gate. The strict conversion gate
remains intentionally failing while held Rules exist.

The independent reverse probe produced 66/66 well-formed and OpenSCAP
XCCDF-valid XML documents and projected 8,910/9,293 Rules. It reported no
semantic equivalence: Rule/check/OVAL metadata, Group/Profile/Value content,
and held membership are explicitly reported as loss or unsupported surfaces.

The synthetic result-linkage probe emitted 9,293 `notchecked` records, but its
independent XCCDF validation is a schema hold because the probe does not invent
a score. See
`synthetic-results-probe-schema-hold-20261211.*`.

This receipt does not establish RI execution, runtime equivalence, signing, or
release qualification. Legacy direct and observation conversion logic was not
used.

The current converter was rerun with eight and one worker after YAML pair emission. All **36,036/36,036** non-`run.json` files matched SHA-256, with no missing or extra files; both runs processed 9,293 Rules, emitted 17,952 JSON documents plus 17,952 YAML documents, and held 383 Rules.

The independent reverse probe was rerun against the current JSON/YAML output: 66/66 XML documents were well formed and XCCDF-valid, projecting 8,910/9,293 Rules; equivalence remained explicitly unqualified. The synthetic results probe linked 9,293 `notchecked` records and retained its 66/66 XCCDF TestResult schema holds.
