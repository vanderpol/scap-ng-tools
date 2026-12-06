# XCCDF 1.2 Results compatibility (development candidate)

Tools #141; downstream RI #408. This is an opt-in, non-semantic sidecar;
the canonical SCAP-NG 0.4.1 authoring schema and evaluation are unchanged.

```sh
scapng-convert-v04 --schema-root /path/to/pinned/schema \
  /path/to/source.zip --sha256 ORIGINAL_ARCHIVE_SHA256 \
  --all-rules --include-applicability --include-xccdf-compatibility \
  --output converted
```

The production CLI writes `compatibility/xccdf-1.2.json` and adds an
`xccdf_compatibility_ref` path and SHA-256 to `source-trace.json`.
The focused and full Python APIs accept
`include_xccdf_compatibility=True` and return the metadata as
`trace["xccdf_compatibility"]`. No extra native authoring document is
introduced. Inventory-only and standalone OVAL modes reject the CLI option.

The candidate format `scap-ng-xccdf-1.2-compatibility/1` preserves
source archive/member/component pins; exact Benchmark ID, version and
scoring model fragments; source Rule ID to native Rule ID mappings;
complete source Rule accounting including blocked and outside-focused
Rules; authored role, selection and weight attributes; ordered group
paths and group attributes; source Profiles and Values (parsed XML
fragments), and known Value-to-Parameter bindings from source trace.
Check metadata retains attributes, references and composition, not
embedded check bodies. XML fragments are not byte-identical source XML.
Retain the original verified source for unsupported policy resolution
and the optional original Benchmark plus TestResult export.

The sidecar includes exact emitted JSON member SHA-256 digests in CLI
output, plus document-object digests for Python callers. The latter are
Python sorted-key JSON serialization hashes, not RFC 8785 canonical
hashes; interoperable consumers should use the byte hashes where available.
The final package compiler must preserve the sidecar, verify its source and
native membership and bind it to the final package manifest and digest.
The sidecar is not itself signed, and the output trace hash alone does
not establish authenticity. Reject missing, ambiguous or mismatched
references. No final package-binding or scoring claim is made.

## Exporter boundary

NISTIR 7275 Rev. 4, sections 6.6.2, 6.6.4 and 7.3.2:
https://csrc.nist.gov/pubs/ir/7275/r4/upd1/final

Standalone XCCDF TestResult needs source Benchmark reference, target,
result identity and end time, selected Rule results and score. Profile
and effective values follow applied policy; ordinary Rule results do not
need full Rule/Group definitions or check bodies. Group hierarchy and
weights are preserved for default hierarchical scoring. Multi-check and
check association need separate qualification. Do not present source
check references as evidence that original OVAL was executed.

The exporter owns normative policy resolution (including inheritance,
refinements, selection, tailoring and role), scoring, actual execution
identity and result status mapping. Authored source role or default is
not the effective refined role. Unsupported/ambiguous source policies
and unbound values must remain explicit holds, not guessed scores or
manufactured checks. Canonical Rule summary maps to XCCDF info message.
ARF/full SCAP 1.4 conformance and OVAL result reconstruction are separate
research.

## Qualification

Focused tests: `PYTHONPATH=src python -m unittest discover -s tests -p 'test_xccdf_compatibility.py' -v`.

Tests cover synthetic source-derived metadata and mocked CLI output;
they do not establish source XSD validity, real converter end-to-end
qualification, all-65 parity, package retention, XCCDF output validity
or existing consumer interoperability. Run these and the full offline
converter suite from the exact branch and repeat with pinned real STIG
source before promotion. Keep all existing default output unchanged.
