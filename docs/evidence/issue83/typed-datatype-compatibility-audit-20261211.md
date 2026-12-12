# Profile-driven typed datatype compatibility audit

This receipt records the bounded typed-comparison change for Tools #83. The
converter now applies a compatibility rule only when the pinned profile proves
all of the following: source datatype, mapped guard field/value, allowed
operation, and bounded lexical parser. There is no capability-specific Go cast
and no host observation/direct-assessment fallback.

## Full-corpus result

- Input: 66 pinned SCAP 1.4 packages; archive-list SHA-256 is recorded in the
  companion JSON.
- Conversion: 9,293 source Rules and 17,864 native documents; `8866`
  `converted_with_hold`, `427` held.
- Source comparisons audited: 10,952; 5,239 link to emitted source records.
- Numeric-capable source-string comparisons: 1,306 overall; 641 linked.
- Linked source-string comparisons emitted as native integers: **34**, all
  profile-proven.
- Unprofiled source-string-to-number emissions: **0**.
- Linked numeric-capable source strings preserved as strings: 485.
- Linked numeric-capable comparisons held/missing: 122; they were not cast.
- Source numeric values emitted as native numeric values: 1,456.
- Source numeric Variable references remain Variable references: 389.
- 5,713 source comparisons have no emitted source-record linkage and remain
  explicit audit holds.

The independent machine-readable report is retained at
`/tmp/scapng-go-typed-20261211e/numeric-string-audit.json` with the SHA-256 in
the companion JSON. It reads original XML and emitted native JSON independently
of the lowering implementation.

## Contract and boundaries

The current canonical 0.4.1 mapping files describe the relevant field and enum
vocabulary but do not yet carry a machine-readable cross-type rule. The pinned
`canonical-schema-pin.json:datatype_compatibility` overlay supplies that
explicit contract for `windows.registry` and `windows.ntuser`, and the loader
rejects a conflict if canonical mapping-local metadata is later added.

The rule is deliberately narrow: canonical unsigned decimal, 32-bit DWORD or
64-bit QWORD, equality only. Invalid, noncanonical, out-of-range, unresolved,
or differently operated values remain held. This receipt does not claim source
semantic equivalence, RI execution, reverse-XCCDF equivalence, signing, or
release qualification.

## Independent reverse probe

The separate reverse-XCCDF probe was run against this output with
`/usr/bin/oscap`: 66/66 XML documents were well formed, 66/66 passed independent
XCCDF validation, and 0/66 were equivalent. The report is retained outside Git
at `/tmp/scapng-go-typed-20261211e-reverse/reverse-report.json`; its SHA-256 is
recorded in the companion JSON. The non-equivalence results are expected probe
holds (37 expected-noninvertible, 29 unsupported), not a claim of lossless
round-trip or RI parity.
