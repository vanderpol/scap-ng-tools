# Windows OVAL `none satisfy` conversion receipt — 2026-12-18

## Disposition

`none satisfy` is supported, not an obsolete spelling. The Go lowering fix in
this branch removes a false hold for a normal string-valued Windows Registry
State when a numeric string-to-integer compatibility rule is present for the
same capability. The compatibility cardinality contract is now enforced only
after the guard has been proven to select the adaptation. An unrelated
`reg_sz` value therefore retains its authored predicate and `entity_check`.

The source `entity_check="none satisfy"` is emitted as
`values_matching: none`; this is the native 0.4.1 cardinality with the same
truth condition. The source regex and `values_found: one_or_more` are retained.
No ACL, collector, evaluator, or SCAP-NG semantic change is made here.

## Normative cross-check

Inputs were checked against the exact pinned sources:

- OVAL 5.12.3 checkout `2f140ee5c5dd1ed9606fcd5afc301f6baeb48706`,
  `oval-schemas/oval-common-schema.xsd`: `CheckEnumeration` includes the exact
  token `none satisfy`, whose documentation says the result is true when none
  of the individual results under consideration are true.
- The same XSD marks `none exist` as deprecated (introduced replacement:
  `none satisfy`, with existence separated into `check_existence`). Thus
  `none exist` is legacy test-level vocabulary, not a replacement for the
  current State entity check.
- Canonical SCAP-NG 0.4.1 `2d983fcbd7b2367d567ca8ccc689a378d08905e4`
  admits native `none` in the `match_quantifier`/`cardinality` vocabulary.
  The canonical fidelity ledger also records the OVAL `none satisfy` meaning.

## Source witness and result

The V1R1 Windows Server 2025 source ZIP SHA-256 is
`2f46264b5fa21c8a033236121794ebe372314bf7458dac0aca4f81179fe7ece0`.
Rule `SV-278087r1182272` contains two registry State values with
`entity_check="none satisfy"` for the negative `RequireMutualAuthentication`
and `RequireIntegrity` regexes. After the fix, both lower to
`values_matching: none` and the V1R1 conversion has only the two previously
accepted deprecated-source holds (`user_test` and `wmi_object`); the
`SV-278087` rule is no longer held for `none satisfy`.

The V1R2 source was also inspected. Its source ZIP SHA-256 is
`d168f9728ece7e32747b6906c715bbc9d337dc2536ec30cf53567673b16a0a8d`.
The conversion retains the same accepted deprecated `user_test`/`wmi_object`
holds and two explicit source-manual holds described below.

## Zero-object Tests

The zero-object cases are present in the source OVAL; they are not invented by
the converter:

- `SV-278131r1266512` includes `tst:27813106`, with no `object` child. Its
  source comment begins `Unknown Test Results - An auditor must review results
  gathered ...` and explicitly says the centralized transcript-directory case
  requires manual review. The same definition contains the executable Tests
  `27813101`, `27813102`, `27813103`, and `27813105`, which do have Objects.
- `SV-289259r1270884` includes `tst:28925901`, with no `object` child. Its
  source comment likewise says `Unknown Test Results - An auditor must review
  results gathered ...`; its second Test, `28925902`, has the one Object
  reference and is a manual-review command check. The Definition metadata says
  informational checks are reported as unknown.

These are source-side unknown/manual placeholders, not valid native collection
Tests. The converter correctly does not fabricate an Object or claim an
automated result. They remain explicit qualification holds until the source
content supplies a real Object or the owner approves a native manual/unknown
representation.

## Verification

- `go test ./...` — PASS
- `go vet ./...` — PASS
- Targeted Windows V1R1 conversion at this branch head — 291 Rules, 878 native
  documents, 2 held Rules, both accepted deprecated constructs.
- Targeted Windows V1R2 conversion — 291 Rules, 873 native documents, 4 held
  Rules: two accepted deprecated constructs and the two source zero-object
  manual/unknown placeholders.
- Native/runtime equivalence and Windows Server 2025 execution remain
  unqualified; these are conversion receipts, not RI or SCC parity proof.
