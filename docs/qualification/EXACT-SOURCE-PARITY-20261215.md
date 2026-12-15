# Exact-source Python/Go conversion parity — 2026-12-15

This receipt compares clean Python and Go runs over the same pinned source ZIP
bytes and canonical SCAP-NG schema. It is differential development evidence;
it is not runtime equivalence or release qualification.

## Matched inputs

- Source ZIP SHA-256: `9429eb85a8fd36f9b46360f1567a61c251a0a8016b5575d8e595536b41dbca42`
- Canonical schema commit: `2d983fcbd7b2367d567ca8ccc689a378d08905e4`
- Go converter commit: `225a9f6f2`
- Python converter commit: `fc857c96bbb850168cc730e55d03e18d4ea895c7`
- Complete schema-family digest: `dc650646a24e727e68de242027cca3058683accc531f07bf6ace217609755b24`
- Assessment execution-family digest: `56d6e0ace6032a505bdcf61f9140436a1f480d696f7441237c2864ada4ade7d6`

## Results

- Source Rule IDs: **195/195 equal**
- Rule metadata signatures: **195/195 equal**
- Source check closure: **195/195 equal**
- Source Definition closure: **195/195 equal**
- Effective profile selection: **11/11 equal**
- Applicability conditions: **6/6 each; source ID/href sets equal**
- Executable Assessment signatures: **158 equal, 37 different**
- Go package SHA-256: `a3b808d06f8cf519498510d31400c35c41bfe313832dddb55d726813996fff37`

The 37 Assessment differences remain explicit in the JSON receipt. They are
not normalized away or treated as runtime equivalence. The signature comparison
removes only document IDs, non-executable metadata, source-reference fields,
reference IDs, and equivalent `filesystem: all` default materialization; it does
not erase operands, predicates, cardinality, or evaluation structure.

## Identity and provenance disposition

Go preserves the source XCCDF Benchmark identity:
`xccdf_mil.disa.stig_benchmark_CAN_Ubuntu_24-04_STIG`. The historical Python
run uses a normalized compatibility ID. This is an intentional identity-policy
difference, not a semantic equality claim. Short human-readable Benchmark IDs
remain deferred to the 0.5.0 tracker.

The applicability source identities match, while provenance kinds/hashes may
differ because the two converters hash different source-expression scopes. This
must remain visible until independently reconciled; it is not evidence that the
applicability executions are equivalent.

See `exact-source-parity-20261215.json` for the source-bound machine-readable
receipt and every Rule-level Assessment difference.

### Current difference disposition

The nil-entity and lexical-whitespace corrections reduce the diagnostic
difference count from 42 to 37. The remaining differences are not assumed to be
defects or equivalent: they include Python shared-object/constant-Variable
materialization versus Go source-preserving references, native predicate-wrapper
form, optional datatype/default materialization, and typed operation spelling; `SV-270816` is now lowered as
`float_greater_than_or_equal`. The machine-readable receipt
retains this disposition and the complete Rule list.

### Package digest mismatch disposition

The first exact-source package comparison exposed a packaging, not content,
difference: the manifest embedded the local `authoring_root` basename. Thus
compiling identical authoring bytes from different temporary directories changed
the archive digest. The compiler now emits the stable marker
`authoring-repository`. Two different local roots produced the identical package
SHA-256 `44d29e2a38bcf9018e9775282c78c4146922a83e1df1097f8cc3cf4b24e60788`, and
both packages passed local preflight.

### RI manifest object-key correction

The first exact package admission run exposed a separate package contract defect:
manifest object map keys were raw logical IDs. RI admission accepted the archive,
but execution could not resolve the applicability Assessment because the RI index
requires typed keys. The compiler now emits `benchmark`, `rule:<id>`,
`assessment:<id>`, and `applicability_catalog:<id>` keys; native document
references remain raw logical IDs. The regenerated package has SHA-256
`f2f8d9c3069572c433dc3c87fcf05940a9bdbf8be482bdf51b37afcd3e686394` and passes
local package preflight. RI execution of this exact archive is pending.


The latest package digest includes generic RI contract corrections for profiled
collection-parameter operations, nullable selectors, and Variable embedded
Object capability identity. The 37 Assessment signature differences remain
unchanged and unqualified; this is not a runtime-equivalence claim.
