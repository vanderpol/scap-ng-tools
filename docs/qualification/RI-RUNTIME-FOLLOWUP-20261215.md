# Runtime-difference follow-up — 2026-12-15

## Scope

This is a bounded correction to the controlled Ubuntu 24.04 comparison lane.
It does not claim runtime equivalence or release qualification. The source ZIP,
canonical schema pin, and OVAL schema pin are unchanged from the package
compatibility checkpoint.

## Root causes corrected

### OVAL existence cardinality

`check_existence=any_exist` was incorrectly lowered by Go's default branch to
`items_found: one_or_more`. OVAL `any_exist` is true for an empty population,
so the native 0.4.1 representation is `zero_or_more`. The same generic mapping
also now preserves `only_one_exists` as `exactly_one`; `none_exist`,
`at_least_one_exists`, and `all_exist` retain their established mappings.

The concrete Rule-level witness was:

- source Rule: `xccdf_mil.disa.stig_rule_SV-270772r1066805_rule`
- source Tests: `oval:mil.disa.stig.ind:tst:26047400` and
  `oval:mil.disa.stig.ind:tst:26047401`
- source `check_existence`: `any_exist`
- previous Go output: `items_found: one_or_more`
- corrected Go output: `items_found: zero_or_more`
- independently matching Python baseline: `items_found: zero_or_more`

An adversarial table-driven Go regression covers all five OVAL existence
values and executes the native lowering path rather than testing only a helper.

### Direct CPE platform resolution

SCAP datastreams store the XCCDF Benchmark and CPE dictionary as sibling
components. The converter previously indexed only the Benchmark component, so
a direct XCCDF platform reference such as
`cpe:/o:canonical:ubuntu_linux:24.04::~~lts~~~` could not reach its embedded
CPE dictionary `cpe-item` and OVAL check. The schema-driven applicability
lowering now indexes the package root, resolves CPE dictionary checks, lowers
the referenced OVAL Definition into an executable native applicability
Assessment, and retains the source href, identity, and hash provenance.

A minimal native test covers direct CPE item → OVAL Definition resolution and
fails if the resulting condition has no executable Assessment reference.

## Regenerated package evidence

Inputs:

- source ZIP SHA-256:
  `9429eb85a8fd36f9b46360f1567a61c251a0a8016b5575d8e595536b41dbca42`
- canonical SCAP-NG commit:
  `2d983fcbd7b2367d567ca8ccc689a378d08905e4`
- complete schema-family SHA-256:
  `dc650646a24e727e68de242027cca3058683accc531f07bf6ace217609755b24`
- Assessment execution-family SHA-256:
  `56d6e0ace6032a505bdcf61f9140436a1f480d696f7441237c2864ada4ade7d6`
- OVAL schema commit:
  `2f140ee5c5dd1ed9606fcd5afc301f6baeb48706`

The corrected conversion produced 195 Rules, 381 Assessment objects, one
applicability catalog, and one Benchmark. The compiler produced 578 manifest
objects and 381 Assessment references. Local package preflight passed.

- package SHA-256:
  `0e35ad359b37308b109aee21753b59f7fa5f8b0622768c8c293b8e6cc91f6fba`
- package status: schema-valid and package-admission-ready; runtime
  equivalence **not qualified**

Reproducible commands (Go 1.23.2 at `/tmp/go123/bin` in the development
workspace):

```bash
PATH=/tmp/go123/bin:$PATH go run ./cmd/scapng \
  --input U_CAN_Ubuntu_24-04_LTS_V1R6_STIG_SCAP_1-4_Benchmark-enhancedV8-signed.zip \
  --schema-root /path/to/scap-ng/schema \
  --oval-schema-root /path/to/oval-v5.12.3 \
  --pin-file ./canonical-schema-pin.json \
  --workers 1 --output ./go-output

PATH=/tmp/go123/bin:$PATH go run ./cmd/scapng-compile \
  --input ./go-output \
  --schema-root /path/to/scap-ng/schema \
  --pin-file ./canonical-schema-pin.json \
  --workers 1 --output ./packages

PATH=/tmp/go123/bin:$PATH go run ./cmd/scapng-package-validate \
  --package ./packages/*.scapng
```

## Remaining gate

The next action is installation and execution of this newly regenerated package
with the pinned RI, followed by a fresh Rule-level comparison against the
Python package. The prior runtime ledger remains historical diagnostic
 evidence; it must not be edited to imply that these corrections were already
runtime-qualified. Differences caused by host state, security context,
collector availability, applicability, or actual semantics must remain
separately classified.

### String lexical whitespace correction

The exact-source comparison also exposed a generic source-fidelity defect in the
Go lexical helper: `LexicalNodeText` and `typedLiteral` trimmed all lexical
values, including XML Schema `string` operands. The pinned Ubuntu source contains
a shell command with a meaningful trailing lexical space (`SV-270678`). The
converter now returns lexical text unchanged for strings and trims only numeric,
boolean, and floating-point forms for their typed parsers. This preserves command,
regex, and exact-string semantics without adding a source-specific exception.

Regression coverage exercises the native state-lowering path and the source
lexical helper. A regenerated package was schema/preflight validated:

- package SHA-256: `650359afc565df760999c1e005acdc73bfae21e9e69024a134d197d121d0e44a`
- package path: `/tmp/scapng-go-whitespace-package-20261215-3172168/xccdf_mil.disa.stig_benchmark_CAN_Ubuntu_24-04_STIG-package-001.scapng`
- runtime equivalence: **not qualified**

### `xsi:nil` entity correction

The exact source also contains OVAL entities such as `filename xsi:nil="true"`.
Those entities mean that the selector/state field is absent, not that it equals
an empty string. The generic source model now recognizes XML Schema nil and the
Object/State lowerers omit nil entities. Regression coverage prevents an empty
selector from being emitted. The regenerated package preflight passed:

- package SHA-256: `04a7f608837ac6e7f175a57c30c403fbcb9d80d244832827ad4578aa47f0c5c4`
- runtime equivalence: **not qualified**

### Typed comparison operation correction

The source parity review found a generic lowering defect for typed relational
operations. An OVAL State entity with `datatype="float"` must retain the
canonical typed operation `float_greater_than_or_equal`; using generic
`greater_than_or_equal` loses the source comparison domain. Operation selection
now derives the canonical typed spelling from the source datatype for the
supported typed domains, with a focused regression table. The regenerated
package preflight passed:

- package SHA-256: `743ab5436a04bf607f1da78f9f29b31c194fbaeb2cb05b2ad9af53324ea76d62`
- runtime equivalence: **not qualified**


### Path-independent package provenance

Independent RI testing found a package SHA mismatch despite identical source and
schema pins. The cause was `build_provenance.authoring_root` containing the local
temporary output directory basename. This was a package reproducibility defect,
not Assessment semantic divergence. The compiler now emits the stable marker
`authoring-repository`; two different local roots produced the same package
SHA-256:

- `44d29e2a38bcf9018e9775282c78c4146922a83e1df1097f8cc3cf4b24e60788`
- package preflight: **pass**
- RI execution/equivalence: **pending**

### RI manifest object-key correction

The pinned RI accepted the prior archive but did not execute it because the
manifest object map used raw logical IDs. The RI contract requires typed keys:
`benchmark`, `rule:<id>`, `assessment:<id>`, and
`applicability_catalog:<id>`. The compiler now emits those keys while leaving
Assessment and applicability references inside native documents as raw logical
IDs. Compiler and package-preflight regression tests reject untyped or
mismatched keys. The exact regenerated package is:

- converter commit: `a95cbce3d79dfc16cb3fd2a6ed36df8fc086bfed`
- package SHA-256: `f2f8d9c3069572c433dc3c87fcf05940a9bdbf8be482bdf51b37afcd3e686394`
- package preflight: **pass**
- RI execution/equivalence: **pending**

### Root RI diagnostics and generic compiler corrections

The exact package was subsequently executed under sudo/root. All 195 Rules
executed, but RI reported three converter-visible contract failures: shellcommand
collection `pattern` used a regex predicate instead of a literal `equals`
parameter; file path Objects omitted a mapping-required explicit null filename;
and Variable object-component expressions omitted the capability identity
needed for collection planning.

Commit `e5725121220a0e5ca030219518656a00abffd2d7` corrects these generically
from schema-owned mapping data:

- `collection_parameter_source_operations` drives literal parameter lowering;
- `nullable_selectors` drives explicit null emission;
- Variable embedded Objects carry their resolved mapping capability.

The regenerated package is:

- SHA-256: `a3b808d06f8cf519498510d31400c35c41bfe313832dddb55d726813996fff37`
- 195 Rules, 381 Assessments, 578 manifest objects
- local package preflight: **pass**
- identical sudo/root RI execution: **required**

No Ubuntu/STIG-specific exception or RI validation weakening was added.
Runtime equivalence remains unqualified pending the root rerun and matched
Python comparison.
