# Self-Assertion RI reconciliation checkpoint

The current Go converter produces 146 converted and 21 held Definitions from
144 XML files / 167 Definitions. A historical native smoke execution was
attempted with the available RI binary (`eae143b2...`). Its older package
adapter supplied the complete family `dc650646...` to the RI execution
boundary, which validates the narrower Assessment closure `56d6e0...`; it
returned three `schema_pin_mismatch` diagnostics before collection.

This is a historical qualification-adapter scope error, not a converter
result. The corrected boundary and development smoke are recorded below.
Full execution must still join actual outcomes to independently derived source
expectations using source XML SHA, Definition ID, and native assessment hash.
Expected outcomes are never passed to evaluator inputs.

The latest source-hash-bound conversion receipt is
`oval-self-assertion-go-conversion-20261211-v3.json`. It includes the exact
OVAL schema-default commit and the 144-file XML manifest digest. The RI smoke
result above remains a pin-mismatch diagnostic from the older native output;
that artifact is superseded for scope handling by the corrected smoke below.
No runtime equivalence claim is made.


## Corrected digest-scope smoke

The earlier receipt above is retained as the historical failure artifact. Its
qualification adapter supplied the complete converter family
`dc650646...` to the RI execution boundary, although the RI validates the
Assessment `$ref` closure `56d6e0...`. The converter profile must retain both
identities; they are not interchangeable.

The corrected package boundary now supplies
`assessment_execution.family_sha256` (`56d6e0...`) while retaining
`dc650646...` in converter provenance. Three converted Self-Assertion Tests
then executed successfully (`3/3 TRUE`, zero `schema_pin_mismatch`). The
hash-bound receipt is
[`schema-digest-scope-smoke-20261211.json`](schema-digest-scope-smoke-20261211.json).
This remains development smoke evidence: the RI checkout is not the
canonical `ri_commit` in the pin, unsigned content was explicitly allowed, and
full independent expected-result reconciliation is still pending.

## Platform-scoped Definition smoke

The full Go conversion was rerun from the pinned 144-file corpus and again
produced `146/167` converted Definitions and `21` holds. A separate native RI
Definition lane executed the `63` converted Definitions in the `agnostic`,
`linux`, and `unix` families using the corrected `56d6e0...` execution
boundary. It produced `6 TRUE`, `5 FALSE`, `43 UNKNOWN`, and `9 ERROR`
results. Independent source-title expectations were joined only after
execution: `7` matched and `56` remain unresolved or mismatched, primarily
because this Linux lane lacks the required platform fixtures/collectors. The
full row-level ledger, source-title derivations, and explicit holds are in
[`oval-self-assertion-ri-definition-smoke-20261211.json`](oval-self-assertion-ri-definition-smoke-20261211.json).
The remaining `83` converted Definitions are outside these platform families
and require their appropriate fixtures/collectors; they are not classified as
runtime-qualified here.

## Remaining unsupported constructs and multiple-check holds

The 14 current Self-Assertion unsupported-construct holds are classified by
source evidence in
[`oval-self-assertion-unsupported-construct-audit-20261211.json`](oval-self-assertion-unsupported-construct-audit-20261211.json).
The audit finds one source-shape gap, two deferred function mappings, eight
capability-mapping gaps, two source binding-shape gaps, and one profile-guard
gap. None is promoted through a direct/observation fallback or a silent cast.

The full corpus' 56 multiple-check-system records are independently listed in
[`full-corpus-multiple-check-hold-audit-20261211.json`](full-corpus-multiple-check-hold-audit-20261211.json).
The re-audit shows every row has exactly one OVAL Definition reference and two
OCIL questionnaire references; the prior description as two OVAL references was
incorrect. They are not the 460 recovered duplicate-identical-Definition cases.
Existing 0.4.1 Rule/Assessment choices preserve source references but the complete
XCCDF check hierarchy, selector and alternative semantics still require inspection;
do not call these compound OVAL holds or first-select a Definition.

## Post-review disposition

The next authoritative runtime lane is blocked specifically on RI #439 and
#440, not on an unavailable platform. #439 rejects schema-valid titled
Variables during dependency collection; #440 compares binary32 arithmetic
results with binary64 authored operands. Both have independent native
reproductions and require generic RI fixes plus permanent RI regression tests.
The Tools converter must not add a title-specific omission, rounding, cast, or
source rewrite.

After both fixes are integrated, run the source-pinned permanent runner against
`expected-valid-definitions.json` and require **33/33 exact expected-result
agreements**. The five invalid binary lexical Definitions remain outside that
lane and are recorded as source-invalid holds. The prior 63-Definition run is
retained as diagnostic-only because it used a temporary RI title decoding
patch.

The full STIG source regression receipt
[`stig-source-regression-audit-20261211.json`](stig-source-regression-audit-20261211.json)
contains the complete check hierarchy for the 56 unique Rules with one
Definition ID and two OCIL IDs, plus the source-feature inventory for all 66
archives. It confirms that the two OVAL references are duplicate IDs under
separate selectors, not two distinct Definitions; selector/alternative
semantics still require native-choice qualification.
