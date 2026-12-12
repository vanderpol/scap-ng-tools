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
