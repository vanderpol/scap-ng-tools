# Self-Assertion RI reconciliation checkpoint

The current Go converter produces 146 converted and 21 held Definitions from
144 XML files / 167 Definitions. A real native smoke execution was attempted
with the available RI binary (`eae143b2...`). It executed the package path but
returned three `schema_pin_mismatch` diagnostics before collection because the
binary reports family `56d6e0...`, while the canonical converter profile is
`dc650646...`.

This is an external RI rebuild/pin integration hold, not a converter result.
The next run must use an RI build whose runtime schema family matches the
canonical profile, then join actual outcomes to independently derived source
expectations using source XML SHA, Definition ID, and native assessment hash.
Expected outcomes are never passed into evaluator inputs.


The latest source-hash-bound conversion receipt is
`oval-self-assertion-go-conversion-20261211-v3.json`. It includes the exact
OVAL schema-default commit and the 144-file XML manifest digest. The RI smoke
result above remains a pin-mismatch diagnostic from the older native output;
no new runtime equivalence claim is made until an RI build accepts the
canonical `dc650646...` family.
