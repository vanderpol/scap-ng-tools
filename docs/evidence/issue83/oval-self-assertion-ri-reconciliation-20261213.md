# Self-Assertion RI reconciliation checkpoint

The current Go converter produced 138 converted and 29 held Definitions from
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
