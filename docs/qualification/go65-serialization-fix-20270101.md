# Go 65-benchmark paired-serialization qualification — 2027-01-01

Tested Tools commit: `f6e67229004f020ed415d09fa04b683f5915b2c3` (child of the reporting-only classifier commit `be830116f`).

The converter/normalizer serialization boundary now preserves source-derived leading newlines in multiline strings and preserves JSON numeric representation instead of allowing YAML exponent strings. This resolves the package-041 and package-043 SQL Assessment discrepancies and five related numeric pair mismatches found by the independent pair probe.

## Result

- Exact source archives: **65/65**
- Source Rules: **9,257**
- Generated Rule/Assessment pairs: **9,028**
- Explicit holds preserved: **229**
- Package-level validation: **65/65 passed**
- Native documents checked: **55,152/55,152**
- Native JSON/YAML pairs: **27,576/27,576 semantically equal**
- Source-ID keys: **9,257/9,257**

The two original package failures were not repaired by trimming or changing authored SQL. The YAML representation was changed so the parsed value is identical to JSON. All 229 conversion holds remain explicit and unchanged.

This is structural serialization/package qualification only. It is not runtime, SCC, semantic equivalence, or compliance qualification.
