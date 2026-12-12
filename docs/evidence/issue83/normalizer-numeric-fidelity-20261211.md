# Go normalizer numeric-fidelity qualification

- Normalizer commit: `8b4c4e71c991b6ade980b56fafb2bae3bcc1e7e7`
- Input converter commit: `5cc69268d97db8110a87608233544e024fd00dd6`
- Canonical schema commit: `2d983fcbd7b2367d567ca8ccc689a378d08905e4`
- Native files validated: **2304**
- Changed files: **0**
- Input/output bytes: **9,336,095 / 9,336,095**

The run validated every discovered native JSON/YAML document, passed the package-level reference-closure audit, and produced zero byte changes in read-only check mode. JSON integers use `json.Number`; YAML integer values are not converted through float64. Duplicate JSON keys, non-string YAML mapping keys, trailing JSON values, and invalid schema content fail closed.

This qualifies Level 1 parser/serialization behavior only. It does not prove semantic equivalence, RI execution equivalence, or authorize Level 2-4 logical/Assessment deduplication.
