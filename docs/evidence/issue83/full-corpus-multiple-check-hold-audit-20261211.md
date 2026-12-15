# Full-corpus multiple-check hold re-audit

The earlier JSON audit description was incorrect. Re-reading its 56 source-linked records shows the same shape in every row:

- **1** `oval:` Definition reference;
- **2** `ocil:` questionnaire references;
- **0** additional checking-system references;
- **1** distinct source Definition ID.

Therefore these are **not established compound OVAL checks** and should not be counted as 56 cases with two OVAL Definition references. They are multiple checking-system alternatives. The complete XCCDF `<check>` / `<check-content-ref>` parent hierarchy, selectors, `href`s and authored alternative semantics still need source-level inspection before deciding whether the existing Rule assessment-choice model is sufficient.

The rows remain held conservatively: do not first-select an OVAL Definition or flatten OCIL/OVAL alternatives. No 0.5.0 or schema change is proposed.
