# Semantic review pass — provisional fuzzy mapping triage

The previous structural results were not treated as logically confirmed. A
conservative AI-assisted triage was run over the 470-pair review fixture and a
title-conflict audit was run over **all 2,235 fuzzy/structural Policy Elements**.

## Whole-fuzzy-corpus audit

| Status | Count | Meaning |
|---|---:|---|
| Split or review required | 91 | At least one source-title pair has a contradiction or clearly unresolved mismatch |
| Review required | 437 | Shared topic, but title evidence cannot establish equivalence |
| No title conflict detected | 1,707 | No detected contradiction; still not semantic approval |

The 91 split/review records contain examples such as audit failure alerts versus
audit capacity warnings, SQL private-key authorization versus FIPS cryptography,
DNS change logging versus merely enabling DNS logs, and audit event content versus
audit event timestamps. These are precisely the types of high-similarity false
matches that must not be merged.

## 470-pair triage fixture

| Provisional outcome | Count |
|---|---:|
| Exact Assessment reuse seed | 80 |
| NIST concept accepted, implementation review retained | 50 |
| Same concept, different Assessment candidate | 133 |
| Provisional reject | 96 |
| Parameterized candidate | 9 |
| Pending semantic review | 102 |

These are **provisional AI triage labels**, not gold labels. In particular, the
30 deliberately near-title pairs were classified as same-concept/different-
Assessment candidates because identical Rule titles across platform versions
can be valid policy reuse even when the checks differ.

## Admission rule

No fuzzy candidate is promoted solely from this pass. An accepted mapping must
still satisfy subject/action/object/scope/value/evidence comparison. A shared
Assessment may be reused independently from a shared Rule concept. Rejected or
uncertain edges remain source-preserved and are not collapsed.
