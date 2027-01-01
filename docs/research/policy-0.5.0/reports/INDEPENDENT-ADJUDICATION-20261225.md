# Independent normalization adjudication — 2026-12-25

## Disposition

This is a **Codex-assisted, source-backed research opinion**, not a human or DISA
gold set and not approval to merge or publish normalized requirements. The original
470-row pending fixture remains unchanged at the pinned v3 research checkout. This
additional receipt compares the source XCCDF Rule, embedded OVAL definition graph,
and OCIL procedure material directly; it does not execute or import the original
normalization matcher.

Input fixture SHA-256:

```text
efef84ca89afe8f91e0b04f8403ebcf4990677af1f26e13f4df607da7d12540c
```

The source corpus contained 65 archives and 9,257 Rules. All 65 archive hashes
matched the pinned source manifest (`f2ec04ce40dce2ebe17ef1adb849025258e374bd3afe0ff3d94c61fad8239011`).
Every adjudication row retains both archive SHA-256 values, original source Rule
IDs, comparison evidence, confidence, and a written justification in:

```text
reports/independent-adjudication-20261225.json
```

## Provisional opinions

| Opinion | Rows | Share |
|---|---:|---:|
| Identical requirement and implementation | 55 | 11.70% |
| Equivalent requirement, different implementation | 8 | 1.70% |
| Equivalent requirement, different parameters | 77 | 16.38% |
| Related but independently maintained | 104 | 22.13% |
| Incorrect match | 202 | 42.98% |
| Insufficient information | 24 | 5.11% |
| **Total** | **470** | **100%** |

The 140 rows in the first three categories are **provisional consolidation
candidates within this review fixture only**. They are not precision, recall, or
an estimate that 29.8% of the 9,257 corpus can be consolidated. The 202 incorrect
opinions are important unfavorable evidence: structural or parameter similarity
frequently did not establish equivalent requirements.

### Stratified review results

| Candidate stratum | Rows | Provisional consolidation opinions | Incorrect | Related | Insufficient |
|---|---:|---:|---:|---:|---:|
| Exact Assessment seed | 80 | 71 | 5 | 4 | 0 |
| Structural Assessment candidate | 157 | 31 | 84 | 42 | 0 |
| Parameterized Assessment candidate | 153 | 2 | 113 | 38 | 0 |
| NIST same-Rule-ID candidate | 50 | 8 | 0 | 19 | 23 |
| Deliberate near-title negatives | 30 | 28 | 0 | 1 | 1 |

The near-title stratum demonstrates why title-only matching is unsafe, even though
some pairs also have matching source discussion and implementation evidence. It
should be human-adjudicated rather than used as a presumed negative gold set.

## Family sensitivity scenarios

The following family counts are a **fresh mechanical challenge scenario**, not
approved unique maintained requirements. It unions source Rules only on normalized
source Rule IDs, normalized titles, and explicit `SV-*` identifiers. It deliberately
does not use the original matcher, hidden graph state, or semantic approval.

| STIG family | Source Rules | Challenge candidate components | Candidate reduction |
|---|---:|---:|---:|
| RHEL | 1,493 | 1,035 | 30.68% |
| Ubuntu | 735 | 454 | 38.23% |
| Combined Linux | 4,142 | 2,657 | 35.85% |
| Windows Server | 1,965 | 819 | 58.32% |
| Windows Desktop | 524 | 292 | 44.27% |
| Combined Windows | 2,489 | 944 | 62.07% |
| Cisco | 251 | 189 | 24.70% |
| Applications | 1,314 | 1,138 | 13.39% |

The family denominators overlap where combined rows intentionally contain their
component families. They should not be summed. The operating-system families do
show the strongest modeled opportunity, but the results remain sensitivity
analysis until a family-specific gold set is adjudicated.

## Simulated new-release comparison

This is a source-level one-to-one comparison of selected corpus versions. “Legacy
unmatched” is **not** called inapplicable: it requires source-owner disposition.
“Parameter or implementation change” includes changes that still need semantic
review.

| Simulated transition | Old Rules | New Rules | Inherited unchanged | Parameter/implementation change | New/unmatched new | Legacy unmatched |
|---|---:|---:|---:|---:|---:|---:|
| RHEL 9 → RHEL 10 | 445 | 435 | 0 | 221 | 214 | 224 |
| Ubuntu 22.04 → 24.04 | 191 | 195 | 1 | 166 | 28 | 24 |
| Windows 10 → Windows 11 | 267 | 257 | 126 | 122 | 9 | 19 |

These results show why a normalized authoring layer could be valuable, especially
for Windows 10/11, but they do **not** measure authoring labor or prove that a
new release should inherit any particular Rule. The comparison algorithm is a
reproducible screening aid and needs source-owner review of every transition.

## Recommendation for DISA

Present this as an optional authoring/publication pilot:

1. Author common security intent once, with explicit platform/product parameters.
2. Keep platform-specific Assessments, manual procedures, applicability, and
   exceptions independently visible.
3. Compile standalone signed Benchmarks preserving existing identifiers and
   downstream compatibility.
4. Establish a joint DISA gold set before deciding the 0.5.0 normative schema.

The next human gate should adjudicate one Linux family and one Windows family,
including the 140 provisional candidates and a deliberately adversarial sample
from the 202 incorrect/104 related/24 insufficient opinions.

## Holds

- No human/DISA adjudication has occurred.
- Precision, recall, false-merge rate, reviewer agreement, and maintenance labor
  savings remain unqualified.
- The original combined matcher edge ledger and scope-selection manifest remain
  unavailable for independent regeneration.
- This report changes no SCAP-NG schema, converter, RI runtime, production content,
  or publication behavior.
