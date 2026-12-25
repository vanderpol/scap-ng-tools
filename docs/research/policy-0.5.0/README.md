# SCAP-NG 0.5.0 Policy research archive

This directory preserves the 0.5.0 Policy normalization research separately
from the active SCAP-NG 0.4.1 authoring baseline. It is not a schema change,
converter release, or approved DISA policy publication.

## Preserved inputs and outputs

The archives are generated from the pinned research run recorded in
`artifacts/source-run-manifest.json`:

- `policy-normalized-v2.tar.gz`: current fuzzy/structural Policy, Rule and
  Assessment candidate mapping, review fixture, NIST crosswalk, and generated
  Benchmark views.
- `policy-normalized-exact.tar.gz`: strict content-addressed normalization.
- `global-assessment.tar.gz`: repository-wide Assessment duplicate analysis.

SHA-256 digests are recorded in the commit receipt and can be checked with:

```bash
python scripts/policy_050_research/artifact_tool.py verify \
  docs/research/policy-0.5.0/artifacts/policy-normalized-v2.tar.gz \
  --sha256 990ea0fde606b056b6be86c7acb87fa4db9377a4140ca1bdc02ab57de8e23141
```

The extractor rejects absolute and parent-traversal archive paths. Generated
source content remains provisional and must not be silently promoted into
0.4.1.

## Research status

The initial five candidate-detection iterations are preserved. Six further
iterations are planned before the DISA-facing report:

1. concept/implementation separation and transitive-overmerge repair;
2. parameterized Assessment review;
3. cross-platform and cross-application semantic adjudication;
4. adversarial negative and mutation testing;
5. blind holdout and independent reviewer agreement;
6. lossless Benchmark reconstruction and provenance audit.

The final report must state measured precision, recall, false-merge rate,
reviewer agreement, unresolved holds, and runtime-equivalence limitations. A
DISA-facing document must call the result a proposed crosswalk until DISA
accepts the mappings.

## DISA deliverables

- `reports/DISA-HIGH-LEVEL-SUMMARY.md` — short briefing.
- `reports/DISA-FORMAL-REPORT.md` — formal report, methods, results, limits, and
  proposed mapping contract.
- `reports/six-additional-iteration-results.json` — machine-readable audit
  receipt for the six post-baseline iterations.
- `mapping/policy-rule-stig-map.yaml` — complete source crosswalk.
- `mapping/nist-ubuntu-crosswalk.yaml` — independent NIST comparison.

## Separated Rule-layer output

`artifacts/policy-normalized-v3.tar.gz` adds the proposed independent
`shared/rules/` layer while preserving all v2 Policy Element and Assessment IDs.
It contains 7,793 reusable Rule records created from exact normalized Policy
Element statements, 10,945 Policy Elements, 15,601 Assessments, and 65
Benchmark views. This exact-text grouping is a structural seed only; it is not
semantic approval of fuzzy candidates.

- `reports/ACCURACY-VALIDATION-REPORT.md` — five post-v3 accuracy audits and
  remaining review gates.
- `reports/accuracy-iterations-12-16.json` — machine-readable audit receipt.

## Semantic review overlay

`artifacts/policy-normalized-v4-review-overlay.tar.gz` attaches conservative
semantic-review holds to every v3 fuzzy Policy Element. It does not silently
admit any fuzzy candidate. The overlay identifies 91 elements with title-level
split signals and 437 additional elements requiring review; 1,707 had no
 detected title conflict but remain unadmitted until Assessment-level review.

- `reports/SEMANTIC-REVIEW-PASS.md` — provisional AI-assisted semantic triage.
- `reports/fuzzy-element-audit.json` — all-fuzzy-element contradiction audit.
- `reports/ai-assisted-review-pass-3.yaml` — 470-pair provisional review overlay.

- `reports/SETTING-CONFLICTS-REPORT.md` — same-setting/different-requirement
  evidence for DISA review.
- `reports/setting-inconsistencies.json` — machine-readable conflict candidates.

## Three-round final research pass

Three bounded validation rounds were completed after the prior six/five audit
passes. The results are in `reports/THREE-ROUND-VALIDATION.md` and
`reports/three-round-results.json`; the 528-row semantic overlay is in
`mapping/three-round-adjudication.yaml`. The round intentionally admits exact
Assessment implementation reuse independently of Rule title/text, but holds
fuzzy Rule concepts pending independent adjudication.

The setting detector was corrected to aggregate sibling tests within an
Assessment before comparing source Rules. Use `reports/setting-inconsistencies-v2.json`
and the corrected `SETTING-CONFLICTS-REPORT.md`; the older 93/6 counts are
historical and superseded.


## Independent metric challenge

The 2026-12-25 calculator independently reproduced the 65-archive/9,257-Rule
baseline and added a fresh challenge-only graph using normalized source Rule IDs,
titles, NIST IDs, and Policy Element IDs. It yielded 3,659 candidate components
(5,598 candidate links; 60.47%), but this is a sensitivity analysis only. It is
not semantic equivalence, a reuse rate, or a maintenance-savings estimate. See
`reports/INDEPENDENT-METRICS-VALIDATION-20261225.md`.

## Independent adjudication receipt

`reports/INDEPENDENT-ADJUDICATION-20261225.md` and its JSON receipt add a
Codex-assisted source comparison for all 470 pending review pairs. The opinion
classified 55 identical implementations, 8 equivalent implementations, 77
parameterized equivalents, 104 related controls, 202 incorrect matches, and 24
insufficient-information cases. These are provisional research opinions, not
human/DISA labels or a precision estimate.
