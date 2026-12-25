# Independent normalization metrics validation — 2026-12-25

## Disposition

This is an independent reconciliation of the pinned research corpus and retained
v3 artifacts. It is **not** semantic approval, a DISA decision, a production
normalization, or a claim of maintenance savings. No production schema or runtime
was changed.

The reproducible calculator is:

```text
scripts/policy_050_research/independent_metrics.py
```

It performs fresh XCCDF Rule counting, SHA-256 source reconciliation, and a new
union-find aggregation over the v3 `source_occurrences`. It does not trust the
matcher summary counters. The machine-readable receipt is
`reports/independent-metrics-20261225.json`.

## Corpus and source validation

| Quantity | Independently reproduced |
| --- | ---: |
| Individual signed source archives | 65 |
| XCCDF source Rules | 9,257 |
| Source archive SHA-256 entries matching the pinned manifest | 65/65 |
| Standalone Benchmark views in v3 | 65 |
| Source rows in the v3 mapping | 9,257 |
| Source Rules with retained shared Rule occurrences | 8,975 |
| Source Rules without a retained shared Rule | 282 |

The 282 held rows are not silently dropped. The v3 status ledger identifies 7,380
converted, 1,595 manual-only, and 282 blocked source rows.

## Independent aggregation results

These are candidate grouping populations, not approved unique security
requirements:

| Aggregation | Maintained records | Potential reduction from 9,257 | Status |
| --- | ---: | ---: | --- |
| No normalization | 9,257 | 0 (0.00%) | Baseline |
| Exact shared Assessment identity graph | 8,360 | 897 (9.69%) | Candidate; semantic review required |
| Exact normalized-text seed plus held source Rules | 8,075 | 1,182 (12.77%) | Text identity only; not semantic proof |
| Structural Assessment candidate graph | 4,967 | 4,290 (46.34%) | High false-merge risk; unapproved |
| Previously reported combined-evidence graph | 4,050 | 5,207 (56.25%) | Arithmetic reconciles, edges not independently regenerated |
| Fresh challenge-only graph | 3,659 | 5,598 (60.47%) | Deliberately simple reconstruction; not semantic approval |

The exact Assessment audit independently finds **761 strict Assessment identities
shared by multiple source Rules**, covering 1,658 source Rule occurrences. That
validates the reported 761 count as an artifact aggregation result; it does not
prove that the associated Rules have the same normative intent.

### Fresh challenge-only reconstruction

To challenge the retained summary without reusing its matcher, the calculator also
builds a new union-find graph from only four retained signals: a normalized source
Rule identifier, normalized title, NIST Rule identifier, and Policy Element ID. It
produced **3,659 components from 9,257 source Rules**, or **5,598 candidate
links (60.47%)**. This result is intentionally conservative in interpretation: it
is a sensitivity check, not a validated reuse rate. Its edge buckets were 2,269
normalized-title, 2,606 Policy Element ID, 177 NIST-ID, and 33 source-ID buckets;
transitive unions mean these bucket counts must not be added. The graph excludes
source descriptions, implementation parameters, applicability, severity, manual
procedures, and the original matcher state, so it can both over-group and
under-group.

The challenge result strengthens the case for publishing the edge ledger and
review labels, but it does not justify telling DISA that 3,659 requirements would
be maintained. The only defensible current answer remains a range of candidate
scenarios pending adjudication, with 9,257 as the unnormalized maintenance
baseline.

The v3 report's `7,793 shared Rules` and `3,152 Rule-layer savings` use the
10,945 Policy Element population as their starting layer. They must not be
presented as “9,257 Rules reduced to 7,793”: when the 282 held source Rules are
retained, the comparable source-Rule text-seed population is **8,075**, a
1,182-record candidate reduction.

## 78.55%, 85.46%, and 84.04% claims

The reported percentages are arithmetically correct:

| Scope | Reported covered / population | Recomputed percentage |
| --- | ---: | ---: |
| All corpus | 7,271 / 9,257 | 78.55% |
| Linux-family | 3,620 / 4,236 | 85.46% |
| Windows-family | 2,133 / 2,538 | 84.04% |

However, this validation could not independently regenerate the combined-evidence
edge set or its scope-selection ledger from the retained v3 artifact. A direct
filename family count produces different Rule denominators (Linux 4,268 and
Windows 3,396 under the archived classifier), demonstrating that the original
scope definitions are not self-describing in the release artifact. The three
percentages should therefore be reported as **historical candidate-graph
statistics with reconciled arithmetic**, not independently validated semantic
reuse rates. The original matcher edge list and exact scope-selection manifest
are required before calling them independently reproduced.

## False-match and missed-opportunity evidence

No precision, recall, or false-merge rate can honestly be reported because all
470 review-fixture rows remain pending. The fixture contains:

- 80 exact-Assessment seeds;
- 157 structural candidates;
- 153 parameterized candidates;
- 50 NIST same-ID candidates; and
- 30 deliberate negative near-title pairs.

A representative negative pair has identical title text (“Administrator accounts
must not be enumerated during elevation”) but one Windows 11 Rule is automated
and the Windows 10 counterpart is manual; neither exact Assessment body nor
structural Assessment matching is present. This demonstrates why title matching
cannot be treated as semantic equivalence.

Independent corroboration also shows opportunity and risk simultaneously: 388
NIST same-ID candidate pairs were sampled, with 104 implementation-consistent
relations and 243 platform-specific split relations in the prior review receipt.
The latter are possible missed reuse opportunities only after scope and
implementation differences are adjudicated; they are not false-match labels.

The retained semantic overlay identifies 91 split signals and 315 semantic
review holds among the 528 flagged rows, plus 437 additional elements requiring
review. Those are review queues, not ground-truth classifications. The 470-row
stratified fixture remains pending human adjudication: 80 exact-Assessment seeds,
157 structural candidates, 153 parameterized candidates, 50 NIST same-ID candidates,
and 30 deliberate negative near-title pairs.

## What can be said to DISA now

The defensible answer is not “we will maintain 4,050 requirements.” It is:

> The pinned corpus contains 9,257 source Rule records across 65 independently
> publishable Benchmarks. Artifact-level exact grouping exposes candidate
> reductions between approximately 897 and 1,182 records before semantic
> adjudication. Structural and combined-evidence hypotheses range higher, up to
> the reported 5,207 candidate links, but are not approved and are not yet
> independently reproducible from the retained edge data.

The number of publications remains **65** in every scenario because each source
Benchmark can continue to be emitted independently. Requirement-record reduction
and publication reduction are separate quantities.

Actual maintenance savings remain **unproven**. The research has not measured
reviewer labor, quarterly change propagation, defect remediation, or release
qualification time.

## Required next gate

Before presenting a single “unique maintained requirement” number, preserve and
publish:

1. the original candidate edge list and exact scope classifier;
2. a frozen, DISA-adjudicated gold set stratified by exact, structural,
   parameterized, cross-platform, manual, and negative pairs;
3. precision, recall, false-merge rate, and reviewer agreement;
4. source-to-publication change replay across historical revisions; and
5. separate Rule, Assessment, Policy Element, and publication maintenance ledgers.

Until then, present the scenario table as sensitivity analysis, not a savings
claim.
