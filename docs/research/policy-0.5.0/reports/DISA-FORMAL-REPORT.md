# Formal report to DISA: SCAP-NG 0.5.0 reusable Policy research

## 1. Purpose and scope

This report evaluates whether DISA STIG content can be reorganized into a
higher-level SCAP-NG 0.5.0 Policy model with independent, reusable Rules and
Assessments. It covers 65 NIWC STIGs, operating systems, applications, and
network/platform content. It is a research proposal only and must not be
interpreted as a change to SCAP-NG 0.4.1.

The intended graph is many-to-many:

```text
Policy <-> Policy Element <-> Rule concept <-> Assessment implementation
                         Benchmark views preserve source-specific membership
```

No strict ownership hierarchy is assumed.

## 2. Reproducibility and source pins

| Input | Pin |
|---|---|
| NIWC source content | `543f06048a7a6b418649f45d8d3e9b6dc1d551b1` |
| Converter/tools run | `fc857c96bbb850168cc730e55d03e18d4ea895c7` |
| Converter schema | `2d983fcbd7b2367d567ca8ccc689a378d08905e4` |
| NIST corroboration | `usnistgov/linux_security@e998f7646a757b8f77050728a09e2c1bc725d7be` |
| Research run manifest | `f2ec04ce40dce2ebe17ef1adb849025258e374bd3afe0ff3d94c61fad8239011` |

The complete source run manifest and archive digests are included with this
report. No moving branch or unpinned source was used for the reported corpus.

## 3. Corpus accounting

| Layer | Count | Interpretation |
|---|---:|---|
| Source STIGs | 65 | Complete selected NIWC corpus |
| Source Rules | 9,257 | Every source row retained in the crosswalk |
| Converted/native Rules | 8,975 | Rules with an admitted normalized mapping |
| Source-only/blocked Rules | 282 | Preserved as explicit holds, not discarded |
| Assessment files generated | 16,602 | Assessment occurrences |
| Strict Assessment groups | 15,601 | Exact body identity after local-ID normalization |
| Structural Assessment groups | 11,082 | Shape-level candidate reuse |
| Policy containers | 24 | OS plus application-family Policies |
| Policy Element files | 10,945 | Provisional research identities; not final concept count |
| Benchmark views | 65 | One standalone view per source STIG |

## 4. Consolidation findings

### 4.1 Policy layer

The output defines Linux, Windows, Solaris, and macOS base Policy containers plus
separate application-family Policies, including IIS, Apache, SQL Server,
Firefox, Chrome, Active Directory, Exchange, Office 365, and related families.
A Policy container has no numeric identity; each internal Policy Element has a
stable research integer ID.

The current Assessment-centric pass creates 10,945 provisional Policy Elements.
This is intentionally not presented as the final number of unique controls:
one policy concept may require multiple platform-specific Assessments, and the
next DISA-quality process should adjudicate those concepts separately.

### 4.2 Rule layer

The five baseline candidate passes produced the following global results:

| Pass | Cross-STIG Rule coverage | Candidate savings |
|---|---:|---:|
| Exact source Rule/version | 13.83% | 674 |
| OS-neutral title | 38.72% | 2,047 |
| OS-neutral title plus text | 30.27% | 1,557 |
| Exact Assessment implementation | 17.87% | 895 |
| Structural Assessment implementation | 64.31% | 4,259 |
| Combined evidence graph | **78.55%** | **5,207** |

The combined graph leaves 4,050 provisional representatives from 9,257 source
Rules. These are candidate consolidation numbers, not confirmed semantic
accuracy or storage savings.

Sub-scope coverage is 85.46% for Linux-family Rules and 84.04% for
Windows-family Rules. RHEL-only coverage is 67.72%, but that comparison has only
four RHEL-named STIGs and should not be used as the Linux-family estimate.

### 4.3 Assessment layer

Exact Assessment identity is too strict: it covers only 17.87% of Rules across
STIGs. Structural normalization covers 64.31%, demonstrating that different
platform implementations often express the same policy intent.

There are 2,168 parameterized candidate groups containing 8,811 Assessment
members. These remain review-only and were not silently merged. The largest
candidate group contains 622 members, making it a high-priority review target.

## 5. Six post-baseline validation iterations

The six additional audits were run after the initial five candidate passes.
They improve evidence quality but do not manufacture a 99% accuracy claim.

| Iteration | Result |
|---|---|
| Concept/implementation separation | 388 NIST same-ID positive pairs; 104 implementation-consistent relations and 243 platform-split relations retained for review |
| Transitive-overmerge audit | 2,606 multi-STIG elements, 30 cross-platform-family elements, and 2,235 structural/fuzzy elements identified as review strata |
| Parameterized Assessment review | 2,168 groups / 8,811 members; all remain unapproved candidates |
| Adversarial/mutation audit | Assessment-body mutation changes content identity; 30 deliberately near-title negative pairs retained; semantic labels pending |
| Holdout/provenance audit | 9,257 unique source pairs across 65 STIGs; 282 blocked rows remain source-only; no silent source drop |
| Benchmark reconstruction/integrity | 65 Benchmark views, 10,945 unique Policy Element IDs, 13,068 references, no dangling references, zero unresolved Assessment references |

## 6. NIST comparison and observed issues

NIST's pinned draft branch provides strong independent corroboration:
476 of 477 reference rows join the NIWC source by exact DISA Rule/version.
However, the relationship is not one-to-one:

- 205 YAML files contain 204 unique NIST Rule IDs;
- 477 rows contain 470 unique DISA IDs;
- 180 NIST concepts recur across platform/version references;
- five DISA IDs are assigned to multiple NIST files.

Observed draft data-quality issues requiring confirmation include:

- duplicate NIST ID `auth_local_revocation_cache` in two different files;
- `UBTU-20-010175` attached to both chage and chcon audit Rules, while the NIWC
  source text identifies chage;
- `RHEL-09-654210` attached to both faillock and umount2 Rules, while the NIWC
  source text identifies umount2;
- the SSH smart-card draft check tests `PubkeyAuthentication yes`, which does
  not by itself prove smart-card MFA;
- NIST's `UBTU-24-200680` reference has no match in the selected NIWC snapshot.

These findings are reported as draft-data defects or holds, not as accusations
against finalized NIST/DISA content. Some one-to-many mappings may be deliberate
concept decomposition and require owner confirmation.

## 7. Proposed DISA mapping contract

For each maintained control, DISA could publish:

```yaml
policy_element_id: <stable integer>
policy_concept: <platform-neutral normative text>
rules:
  - rule_id: <source or reusable Rule identity>
assessments:
  - assessment_id: <implementation identity>
    platform: <platform/application/version>
    parameters: <explicit values>
source_mappings:
  - stig: <source Benchmark>
    rule: <source Rule ID>
    revision: <source revision>
    rationale: <mapping decision>
```

The contract should allow multiple Rules and Assessments to map to one Policy
Element and should preserve source-specific differences rather than forcing
false equivalence.

## 8. Recommendation

Proceed with a DISA pilot using the supplied crosswalk as a review queue, not as
an automatically authoritative merge. Prioritize:

1. the NIST-positive and cross-platform candidate strata;
2. the 2,168 parameterized groups;
3. cross-family and transitive graph candidates;
4. blocked/source-only Rules;
5. independent reviewer labeling and DISA adjudication;
6. publication of stable Policy Element IDs and change-impact metadata.

A claim of 99%+ mapping accuracy should require a labeled gold set, independent
reviewer agreement, measured precision/recall and false-merge rate, and explicit
DISA acceptance. Structural normalization and schema-valid YAML alone are not
runtime scanner equivalence.

## 9. Deliverables and limitations

The full machine-readable mapping is in:

```text
mapping/policy-rule-stig-map.yaml
mapping/nist-ubuntu-crosswalk.yaml
artifacts/policy-normalized-v2.tar.gz
```

The archive contains the normalized Policy containers, Policy Elements,
Assessments, Benchmark views, source provenance, review samples, and all
provisional IDs. SHA-256 verification is provided in `artifacts/SHA256SUMS`.

Unqualified holds:

- precision, recall, and false-merge rate are not yet measured because reviewer
  labels are pending;
- no RI/scanner runtime equivalence was tested;
- parameterized and structural candidates are not approved semantic matches;
- source licensing/publication permissions and DISA acceptance remain external
  decisions;
- this research does not modify SCAP-NG 0.4.1.

## 10. Separated Rule-layer regeneration

Following review of the first output, a v3 research artifact was generated with
a distinct `shared/rules/` directory. It preserves all v2 Policy Element and
Assessment IDs and adds explicit edges in both directions:

| v3 layer | Count |
|---|---:|
| Policy Elements | 10,945 |
| Shared Rules | 7,793 |
| Assessment files | 15,601 |
| Standalone Benchmarks | 65 |
| Rule-layer candidate savings | 3,152 |

The 7,793 Rules are seeded only by exact normalized Policy Element statements.
They are not asserted to be semantically equivalent merely because their text
matches. Structural and parameterized candidates retain their review status.
All Policy, Policy Element, Rule, Assessment, and Benchmark references were
checked; the v3 graph had zero dangling Rule, Assessment, or Policy Element
references. The v3 archive is `artifacts/policy-normalized-v3.tar.gz`.

## 11. Five additional accuracy iterations

Five further accuracy-focused iterations were completed after v3:

- 761 exact normalized Assessment IDs are reused across multiple distinct source
  Rules; no cross-platform-family exact conflicts were detected.
- 2,235 structural/fuzzy Policy Elements were risk-ranked; 972 are high-risk
  review candidates.
- 2,168 parameterized groups cover 8,811 members; 2,121 span multiple packages
  and 41 span multiple platform/application families.
- The NIST comparison remains 476/477 exact source joins with one unmatched
  reference and known duplicate-ID/reference anomalies.
- Independent v3 regeneration produced an identical tree hash, proving
  deterministic output generation.

These iterations improve risk prioritization and reproducibility but do not
create semantic labels. The complete detail is in
`reports/ACCURACY-VALIDATION-REPORT.md` and
`reports/accuracy-iterations-12-16.json`. The remaining gate is independent
adjudication and metric calculation, not further unbounded fuzzy matching.

## 12. Semantic false-positive review pass

A conservative AI-assisted triage was run over the 470-pair fixture and a
source-title contradiction audit was applied to all 2,235 fuzzy/structural
Policy Elements. It identified 91 elements with split/review signals and 437
additional elements requiring semantic review. Examples included audit failure
alerts versus capacity warnings, DNS change logging versus log enablement, SQL
private-key authorization versus FIPS cryptography, and success/failure audit
pairs.

The review overlay is `artifacts/policy-normalized-v4-review-overlay.tar.gz`.
It explicitly marks every non-exact candidate as unadmitted. The AI labels are
triage evidence only; they are not a gold standard or a claim of accuracy.

The correct next gate is independent adjudication of the 91 split/review
signals, 437 review candidates, all parameterized cross-family groups, and a
stratified sample of the remaining candidates. No fuzzy relationship should be
published as definitive until that gate is complete.

## 13. Inconsistent required settings

A historical, uncorrected first pass examined 11,180 automated Assessment
tests and formed 4,724 exact capability/object/field setting groups. It reported
93 raw same-setting/different-value candidates involving 404 source Rule
occurrences and six high-confidence groups. The pass conflated sibling tests
within one Assessment and is superseded by the corrected Round 2 result in
Section 14; its numbers are retained only for audit traceability.

Representative candidates from that historical pass included Windows
security event-log size requirements of 1,024,000 versus 5,120,000 KB, cached
logon credential limits of 4 versus 10, different legal-banner strings, and
differing reserved Unix account lists. These are not automatically declared
errors. Corrected evidence is in `reports/SETTING-CONFLICTS-REPORT.md` and
`reports/setting-inconsistencies-v2.json`.

This finding is a particularly strong argument for Policy normalization: a
central Policy Element can expose contradictory required values for one setting,
where separate STIG silos hide the conflict. Manual procedures, shell/query
literals, and applicability conditions remain review holds.

## 14. Three-round final research pass

Three additional bounded rounds were completed after the earlier accuracy
iterations. Round 1 examined all 2,235 fuzzy/structural Policy Elements and
produced 91 split-or-hold records, 122 exact-Assessment-reuse-only records,
and 315 semantic-review holds. The 761 exact Assessment IDs reused across
distinct source Rules remain implementation-reuse evidence regardless of Rule
title/text; no fuzzy Rule concept was promoted.

Round 2 corrected a detector defect: the prior pass treated sibling tests in a
single Assessment as competing source requirements. After Assessment-level
aggregation, the final structured-setting result is 76 candidate conflict
groups affecting 353 source Rule occurrences, with 3 high-confidence scalar
candidate groups. These are evidence for DISA review, not proven errors. A
manual-procedure scan retained no cross-Rule candidate groups after removing
non-value verbs; its procedure literals remain unadmitted.

Round 3 independently checked the v3 graph: 10,945 Policy Elements, 7,793
Rules, 15,601 Assessments, and 65 Benchmark views have zero dangling references.
Title-only Assessment mutation preserved the implementation fingerprint, while
a predicate mutation changed it. A deterministic 84-row holdout had 55.95%
agreement with the provisional AI triage; this is not a precision estimate
because no human gold labels exist.

The final three-round receipt is `reports/three-round-results.json`, the
semantic overlay is `mapping/three-round-adjudication.yaml`, and corrected
setting evidence is `reports/setting-inconsistencies-v2.json`.

## 15. Final handoff status

The package is suitable for delivery to NIST/DISA as a **formal proposed
crosswalk/research pilot**. It must not be represented as an authoritative
99%+ mapping. The remaining acceptance gates are independent adjudication of
all held fuzzy candidates, parameterized and cross-family review, setting
conflict decisions, NIST anomaly/source reconciliation, a qualified RI/scanner
comparison, and measured precision/recall/false-merge and reviewer-agreement
metrics against a gold set. These holds are explicit and unqualified.
