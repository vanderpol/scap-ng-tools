# Three-round 0.5.0 normalization validation

These three rounds are the final bounded research pass requested before a
formal proposed NIST/DISA handoff. They operate on the pinned 65-STIG v2/v3
research outputs and do **not** modify SCAP-NG 0.4.1 or admit fuzzy mappings.

Machine-readable receipts:

- `three-round-results.json`
- `mapping/three-round-adjudication.yaml`
- `setting-inconsistencies-v2.json`

## Round 1 — semantic adjudication overlay

The pass examined all 2,235 fuzzy/structural Policy Elements. The 528 records
that had a title contradiction or unresolved review signal were classified
without changing the normalized corpus:

| Disposition | Count |
|---|---:|
| Split or hold | 91 |
| Exact Assessment reuse only | 122 |
| Semantic review hold | 315 |

The exact Assessment rule is intentionally independent of Rule title/text:
761 exact normalized Assessment IDs are reused across distinct source Rules.
Those reuse edges remain valid implementation-reuse evidence even where source
Rule wording differs. They do **not** automatically assert that the Rules are
the same policy concept. No fuzzy Rule concept was admitted by this round.

The 470-pair AI-assisted fixture remains provisional: 80 Assessment-reuse
seeds, 50 NIST concept candidates, 133 same-concept/different-Assessment
candidates, 96 rejects, 9 parameterization candidates, and 102 pending review.

## Round 2 — source reconciliation and setting consistency

The structured-setting detector was adversarially corrected. Its first version
compared sibling tests inside one Assessment as competing requirements, which
inflated legal-banner and multi-value findings. The corrected version aggregates
all sibling tests per Assessment before comparing source Rules.

| Finding | Corrected count |
|---|---:|
| Automated tests examined | 11,180 |
| Exact setting groups | 4,724 |
| Structured conflict groups | 76 |
| Source Rule occurrences involved | 353 |
| High-confidence scalar conflict groups | 3 (10 source Rule occurrences) |

The three high-confidence groups are two Windows cached/log-size numeric
settings represented across platform/version baselines and two technical
variants of the cached-logon setting. They remain candidate inconsistencies,
not proven errors: DISA must determine whether each is an intentional baseline
exception, obsolete value, or defect. The corrected evidence is
`setting-inconsistencies-v2.json`; the earlier 93/6 result is retained only as
historical audit output and must not be used as the final count.

A separate manual-procedure scan found 8,975 manual Assessments, 335 with
explicit setting-like literals, and no retained cross-Rule candidate groups. These are review signals only because procedure text, commands and
examples are not reliably separable from normative values without source-level
adjudication. Applicability and embedded shell/query literals remain holds.

The pinned NIST draft comparison still reports 205 YAML files, 204 unique Rule
IDs, and duplicate `auth_local_revocation_cache` identifiers. NIST remains
independent corroboration/error detection, not semantic gold truth.

## Round 3 — independent final QA

The v3 separated Rule output passed structural and metamorphic checks:

| Check | Result |
|---|---:|
| Policy Elements / Rules / Assessments | 10,945 / 7,793 / 15,601 |
| Standalone Benchmark views | 65 |
| Dangling Rule, Assessment, Policy or Benchmark references | 0 |
| Rebuilt v3 tree SHA-256 | `fd20f100145abc7c95822db1df02d548b77c5c39c6f9b692e2f2265aa38b87a0` |
| Title-only Assessment mutation preserves body fingerprint | Pass |
| Assessment predicate mutation changes body fingerprint | Pass |

A deterministic holdout of 84 fixture pairs had 47/84 (55.95%) agreement
between the independent heuristic and the provisional AI triage. This is an
internal consistency signal, **not** a precision or accuracy estimate; the
holdout has no human gold labels.

## Handoff disposition

The package is now suitable as a **formal proposed crosswalk/research pilot**
for NIST/DISA review. It is not an authoritative 99%+ mapping. Before DISA
publishes or adopts shared content, the remaining gates are:

1. independent human/DISA adjudication of all 91 split signals and the 315
   semantic holds;
2. review of parameterized and cross-family candidates;
3. adjudication of the 76 structured setting conflicts and manual-procedure
   signals;
4. source reconciliation of NIST duplicate IDs, suspicious one-to-many rows,
   and the unmatched Ubuntu reference;
5. at least one qualified RI/scanner execution comparison; and
6. measured precision, recall, false-merge rate, and independent reviewer
   agreement against a gold set.

These are explicit unqualified holds. No further unbounded fuzzy iteration can
substitute for that independent review.

## Execution receipt

- `python -m py_compile scripts/policy_050_research/*.py`: passed.
- Targeted `unittest` research/artifact safety tests: 3 passed.
- Archive `SHA256SUMS`: all 6 listed artifacts verified.
- `pytest` was not available in the VM (`No module named pytest`); the full
  repository test suite is therefore an explicit unqualified hold.
- The research script is `scripts/policy_050_research/run_three_rounds.py`.
