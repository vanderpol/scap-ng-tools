# SCAP-NG 0.5.0 normalization accuracy validation

Five additional accuracy-focused iterations were run after the separated v3
Rule-layer regeneration. These are risk, provenance, independent-corroboration,
and reproducibility audits. They do not substitute for adjudicated semantic
labels and do not claim 99% accuracy.

## Results

| Iteration | Result | Disposition |
|---:|---|---|
| 12 | 761 exact normalized Assessment IDs are shared across multiple distinct source Rules; 0 cross-platform-family exact conflicts detected | Strong reuse seeds; retain provenance and review context |
| 13 | 2,235 structural/fuzzy Policy Elements; 972 high-risk candidates by multi-family/multi-implementation/manual context | Review queue; no automatic approval |
| 14 | 2,168 parameterized groups covering 8,811 members; 2,121 multi-package groups and 41 multi-family groups | Parameterization remains unapproved |
| 15 | NIST comparison: 477 rows, 476 exact source joins, 1 unmatched reference | Coverage strong; duplicate IDs/references require NIST review |
| 16 | Independent v3 regeneration produced identical tree hash `fd20f100145abc7c95822db1df02d548b77c5c39c6f9b692e2f2265aa38b87a0` | Deterministic output passed |

## Important audit correction

The first implementation of iteration 12 counted Assessment references only at
the Policy Element boundary and incorrectly reported zero shared exact
Assessments. The adversarial recheck counted strict Assessment IDs across the
preserved source occurrences instead. The corrected result is 761 exact
Assessment identities reused by multiple source Rules. The tool now uses the
correct source-occurrence denominator.

## Interpretation

The corrected result strengthens the case for repository-wide Assessment reuse.
The absence of cross-platform exact Assessment conflicts does not mean that
cross-platform semantic reuse is absent; it means the current corpus primarily
uses platform-specific Assessment bodies. Structural and parameterized
normalization is where most cross-platform reuse must be adjudicated.

The 972 high-risk structural candidates and 41 multi-family parameter groups
should be reviewed before admission. A candidate is not accepted merely because
its title, Assessment shape, CCI, or NIST ID is similar.

## Remaining accuracy gate

No human/DISA labels were added by these five audits. Precision, recall,
false-merge rate, and reviewer agreement remain unmeasured. The next step is
independent adjudication of a stratified sample and all high-risk groups, not
another unbounded fuzzy pass. Runtime RI/scanner equivalence is also unproved.
