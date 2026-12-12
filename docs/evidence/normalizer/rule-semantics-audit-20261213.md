# Independent normalized Rule/Assessment semantic-retention audit

The audit in `scripts/audit_normalizer_rule_semantics.py` independently joins
source inventories to native Rule IDs, applies only the recorded authoring
aliases, compares Rule policy/choice projections, compares Assessment semantic
fingerprints, and checks the compiled ZIP Rule projections. It does not trust
normalizer counters and does not claim native RI execution equivalence.

Inputs were the pinned 66-package native corpus, the post-correction Go
normalized authoring tree, and the post-correction Go compiler output. Results:

- 9,293 source Rule records accounted for;
- 712 source Rules had no native ID and remain explicitly held;
- 8,581 mapped Rules retained their Rule projections;
- 15,548 referenced Assessment semantic fingerprints were preserved;
- 8,581 compiled Rule projections were preserved;
- 0 missing mapped Rules, 0 choice/default changes, 0 Assessment reference
  mismatches, 0 Assessment semantic differences, and 0 compiled Rule differences.

The 712 held Rules are not silently counted as preserved. Runtime result
comparison on identical Linux and Windows fixtures remains an open qualification
boundary.

Machine-readable receipt: `rule-semantics-audit-20261213.json`.
