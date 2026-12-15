# Python/Go difference disposition

This is a durable disposition of the two requested unresolved ledger groups.
The complete row-level ledger remains the adjacent hash-bound gzip archive.
Counts are against the frozen Q4 SCAP 1.4 source corpus and SCAP-NG 0.4.1
profile; they are not release approval.

| Group | Count | Disposition |
|---|---:|---|
| Profile/cardinality holds | 785 | **Explicit conversion holds**, not defects to be fixed with casts or first-value selection. Each remains source-linked and requires a profile/mapping owner decision or a bounded source-specific implementation. |
| Qualification-only semantic differences | 3,664 | **Qualification holds**, not semantic mismatches: both sides have Rule/Assessment native presence and the only semantic ledger difference is `status_class` (`converted` vs `converted_with_hold`). They remain uncredited until independent audit and RI execution. |

## 785 hold causes

| Cause | Count |
|---|---:|
| Typed-compatibility guard unproven | 263 |
| Multiple-state cardinality | 486 |
| Object cardinality | 34 |
| Other explicit hold | 2 |

The JSON receipt records the exact ledger SHA and machine-readable rules. A
mutable run status cannot promote either group to qualified output.
