# Native JSON/YAML normalizer probe receipt

The current normalizer was run against an Oracle Linux 8 converter output that
contained native JSON/YAML pairs.

- 1,516 documents validated: 758 JSON and 758 YAML
- Explicit write pass changed **0** documents.
- Second read-only pass validated 1,516/1,516 and changed **0** documents.
- Invalid native documents remain fail-closed with actionable schema diagnostics.

The normalizer does not repair semantic content, infer defaults, reorder arrays,
resolve conversion holds, or prove RI/runtime equivalence.
