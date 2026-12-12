# Native normalizer probe receipt

The separate `scapng-normalize` command was run against the Oracle Linux 8
native output.

- Exact SCAP-NG 0.4.1 profile and OVAL 5.12.3 pins were verified.
- 758/758 native documents passed schema validation.
- Explicit write pass changed **0** documents and preserved 4,337,741 bytes.
- A second read-only pass validated 758/758 documents and again changed 0.

The normalizer performs deterministic JSON serialization only. It does not
repair invalid content, infer defaults, reorder semantic arrays, resolve
conversion holds, prove source equivalence, or execute content. Editor
source/YAML preservation remains outside this command.

A mutation test set a native Rule ID to an empty string. The normalizer rejected it with the schema diagnostic `/rule/id minLength: got 0, want 1` and did not rewrite the invalid document.
