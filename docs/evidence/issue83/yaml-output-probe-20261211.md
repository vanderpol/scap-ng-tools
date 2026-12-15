# Native JSON/YAML output probe

The schema-first converter emitted deterministic native JSON/YAML pairs for
the Oracle Linux 8 vertical slice.

- 758 native JSON documents
- 758 native YAML documents
- 758/758 matching filename stems
- 758/758 data-model matches under independent PyYAML 6.0.1 parsing
- 0 mismatches

The YAML serializer first applies the JSON data model so JSON tags and
`omitempty` behavior remain identical. YAML is a serialization format only;
this receipt does not establish semantic equivalence, RI execution, or release
qualification.
