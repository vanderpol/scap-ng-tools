# Converter IR and mapping maintainability review

This review is part of PR #149's development qualification boundary. It does
not claim semantic or runtime qualification.

## Maintained dependency direction

```text
source XML/ZIP parser
        |
        v
source model + OVAL index + source hashes
        |
        +--> schema/profile mappings and effective compatibility contract
        |
        v
small lowering IR (NativeDocument, Lowered, applicabilityLowering)
        |
        +--> atomic set validation and native JSON Schema validation
        |
        v
stable JSON/YAML emission + provenance sidecars
```

- `internal/source` owns source AST fidelity, namespace-aware identity and
  bounded reference indexes. It does not choose native semantics.
- `internal/profile` owns the pinned 0.4.1 mapping and datatype/cardinality
  contract. The converter does not maintain a second capability registry.
- `internal/convert/lower.go` owns OVAL-to-native lowering. Mapping selection,
  source cardinality, operation and datatype decisions remain explicit.
- `internal/convert/applicability.go` owns a separate source applicability IR.
  It combines inherited hierarchy and CPE Boolean structure before native
  document emission; it does not evaluate CPE or synthesize compliance.
- `internal/validate` is the schema gate. Serialization and hashing happen only
  after the candidate document set is complete.
- Package creation, signing, reverse XML diagnostics and RI execution are
  separate command or repository boundaries.

## Maintainability findings

| Finding | Status | Required safeguard |
|---|---|---|
| Direct/observation converter dependency | absent from Go production imports | CI/source audit must continue to reject legacy imports |
| Handwritten capability/enum registry | not used for source lowering | profile/schema pin remains mandatory |
| Applicability and rule lowering coupling | reduced by dedicated applicability IR and attachment pass | keep source expressions, native expressions and holds separately typed |
| Partial Rule/Assessment output | corrected with candidate-set validation before append | retain negative tests for schema failure and missing pair |
| Multiple OVAL check references | explicit hold | add source-valid compound-check witnesses before implementation |
| Data-dependent mapping shortcuts | not authorized | every new mapping requires schema pointer, source witness and RI obligation |
| Monolithic lowerer growth | existing `lower.go` remains large | split future capability families behind mapping-driven helpers; do not add benchmark branches |

The current IR is maintainable enough for the next bounded applicability and
check-reference work, but the converter is not ready for authoritative
replacement. A future refactor should split the existing lowerer by generic
source production (criteria, variables, objects, states, functions) without
changing the public lowering IR or introducing per-benchmark code.
