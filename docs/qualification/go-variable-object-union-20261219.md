# Go converter Variable-Object UNION closeout — 2026-12-19

## Scope

This focused change addresses the remaining Go-converter loss boundary in
OVAL `variable_object` UNION lowering. The obsolete Python converter was not
used or modified.

Before this change, an unfiltered Variable-Object UNION was recursively
materialized as one constant literal. That preserved the final values for
simple constants but discarded the source operand populations and converted
runtime/dynamic operands into an invalid host-time snapshot. It was not a
lossless conversion for OVAL cardinality-sensitive Tests.

## Change

The Go lowerer now emits a native `variable` declaration whose expression is
`unique` over named Variable operands, retaining source order and operand
boundaries. Runtime RI evaluation performs the population deduplication. This
is generic and is not a STIG-specific path.

The converter remains fail-closed for filtered UNIONs and for INTERSECTION /
COMPLEMENT shapes that cannot be represented without changing native semantics.
Finite constant INTERSECTION/COMPLEMENT lowering remains unchanged. Cycles,
mixed datatypes and oversized populations remain held. This change removes the
host-time literal snapshot; it does not invent a new group-aware native
Variable type. If an OVAL consumer requires preserving each Set operand as a
separate CheckEnumeration group rather than one unioned scalar population, that
remains a canonical schema/evaluator hold and is not claimed as solved here.

## Verification

Exact Tools base: `fa762c2df` (`main`) before this focused branch.

- `go test ./internal/convert`: PASS
- `go test ./...`: PASS
- Tests cover constant UNION source-group preservation, dynamic UNION named
  operands, duplicate/runtime identity, filtered-set rejection and malformed
  shapes.
- RI's existing `unique` expression tests cover ordered multi-population
  evaluation, datatype inference, empty populations and rejection of mixed or
  uncollected components.

This is converter qualification, not native host execution or SCC parity. A
fresh end-to-end conversion and RI/SCC item comparison remain required before
claiming corpus-wide equivalence.
