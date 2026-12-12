# Go converter maintainability review

This review covers the schema-first branch at `5cc69268d97db8110a87608233544e024fd00dd6`.
It is an architecture review, not a qualification claim.

## Findings

1. **Mapping ownership is correctly centralized.** Capability-specific source
   behavior is selected through the pinned profile (`profile.Mapping` and native
   crosswalks). Datatype/operator projection is shared through
   `mappedCapabilityValue`, `mapStateOperation`, and the profile mapping tables;
   no new Rule/STIG-specific branch was added for the 56-check issue.
2. **Source component classification now has one gate.** `isOVALCheckRef`
   applies component QName precedence (`ocil:`/`oval:`) before parent-system
   fallback. This prevents an OCIL reference nested under an OVAL `<check>` from
   being treated as a second OVAL Definition.
3. **Manual Assessment lowering has a small duplication seam.** The OVAL and
   manual-only paths both allocate Assessment IDs, build one-ref Assessment
   documents, and register native IDs. The current implementation is bounded and
   tested, but a follow-up should introduce a single `lowerManualAlternatives`
   helper returning `(documents, choices, source-id map)` rather than adding more
   branches to `LowerRuleWithDefaults`.
4. **`lower.go` remains large (2,531 lines at this checkpoint).** Its functions
   are already separated by source production (Variables, functions, State,
   Object/Set/Filter, criteria and Rule assembly), but a future extraction should
   preserve the shared typed IR and avoid creating capability-specific packages.
   Extraction is intentionally deferred until semantic behavior is stable.
5. **Atomic emission remains the right boundary.** `prototype.go` validates the
   complete Rule/Assessment/document set before writing it. A refactor must keep
   document-set validation and reference-closure checks outside individual
   capability lowerers; emitting a manual choice without a valid default OVAL
   Assessment is not an acceptable optimization.
6. **No normalization is part of lowering.** The Go path retains source
   provenance and emits deterministic JSON/YAML pairs. Formatting/normalization
   should remain a separate operation and must not be introduced into the
   conversion IR.

## Consolidation plan

- Introduce a typed `assessmentAlternative` IR containing source check ref,
  procedure, native ID and choice name; render it once for both OVAL alternatives
  and manual alternatives.
- Keep profile lookup, lexical validation, datatype compatibility, and operation
  mapping as independent services with focused negative tests. Do not consolidate
  by string-casting or by a capability-name switch.
- Add a static check that new lowering code cannot emit a `manual-*` choice unless
  its referenced Assessment is in the same validated document set.
- Re-run the full corpus and semantic ledger after any extraction; compare by
  package + benchmark ID + source Rule ID because source Rule IDs are not globally
  unique.

## Explicit holds

This review does not resolve the 343 unclassified holds, 173 schema-mapping
holds, 113 owner-excluded holds, 41 unsupported-construct holds, 37 source-invalid
holds, 9 source-binding holds, or 2 deprecated-source holds in the 9,293-Rule
corpus. It also does not establish RI runtime equivalence or authorize replacement
of signed content.
