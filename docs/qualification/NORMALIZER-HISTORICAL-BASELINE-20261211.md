# Native normalizer historical baseline audit

## Scope

This audit distinguishes historical Python policy research from the native
SCAP-NG 0.4.1 normalizer. It is not a semantic authority and does not promote
0.5.0 research behavior into the frozen 0.4.1 language.

## Findings

- The Go `scapng-normalize` command was introduced in commit `18ff8fe` as a
  deliberately narrow schema-validating deterministic serializer. YAML pair
  handling was added in `21923e9`; schema-diagnostic preservation was corrected
  in `697440d`; the current numeric and graph hardening is in the current PR
  branch.
- Historical Python work under `scripts/policy_050_research/`, including
  `build_normalized_v3.py`, creates a research-only policy/Rule layer above
  Policy Elements. It explicitly targets a proposed SCAP-NG 0.5.0 research
  format and groups policy text; it is not a native 0.4.1 document normalizer.
- The historical Python policy grouping is therefore retained as comparison
  evidence only. It cannot be reused for native Assessment/Test/Require
  simplification because it does not establish native evaluation equivalence,
  cardinality preservation, collection behavior, diagnostics, or RI results.
- No historical Python transformation was admitted into the Go native
  normalizer. The current implementation performs Level 1 serialization,
  schema validation, numeric-fidelity preservation, and package reference
  closure only.

## Disposition

| Historical behavior | 0.4.1 disposition |
|---|---|
| Policy text grouping / reusable Rule research | Excluded; 0.5.0 policy scope |
| Cross-Benchmark Assessment reuse | Unimplemented pending identity, binding, applicability, tailoring, provenance, and result proof |
| Boolean/logical simplification | Held; SCAP-NG UNKNOWN/ERROR/cardinality semantics require independent proof |
| Native serialization | Reimplemented generically in Go with schema pin and deterministic output |

The authoritative next work is a source- and schema-linked transformation matrix,
not a port of the Python policy scripts.
