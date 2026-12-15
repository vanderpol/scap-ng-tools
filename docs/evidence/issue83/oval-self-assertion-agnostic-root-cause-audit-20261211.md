# OVAL Self-Assertion agnostic root-cause audit

**Scope:** 38 platform-independent Definitions from 35 XML files. This is diagnostic evidence, not runtime qualification.

## Result

| Stage | True | False | Unknown |
|---|---:|---:|---:|
| Previous smoke | 0 relevant true matches reported in the prior 38-row failure slice | 2 errors | 36 unknown |
| After converter corrections + temporary RI diagnostic patch | 32 | 1 | 5 |

The authoritative README states that each Definition is expected true unless explicitly specified otherwise. The source README, checklist, and support archive are hash-bound in the JSON artifact. Expected results were never supplied to RI.

## Cause classification

- **converter_criteria_negation: 6**
- **converter_lexical_text_preservation: 1**
- **converter_local_literal_datatype: 1**
- **converter_typed_ip_operator: 2**
- **ri_dependency_title_decode: 36**
- **ri_float32_comparison: 1**
- **source_lexical_binary_hold: 5**

## Findings

- The 36 `variable_dependency_collection_incomplete` cases are an RI defect: `runtimecore/variable_dependencies.go` strict-decodes `kind` and `expression` but rejects the valid declaration `title` member. An independently authored native constant Variable reproduces UNKNOWN on RI base and TRUE after the one-field diagnostic patch.
- The two IPv4/IPv6 cases are a converter defect: generic `subset_of`/`superset_of` was emitted instead of schema-owned typed operators. The converter fix now emits `ipv4_*`/`ipv6_*` and both complete native lanes evaluate TRUE under the patched RI.
- Nested OVAL criteria negation, omitted local literal datatype, and source-significant regex whitespace were converter defects. Generic fixes are in Tools commit `93b3705`; criteria, local datatype, lexical text, and typed IP operator tests pass.
- The remaining arithmetic FALSE is an RI float semantic defect: native arithmetic produces binary32 values (`2.0999999046325684`) while authored expected `2.1` is compared as binary64.
- Five UNKNOWN cases use source Variables declared `binary` with lexical `true`/`false`. The OVAL binary contract is hexBinary; preserve these as source lexical/type holds, never cast them to boolean.

## Qualification boundary

The temporary patched RI execution is a root-cause experiment only. It used an unsigned development override and is not evidence of released RI qualification or converter replacement.
