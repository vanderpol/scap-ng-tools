# One-OVAL / two-OCIL Rule disposition

Frozen source audit: `feca807a948c1b3e16aa28d3c2150a6cfc73597ca95ee2ca0fe7965e8f42617c`
Matched final conversion run.json: `59725be0d68fcabf906f8bdf358645de2d7754da917c1dfa48ff719bfc3f4ab1`

Rules: **56**
Categories: `{'owner-excluded': 47, 'source-binding-gap': 7, 'schema-mapping-gap': 2}`

## Result

The prior 56-Rule compound-check holds were caused by classifying OCIL refs under an OVAL parent `<check>` as OVAL. Component QName identity now takes precedence over inherited `system`; duplicate same-Definition OVAL refs are deduplicated by Definition ID.

The existing SCAP-NG Assessment choice lowering is generic: OVAL is the default `source` choice and each distinct non-OVAL ref is emitted as a separate `manual`, `manual-2`, ... Assessment, with selector, href, source ref and matched procedure retained. The source 56 are not emitted merely as manual choices: every Rule has an independent atomic OVAL hold, and doing so would leave an incomplete Rule/Assessment set or misrepresent authored executable alternatives.

## Categories

| Category | Count | Disposition |
|---|---:|---|
| `owner-excluded` | 47 | source uses sqlext_test, excluded by reviewed owner decision; source retained and no executable Rule emitted |
| `schema-mapping-gap` | 2 | OVAL user_test has no pinned 0.4.1 capability mapping; source retained and no fake native Test emitted |
| `source-binding-gap` | 7 | OVAL external Variable lacks XCCDF check-export/Input binding; fail closed rather than inventing binding |

## Qualification boundary

This receipt proves source hierarchy classification and converter disposition only. It does not prove XCCDF alternative-selection equivalence, native semantic equivalence, or RI execution.
