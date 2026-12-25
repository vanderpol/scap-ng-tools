# Inconsistent required settings — DISA normalization evidence

A normalized Policy should not silently contain different required values for
the same target setting unless the difference is an explicit, documented
platform/version exception.

## Corrected automated pass

The detector examined **11,180 automated Assessment tests** and formed 4,724
exact capability/object/field setting groups. The corrected pass aggregates
sibling tests within each Assessment before comparing source Rules. This is
necessary for multi-valued requirements such as legal-banner text; the earlier
pass incorrectly treated sibling fragments as competing requirements.

| Finding | Corrected count |
|---|---:|
| Structured value-conflict candidate groups | 76 |
| Source Rule occurrences involved | 353 |
| High-confidence scalar-setting candidate groups | **3** |
| Source Rule occurrences in high-confidence groups | **10** |

The three high-confidence groups are numeric Windows registry requirements:
security event-log size and two operator/object variants of cached logon
credential limits. They remain candidate inconsistencies, not adjudicated
errors. The full evidence is in `setting-inconsistencies-v2.json`.

## Interpretation for DISA

Some differences may be valid platform baselines or historical revisions. The
point is that normalization makes them visible for centralized review instead
of hiding them inside separate STIG silos. DISA can classify each difference as:

- an intentional platform/version exception;
- an obsolete or incorrect STIG value;
- a source wording revision;
- an Assessment defect; or
- a genuinely different control.

After adjudication, an accepted Policy Element should carry one canonical
requirement plus explicit version/platform parameters or documented exceptions.

The corrected detector still focuses on automated structured Assessments. A
separate conservative scan found 8,975 manual Assessments and no retained
cross-Rule procedure candidate groups; manual procedures, embedded
shell/query literals, and applicability conditions remain review holds.
