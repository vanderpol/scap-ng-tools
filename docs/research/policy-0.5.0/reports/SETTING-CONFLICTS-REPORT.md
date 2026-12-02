# Inconsistent required settings — DISA normalization evidence

A normalized Policy should not silently contain different required values for
the same target setting unless the difference is an explicit, documented
platform/version exception.

## Automated first pass

The detector examined **11,180 automated Assessment tests** and formed 4,724
exact capability/object/field setting groups. It found:

| Finding | Count |
|---|---:|
| Raw value-conflict candidate groups | 93 |
| Raw source Rule occurrences involved | 404 |
| High-confidence scalar-setting candidates | **6** |
| High-confidence source Rule occurrences | **21** |

The six high-confidence candidates affect Windows registry settings and Unix
reserved-account data. They are candidate inconsistencies, not yet adjudicated
errors.

## Representative candidates

1. **Windows security event log size** — at least `1,024,000` KB in one Rule versus
   `5,120,000` KB in several Windows Server/Windows Rules.
2. **Cached logon credentials** — maximum `4` versus maximum `10` across Windows
   versions.
3. **Windows legal-notice text** — different required title/message fragments,
   including DoD/Defense and DoW/War variants.
4. **Reserved Unix account list** — differing reserved-account inventories,
   including `_ntp` and `_polkitd` variants.
5. **Windows legal-banner dialog title** — several materially different required
   strings for the same named setting.

Some differences may be valid platform baselines or historical revisions. The
point is that they are now visible as explicit review records instead of being
lost inside separate STIG silos.

## Interpretation for DISA

This is a strong normalization benefit: DISA can centrally decide whether a
setting difference is:

- an intentional platform/version exception;
- an obsolete or incorrect STIG value;
- a source wording revision;
- an Assessment defect; or
- a genuinely different control.

After adjudication, the accepted Policy Element should carry one canonical
requirement plus explicit version/platform parameters or documented exceptions.
The detector currently focuses on automated structured Assessments. Manual
procedures, embedded shell/query literals, and applicability conditions need a
separate pass.

The machine-readable evidence is in `setting-inconsistencies.json`. This report
must not be read as asserting that all 93 raw candidates are errors.
