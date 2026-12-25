# SCAP-NG 0.5.0 Policy normalization research — DISA summary

**Status: proposed research crosswalk; not a DISA-approved authoritative mapping.**
This work is isolated from the active SCAP-NG 0.4.1 baseline.

## Executive finding

Across 9,257 Rules from 65 NIWC STIGs, the same or materially equivalent
security controls recur across operating-system versions and application
families. The conservative combined candidate pass found cross-STIG reuse for:

- **85.46%** of Linux-family Rules;
- **84.04%** of Windows-family Rules; and
- **78.55%** of the complete mixed corpus.

This supports replacing repeated siloed policy text with reusable Policy
Elements and platform-specific Assessment implementations. It does **not** yet
prove that only 5–10% of Rules are unique: candidate precision, recall, and
false-merge rate remain pending independent labels.

## Recommended DISA operating model

1. Assign every policy concept a stable integer Policy Element ID.
2. Keep Rule identity, Assessment identity, source STIG identity, and Policy
   membership independent and many-to-many.
3. Permit one Policy Element to reference several platform/application
   Assessments when implementations differ.
4. Publish application Policies separately (IIS, Apache, SQL Server, Firefox,
   Chrome, Active Directory, and others), rather than one generic application
   silo.
5. Require source revision, provenance, parameters, applicability, and change
   impact to be retained for every mapping.
6. Generate each existing STIG as a standalone Benchmark view from shared
   content, preserving source IDs and text.

## Independent Ubuntu/RHEL check

The pinned NIST `linux_security` draft source contains 477 DISA reference rows.
476 joined the selected NIWC content by exact DISA Rule/version; one reference,
`UBTU-24-200680`, was absent from that source snapshot. The NIST draft is useful
corroboration but is not itself a clean gold standard: it contains a duplicate
internal Rule ID and several likely duplicated/wrong DISA references that need
NIST/DISA confirmation.

## Deliverables

- Full source Rule → Policy Element → Assessment → STIG mapping:
  `mapping/policy-rule-stig-map.yaml`
- NIST Ubuntu/Red Hat comparison:
  `mapping/nist-ubuntu-crosswalk.yaml`
- Complete normalized YAML, shared Assessments, Policy files, and Benchmark
  views: `artifacts/policy-normalized-v2.tar.gz`
- Strict and repository-wide Assessment normalization archives in the same
  directory.
- Reproducible source pins and hashes:
  `artifacts/source-run-manifest.json` and `artifacts/SHA256SUMS`.

The archives are preserved on the research branch of `scap-ng-tools`; the
research tooling does not change SCAP-NG 0.4.1.

## Final three-round checkpoint

Three bounded QA rounds are complete. Exact Assessment implementation reuse is
preserved independently of Rule title/text; 761 exact Assessment IDs are reused
by multiple source Rules. Fuzzy concepts were not silently admitted: 91 are
split-or-hold and 315 remain semantic-review holds. A corrected setting detector
reports 76 candidate conflicts (3 high-confidence scalar groups), after fixing a
false-positive mechanism that conflated sibling tests within one Assessment.
The v3 graph has zero dangling references and passed title/body mutation checks.

This is ready as a **formal proposed crosswalk/research pilot** for NIST/DISA,
not an authoritative accuracy claim. Human/DISA gold labels, runtime RI proof,
NIST anomaly decisions, and precision/recall/false-merge measurements remain
required for adoption.
