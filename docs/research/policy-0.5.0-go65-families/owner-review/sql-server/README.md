# SQL Server 0.5.0 Policy owner-review package

**Status:** research-only, provisional AI-assisted adjudication; not normative schema or runtime qualification.

This package covers the complete SQL Server family: four source Benchmarks and 209 source Rules.

## Contents

- `../../candidate/sql-server-policy-complete.yaml`: complete candidate Policy with 147 candidate PolicyRequirements and explicit Rule mapping/disposition for all 209 Rules.
- `../../adjudication/sql-server-adjudication.yaml`: one explicit AI-assisted provisional adjudication record per source Rule.
- `../../published/sql-server-complete/benchmarks/`: four deterministic standalone Benchmark projections.
- `../../published/sql-server-complete/comparison.json`: exact membership and available source-semantic comparison.
- `../../published/sql-server-complete/effective-semantics.json`: independent effective-semantics validation that does not use copied `source_semantics` metadata.
- `../../propagation/`: actual shared statement before/after propagation into the 2016 and 2022 Database publications.
- `../../parameter-inheritance.yaml`: Policy default and explicit SQL 2025 override demonstration.
- `../../sql2025-onboarding.yaml`: hypothetical SQL Server 2025 onboarding lifecycle.
- `../../maintenance-impact.yaml`: defensible candidate metrics and qualification boundaries.

## Results

- 209/209 source Rules retained.
- 147 candidate maintained requirements; 60 shared candidate groups; 87 singleton requirements.
- 4/4 publication memberships exact.
- 209/209 independently checked effective structural projections exact.
- 1 shared requirement change propagated to 2 affected publications with membership unchanged.
- No expert-approved semantic equivalence or Assessment reuse is claimed.
- No measured labor savings are claimed.

Reproduce from `docs/research/policy-0.5.0-go65-families/`:

```bash
python3 scripts/generate_sql_candidate.py \
  --out-policy candidate/sql-server-policy-complete.yaml \
  --out-matrix adjudication/sql-server-adjudication.yaml
python3 scripts/publish_standalone_research.py \
  --policy candidate/sql-server-policy-complete.yaml \
  --out published/sql-server-complete
python3 scripts/verify_published_research.py \
  --policy candidate/sql-server-policy-complete.yaml \
  --published published/sql-server-complete --determinism-check
python3 scripts/verify_effective_sql_semantics.py \
  --policy candidate/sql-server-policy-complete.yaml \
  --published published/sql-server-complete \
  --out published/sql-server-complete/effective-semantics.json
```
