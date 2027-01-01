# Research example membership audit

**Date:** 2027-01-01
**Scope:** Linux, Windows Server, and SQL Server proposed 0.5.0 YAML examples.
**Status:** corrected and validated; research-only.

The strengthened validator first found real identity and scope errors rather than merely accepting the example titles:

| Family | Original problem | Correction |
|---|---|---|
| SQL Server | `SV-213905` is a SQL Server 2016 **Database** Rule but was listed in both the 2016 Database and Instance examples. | It is now only in `sql-server-2016-database`; its execution scope is `database`. |
| SQL Server | `SV-271271` is a SQL Server 2022 **Instance** Rule but was listed in the 2022 Database example. | It is now in `sql-server-2022-instance`; the source Assessment is manual and instance-scoped. |
| SQL Server | The 2022 Instance example had no membership. | It now contains `SV-271271` and the 2022 instance password rule `SV-271307`. |
| SQL Server | `SV-213913` was also incorrectly shown in the 2016 Instance example. | It is retained only in the 2016 Database example. A real 2016 Instance Rule (`SV-213929`) replaces the misleading membership. |
| SQL Server | A shared `sql.instance` applicability obscured 2016/2022 version boundaries. | Four version-and-scope-specific applicability files are used: `sql2016.instance`, `sql2016.database`, `sql2022.instance`, and `sql2022.database`. |
| Linux | Selected Rule IDs from Ubuntu 22/SLES 12 were assigned to RHEL 9, Ubuntu 24, or SLES 15. | Membership now uses source-local Rules: RHEL `SV-258229`, `SV-257779`, `SV-257777`; Ubuntu 24 `SV-270832`, `SV-270693`; SLES 15 `SV-234800`, `SV-234808`. |
| Linux | SLES applicability was referenced but not defined, and a vendor-support Rule reference was mislabeled. | `linux.sles15` is defined and RHEL/SLES Rule IDs are distinct. |
| Windows Server | Windows Server 2019 `SV-278934` was assigned to the Windows Server 2025 example. | A Windows Server 2019 publication entry uses `SV-278938`; Windows Server 2025 uses `SV-279920` for the equivalent registry-audit example. |
| Windows Server | Windows Server 2025 `SV-277986` has no generated automated Assessment in the Go ledger but was represented as automated. | The example now preserves it as a manual Assessment and `manual_only` Rule. |

## Current validator guarantees

`verify_design_examples.py` now rejects:

- source archive, source Benchmark, or source Rule identity mismatches;
- wrong publication membership or duplicate source membership;
- unresolved Policy Requirement, Rule, Assessment, applicability, parameter, profile, or Boolean Assessment references;
- missing inherited-AND applicability declarations or invalid Boolean nodes;
- SQL version/scope applicability mismatch, Rule/Assessment scope mismatch, and incorrect observation keys;
- duplicate qualified IDs, ambiguous source-to-Policy consolidation, and cross-namespace bare-ID reuse reports;
- dangling SQL observation Rule references.

Cross-namespace reuse of a bare local ID is only legal when the explicit namespace-qualified identity differs; the validator reports such reuse rather than allowing ambiguous references.

Validation result for the corrected examples:

```text
linux-policy.yaml: PASS
sql-server-policy.yaml: PASS
windows-server-policy.yaml: PASS
```

This validator checks the research projection. `verify_family_research.py` remains the check that binds family membership to the reviewed Go ledger and exact source ZIP hashes.

The Windows DNS example was also populated with source Rule `SV-259334` rather than leaving an unexplained empty illustrative membership. The three family examples are intentionally selected-entry authoring examples (`complete_source_membership: false`); the isolated SQL publisher is the complete four-Benchmark/209-Rule publication demonstration.
