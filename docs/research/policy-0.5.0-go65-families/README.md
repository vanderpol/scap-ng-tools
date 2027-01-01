# Proposed SCAP-NG 0.5.0 Policy normalization research

Research-only, proposed 0.5.0 content generated from the exact 65-archive Go audit. VS Code implementation is intentionally suspended. These YAML files are not production 0.4.1 schema, DISA-approved normalization, runtime qualification, compliance evidence, or measured labor savings.

## Source-complete family packages

- `families/sql-server.yaml`: all 209 Rules from four SQL Server Database/Instance Benchmarks.
- `families/windows-server.yaml`: all 1,895 Rules from seven Windows Server OS/DC/MS/DNS Benchmarks.
- `families/linux.yaml`: all 3,969 Rules from fourteen Linux distribution Benchmarks.
- `architecture.yaml`: proposed ownership, relationships and cardinalities.
- `lifecycle-maintenance.yaml`: hypothetical SQL Server 2025 and new Linux distribution maintenance flows.
- `metrics.yaml`: mechanical candidate/reuse screening metrics, explicitly not semantic truth.

Every family file retains complete source Benchmark membership, archive SHA-256, source Rule IDs, titles, identifiers, check references, OVAL Test/Expression types, Go status, generated Rule/Assessment presence, schema result, and precise holds. Candidate Policy Requirement IDs are screening labels and remain `pending_expert_adjudication`.

## Family scope

SQL Server includes SQL Server 2016/2022 Database and Instance Benchmarks. Windows Server includes Windows 2012 DC/MS, Server 2016/2019/2022/2025, and Windows Server DNS; Active Directory Domain/Forest and application Benchmarks remain separate families. Linux includes Amazon Linux, Ubuntu, Oracle Linux, RHEL, SLES and TOSS; Solaris remains a separate UNIX family.

## Interpretation rules

- Identical title/type groups are mechanical candidates, not approved identical requirements.
- Different test-type groups are implementation-difference candidates, not proof of shared intent.
- Number-normalized title groups are parameter candidates, not proof that values are interchangeable.
- Version/platform-specific, manual/source-only, deprecated and held Rules remain independently maintained.
- The 229 current-Go holds remain preserved; no hold is silently promoted.
- Potential maintenance reduction is `source Rules - mechanically maintained candidate groups` only. It is not measured labor savings.

## Reproduction

```bash
python3 scripts/generate_family_research.py \
  --ledger /path/to/current-go-conversion-ledger-reviewed.jsonl \
  --source-dir /path/to/scap-content-library-q4/Current \
  --out families \
  --converter-commit <exact-tools-commit>
```

The generated source corpus is derived from the pinned archive set; source XML is never modified.
