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

## Coordinated 0.5.0 design artifacts

- `0.5.0-design-sequencing.md`: live canonical issue reconciliation, conflicts, dependencies, gates and owner decisions.
- `schema-fragments/proposed-schema.yaml`: illustrative ownership/cardinality/reference fragments, not normative schema.
- `examples/linux-policy.yaml`, `examples/windows-server-policy.yaml`, `examples/sql-server-policy.yaml`: complete human-readable shape examples with independent publication membership, named applicability, direct Assessments, inheritance, parameter overrides, manual content, scope and source references. Their `corpus_membership` blocks point to the source-complete family projections.
- `rejected-candidates.yaml`: explicit non-consolidation examples.
- `corpus-design-metrics.json`: reproducible current-Go counts, generated-ID collision counts and candidate structural metadata reduction.

Reproduce metrics and example checks:

```bash
python3 scripts/measure_design_metrics.py \
  --ledger /path/to/current-go-conversion-ledger-reviewed.jsonl \
  --out corpus-design-metrics.json
python3 scripts/verify_design_examples.py
```

The proposed examples use the #128 direct applicability direction immediately. They do not change 0.4.1 content and do not assert semantic equivalence, runtime qualification, compliance, or labor savings.
- `issue-review-receipt.json`: issue numbers, live states, URLs and comment receipts reviewed for the consolidated design.
- `ntuser-qualification-coordination.yaml`: owner-approved `every_ntuser` default, explicit `matching_only`, OVAL compatibility mapping, and Compass qualification boundaries.
- `scripts/verify_ntuser_design.py`: fail-closed compatibility checks, including negative ambiguous-mapping cases and omitted-legacy OVAL behavior.

## Membership audit and isolated publisher

- `example-membership-audit.md`: corrected Linux, Windows Server, and SQL Server identity/scope findings.
- `scripts/verify_design_examples.py`: fail-closed cross-family example validator.
- `scripts/publish_standalone_research.py`: isolated SQL-only research publisher. It compiles the proposed Policy mappings where present and preserves every other source Rule as a direct source fallback; it has no production consumer.
- `scripts/verify_published_research.py`: checks generated standalone membership, source semantic projections, reference closure, SQL scope, and deterministic rebuild.
- `published/sql-server/`: deterministic four-Benchmark/209-Rule SQL publication research output and comparison receipt.

Reproduce the SQL publisher and checks:

```bash
python3 scripts/publish_standalone_research.py \
  --out published/sql-server
python3 scripts/verify_published_research.py \
  --published published/sql-server --determinism-check
```

The publisher comparison reports exact membership and available source semantic projection equality. Applicability equivalence against original XCCDF Boolean ASTs remains explicitly unqualified because the family projection does not contain those ASTs.

## Complete SQL owner-review package

`owner-review/sql-server/` consolidates the complete candidate Policy, 209-Rule adjudication matrix, four standalone publications, propagation evidence, parameter/SQL 2025 lifecycle demonstrations, metrics, and SHA-256 manifest. It is the current owner-review boundary; Linux and Windows publisher expansion remains deferred.
