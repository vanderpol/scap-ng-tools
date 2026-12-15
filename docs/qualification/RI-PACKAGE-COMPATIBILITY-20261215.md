# 0.4.1 RI package compatibility checkpoint — 2026-12-15

## Scope

This checkpoint tests the distribution package boundary only. It does not
qualify conversion semantics, source equivalence, signing, or release content.
The tested Tools worktree is based on Go converter commit
`20cfec845dcb0ea0762f5469f2ce3deb91d229d6`; canonical schema is
`2d983fcbd7b2367d567ca8ccc689a378d08905e4`.

## Matched observations

| Boundary | Python package | Go compiler before fix | Go compiler after fix |
|---|---|---|---|
| Manifest member | `manifest.json` | `bundle-manifest.json` | `manifest.json` |
| Entrypoint | `benchmark.json` | Benchmark ID, not declared path | `benchmark.json` |
| Assessment member | execution envelope | raw native Assessment | execution envelope with `bindings` |
| Assessment digest | execution-family scope | not packaged | `56d6e0ace6032a505bdcf61f9140436a1f480d696f7441237c2864ada4ade7d6` |
| Complete schema provenance | retained as `flat_schema_family_sha256` | absent from package | retained separately |
| Applicability | catalog + executable Assessments | catalog could contain non-executable CPE conditions | fixed converter output includes the CPE Assessment when present |
| References/integrity | manifest SHA-256 closure | not admitted | fail-closed preflight plus RI admission |

The Python baseline archive was the Ubuntu 24.04 package from the pinned
2026-12-09 generation set. The Go package was compiled from the corrected CPE
conversion output `/tmp/scapng-go-cpe-fixed-output-exact3`, source SHA
`9429eb85a8fd36f9b46360f1567a61c251a0a8016b5575d8e595536b41dbca42`.

## Evidence

- Canonical RI `benchmark/testdata/rhel9-mini` fixture: local package
  preflight PASS.
- Python package admission: PASS with RI `0.0.2-alpha1.e45ad1e48`; the same
  archive also passes the Tools package preflight, including its declared
  detached signature members.
- Go package admission after packaging correction: PASS; package digest
  `4d86afd8355402263c06dafc5ca17ec02a0f4c86435b9b104d8b32021031e57a`.
- Go package: 578 manifest objects, 195 source Rules, 381 Assessment
  references/objects as emitted by this conversion slice.
- Go package actual Linux execution: completed 195 Rules in 9.58 seconds;
  outcomes were 51 pass, 25 fail, 19 unknown, 84 error, 15 not evaluated and
  1 not applicable. This is runtime evidence, not equivalence qualification.
- Python package actual Linux execution in the same RI process/environment:
  62 pass, 28 fail, 8 unknown, 80 error, 15 not evaluated and 2 not
  applicable in 32.36 seconds. The outcome differences are unresolved
  converter/runtime/content differences and must not be manufactured away.
  The durable Rule-level ledger joins all 195 source Rules; 170 had the same
  observed technical outcome and 25 differed. An explicit `local-process`
  security-context rerun improved the observed lane to 172/195 same and 23
  different, but this is still diagnostic only: the scans were sequential and
  not a qualified runtime-equivalence proof.

## Permanent controls

- `internal/bundle.ValidateArchive` and `ValidateDirectory` reject unsafe ZIP
  paths, duplicate/unmanifested members (while admitting declared detached
  signature/certificate members), bad hashes/sizes, wrong entrypoints,
  missing Assessment envelopes, wrong digest scope, dangling Rule/Assessment/
  applicability references and incomplete dependency closure.
- `scapng-compile` validates the exact archive after writing it and before
  publishing the compile result.
- `docs/qualification/ri-package-runtime-equivalence-ledger-20261215.json`
  records the complete source-Rule join and outcome pairs without collapsing
  differences into a summary count.
- `scapng-package-validate --package FILE.scapng` exposes the same local
  preflight for CI and editor integrations; RI installation remains required.
- `scripts/validate_ri_package.py` plus
  `tests/test_ri_package_admission.py` provide a reproducible external RI
  admission lane when `SCAP_NG_RI_BINARY` and `SCAP_NG_RI_PACKAGE` are set.

## Deferred specification notes for 0.5.0 consideration

1. The package contract must normatively state `manifest.json` and
   `entrypoint: benchmark.json`; `bundle-manifest.json` and a logical Benchmark
   ID entrypoint are not compatible aliases.
2. The package contract should distinguish complete canonical schema-family
   provenance from the Assessment execution-family digest at both manifest and
   execution boundaries.
3. The package contract should specify that every Assessment member is an
   execution envelope (`schema_family_sha256`, `assessment_document`,
   `bindings`) and that applicability provenance is retained in the manifest
   rather than inferred from filenames.
4. Signing remains separate from compile/package assembly. No signature or
   runtime equivalence claim follows from this checkpoint.
