# Matched Python / Go converter performance baseline

- Lane: one Oracle Linux 8 SCAP 1.4 ZIP, all Python rules, Go `workers=1`.
- Source SHA-256: `31ae6bb6d37920e2fac7451ff116719f87072132c1499a4af5c4def9c6b02d96`
- Canonical schema commit: `2d983fcbd7b2367d567ca8ccc689a378d08905e4`
- This is a resource baseline only. Different output models mean output byte counts are not an equivalence assertion.

| Converter | Wall | User | System | CPU | Peak RSS | Output bytes | Output files |
|---|---:|---:|---:|---:|---:|---:|---:|
| python-0.4.1-direct | 0:36.40 | 36.03s | 0.32s | 99% | 112,984 KiB | 15,572,403 | 2,176 |
| go-schema-first | 0:01.41 | 1.75s | 0.31s | 145% | 182,388 KiB | 36,768,082 | 2,307 |

## Commands

The exact command lines, commits, pin digest, source hash, and parsed `/usr/bin/time -v` fields are retained in the JSON receipt.

## Qualification boundary

This does not establish Python/Go semantic equivalence, RI runtime equivalence, or release readiness. A full-corpus performance lane remains a follow-up because the legacy Python CLI accepts one source ZIP per invocation while the Go prototype accepts a directory and parallelizes packages.
