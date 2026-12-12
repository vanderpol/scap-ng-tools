# Python versus Go normalizer performance — final-head development baseline

This is a matched development benchmark, not a release or runtime qualification.
Both tools processed the same pinned 66-package logical corpus (8,581 Rules and
15,728 logical Assessment instances) under SCAP-NG 0.4.1 commit
`2d983fcbd7b2367d567ca8ccc689a378d08905e4`. Go was run from commit `35fb666`,
with four workers. Timings are `/usr/bin/time -v` wall time and peak RSS.

| Tool/mode | Wall time | CPU | Peak RSS | Exact reduction |
|---|---:|---:|---:|---:|
| Python, cold, advisory all | 179.56 s | 99% | 597 MiB | 18.72% |
| Python, warm, advisory all | 168.44 s | 95% | 605 MiB | 18.72% |
| Go, cold, advisory all | 60.30 s | 199% | 2,529 MiB | 18.72% |
| Go, warm, advisory all | 54.39 s | 217% | 2,751 MiB | 18.72% |
| Go, cold, advisory none | 41.99 s | 216% | 2,115 MiB | 18.72% |

The Go normalizer is approximately **2.98x faster cold** and **3.10x faster
warm** than the matched Python advisory-all runs. Exact normalization counts
are identical: 1,122 groups and 2,944 duplicate instances avoided, leaving
12,784 logical Assessments. Advisory similarity queues are intentionally not
used for automatic rewriting.

An editor-sized one-package run (126 documents, 70 Assessment files) completed
in **0.44 s wall time**, with **42 MiB peak RSS**, and reported 430 ms end-to-end
including profile loading and discovery. The full-corpus Go RSS remains the
primary optimization hold before embedding it into long-lived editor processes;
the current implementation favors bounded worker parallelism and schema
validation over speculative caching or semantic shortcuts.

Receipts:

- Go cold report SHA-256: `a6840307dcb8f7ccb0eb320f8aa7bc137ee1a624a1d0af48e7b4cb99645334ca`
- Go warm report SHA-256: `d80bdcf15390c0e3b7566f841d52e6c7003672282c39a1a7df29b504d28e2a29`
- Go advisory-none report SHA-256: `db4dd9d98d3c834eede7e0b8a793eecd892d6c811cb608db62a10e80d98a252f`
- Go editor-sized report SHA-256: `7dcab72a1d252a9dece50568bbe53d34153317803487efec4abde489aa1c2b9a`
- Corpus manifest SHA-256: `92cde83b9b36fb381cf00283bd276d9f9f9b875d559e96f8dc3f78fd7f0387f5`

The large temporary corpus and output trees were removed after hashing and
recording these receipts to recover disk space. Reproduce by materializing the
same manifest and rerunning the commands documented in the PR evidence.
