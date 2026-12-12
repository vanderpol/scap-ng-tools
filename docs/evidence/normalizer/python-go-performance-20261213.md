# Python versus Go normalizer performance baseline

**Status:** development differential benchmark only. It does not qualify the Go
normalizer as a replacement and does not establish RI equivalence.

Both runs represent the same pinned 66-package logical corpus: 8,581 Rules,
15,728 logical Assessment instances, 1,122 exact duplicate groups and 2,944
avoided duplicate instances. Python uses the lossless historical-layout adapter;
Go uses the native JSON/YAML pair tree. The different physical representations
are intentional and are included in the receipt, so the numbers are not
presented as an uncontrolled language-only comparison.

| Implementation | Cache | Wall | CPU (user+system) | CPU util. | Peak RSS | Exact groups | Avoided | After |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Python | cold | 179.56 s | 179.54 s | 99% | 597.4 MiB | 1,122 | 2,944 | 12,784 |
| Python | warm | 168.44 s | 160.55 s | 95% | 605.3 MiB | 1,122 | 2,944 | 12,784 |
| Go (4 workers) | cold | 63.82 s | 117.92 s | 184% | 2,822.3 MiB | 1,122 | 2,944 | 12,784 |
| Go (4 workers) | warm | 50.83 s | 115.47 s | 227% | 2,640.9 MiB | 1,122 | 2,944 | 12,784 |

Go's measured wall time is lower because document validation and independent
workers overlap; its peak RSS is substantially higher and remains a separate
scalability/efficiency concern. Python's advisory Rule candidate count is
59,455, while Go's canonical identifier-aware count is 47,150; this is the
intentional schema-aware difference documented in the function matrix, not an
exact candidate-parity claim.

The Go report measured 219,239,730 input bytes and 200,967,093 canonical
output bytes across the JSON/YAML pair tree. Python's dry-run reports no emitted
byte tree; its adapter input is 58,410,400 bytes. Therefore output-size
comparisons require a separate materialization run and must not be inferred
from these dry-run byte counts.

Complete machine-readable timing, RSS, CPU, cache, report hashes, file counts,
commands/options and layout provenance are in
`python-go-performance-20261213.json`. The captured source and report paths are
local evidence inputs; the committed receipt is the durable record.

A post-correction materialization run emitted 200,967,093 canonical native
bytes, and the separate compiler emitted 133,817,688 bytes across 66 bundles
(24,353 objects). These are Go output sizes; Python's rewrite output size was
not silently inferred from its dry-run and remains a separately measurable
baseline task.
