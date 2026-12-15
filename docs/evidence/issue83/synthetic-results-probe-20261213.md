# Synthetic XCCDF 1.2 results linkage probe (2026-12-13)

This is an independent side probe for the planned RI-side XCCDF 1.2 result
exporter. It consumes the converter's compatibility sidecars and emits only
`notchecked` results. It never fabricates PASS, FAIL, or scanner evidence.

```sh
go run ./cmd/scapng-results-probe \
  --input /tmp/scapng-go-prototype-full-20261213c \
  --output /tmp/scapng-go-results-probe-20261213f \
  --xccdf-validator /usr/bin/oscap
```

Results:

- 66 packages and 9,293 source Rules were linked.
- 9,293 synthetic `rule-result` records were emitted, all `notchecked`.
- 383 Rules had no native mapping; this is reported and is not hidden.
- All 66 outputs passed the probe's structural notchecked-only validation.
- OpenSCAP reported `unsupported_result_surface` for all 66 standalone result
  documents. Its `xccdf validate` command expects a Benchmark checklist and
  does not validate a standalone XCCDF `TestResult` document; this is recorded
  as a validator limitation, not converted into a false invalid-result claim.

RI execution, compliance evidence, XCCDF schema validation by a dedicated
TestResult-capable XSD validator, signing, and semantic equivalence remain
unqualified. Result generation belongs to RI; this command is only a linkage
and compatibility probe.
