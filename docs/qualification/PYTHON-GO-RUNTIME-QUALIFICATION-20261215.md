# Python versus Go qualification — 2026-12-15

Status: **Rule-outcome/status equivalence qualified for this pinned Ubuntu lane; full evidence-population identity remains held for one volatile collection.**

## Matched inputs

- Source ZIP SHA-256: `9429eb85a8fd36f9b46360f1567a61c251a0a8016b5575d8e595536b41dbca42`
- Python converter: `fc857c96bbb850168cc730e55d03e18d4ea895c7`
- Go converter: `918f10d60655c4620e18d6a5b0da60c8e31f7750`
- Canonical SCAP-NG: `2d983fcbd7b2367d567ca8ccc689a378d08905e4`
- OVAL schema: `2f140ee5c5dd1ed9606fcd5afc301f6baeb48706`
- RI source: `bd8a2f7bc3c8a2232a0415b95d656e2bfcdb0321`
- RI binary SHA-256: `97ac104ded2747b717ac16a91fc89e97e045dad7c445547b4e670e1ec085b9c9`

Both converters used all Rules, applicability lowering, compact authoring, and one worker. Python native output was compiled with the PR #150 compiler to isolate conversion semantics.

## Packages and root execution

- Go package: `1a779ca1311094ed11a56171f03a8befe467418ea53e7ab86523faeb0cc68a13`
- Python package: `67da6a24569a287c4e2ab4fee0a8a8d21a5c941040867fb9c198d058214c0870`
- Both installs and scans exited `0`.
- Both executed 195/195 Rules with `131 PASS`, `47 FAIL`, `0 UNKNOWN`, `0 ERROR`, `15 NOT_EVALUATED`, and `2 NOT_APPLICABLE`.
- Both reported zero diagnostics and applicable content.

### Collection metric scope reconciliation

The qualification wrapper receipt reports `349/349` complete collections. The
RI JSONL scheduler summary is a separate, broader metric and reports the same
shape for both runs: **393** scheduler collections, **260** completed, **133**
empty, **0** incomplete, and **0** failed/unsupported. It also reports 4,593
Go items versus 4,599 Python items. These metrics must not be merged or labeled
as one count: the wrapper count is rule-scoped, while the RI summary includes
all scheduler work. The item difference is consistent with the separately
recorded volatile `/var/log` population for `SV-270756`. The machine-readable
ledger now preserves both scopes.

## Rule-level comparison

Using stable source Rule IDs:

- Source Rules and source closures: 195/195 equal
- Applicability, Rule outcomes, Assessment mode, reason/manual state, and collection status: 195/195 equal
- Root RI Assessment execution summaries: 195/195 equal
- Canonicalized test/object evidence summaries: 194/195 equal

## 37 Assessment signature differences

All 37 are classified as **semantically equivalent representation differences**. They are limited to generated IDs/names, shared-object versus inline materialization, constant/local Variable identity, and equivalent native default/wrapper placement. The complete per-Rule disposition is in `python-go-assessment-difference-disposition-20261215.json`.

## Evidence caveat

`SV-270756` has the same selector, complete collection, outcome (`FAIL`), and diagnostics in both runs, but the sequential scans observed different `/var/log` populations: Go evaluated 3,981 items and Python 3,987. This is classified as a host-state difference, not a converter defect. Evidence is in `python-go-evidence-difference-ledger-20261215.json`.

A controlled rerun of this volatile Rule is still required before claiming full evidence-level runtime equivalence. Keep PR #150 Draft until that hold is resolved or explicitly accepted by the owner.

## Reproduction

```bash
python3 scripts/compare_python_go_runtime.py \
  --go-results /path/to/go-root-results \
  --py-results /path/to/python-root-results \
  --go-inventory /path/to/go/source-inventory.json \
  --py-trace /path/to/python/source-trace.json \
  --go-package-sha 1a779ca1311094ed11a56171f03a8befe467418ea53e7ab86523faeb0cc68a13 \
  --py-package-sha 67da6a24569a287c4e2ab4fee0a8a8d21a5c941040867fb9c198d058214c0870 \
  --ri-sha 97ac104ded2747b717ac16a91fc89e97e045dad7c445547b4e670e1ec085b9c9 \
  --output python-go-runtime-ledger.json
```
