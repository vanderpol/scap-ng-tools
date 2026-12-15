# Python versus Go qualification — 2026-12-15

Status: **Matched root comparison qualified for this pinned Ubuntu lane.**
Rule outcomes, collection summaries, diagnostics, and canonicalized evidence
summaries agree for all 195 source Rules. This is not compliance or release
qualification: both scans remain `DIAGNOSTIC_ONLY`.

## Matched inputs

- Source ZIP SHA-256: `9429eb85a8fd36f9b46360f1567a61c251a0a8016b5575d8e595536b41dbca42`
- Python converter: `fc857c96bbb850168cc730e55d03e18d4ea895c7`
- Go converter: `918f10d60655c4620e18d6a5b0da60c8e31f7750`
- Canonical SCAP-NG: `2d983fcbd7b2367d567ca8ccc689a378d08905e4`
- OVAL schema: `2f140ee5c5dd1ed9606fcd5afc301f6baeb48706`
- RI source: `bd8a2f7bc3c8a2232a0415b95d656e2bfcdb0321`
- RI binary SHA-256: `97ac104ded2747b717ac16a91fc89e97e045dad7c445547b4e670e1ec085b9c9`

Both converters used all Rules, applicability lowering, compact authoring, and
one worker. Python native output was compiled with the PR #150 compiler to
isolate converter semantics.

## Packages and controlled root execution

- Go package SHA-256: `1a779ca1311094ed11a56171f03a8befe467418ea53e7ab86523faeb0cc68a13`
- Python package SHA-256: `67da6a24569a287c4e2ab4fee0a8a8d21a5c941040867fb9c198d058214c0870`
- Go results: `ri-440-float-root-test/results/20261215T191638Z-3289719`
- Python results: `py-go-qualification-20261215/results/20261215T191806Z-3289960`
- Both install and scan exit codes: `0`
- Both executed 195/195 Rules: `130 PASS`, `46 FAIL`, `2 UNKNOWN`,
  `15 NOT_EVALUATED`, `2 NOT_APPLICABLE`, `0 ERROR`

## Rule, evidence, and diagnostic comparison

Using stable source Rule IDs:

- Source Rules and source closures: **195/195 equal**
- Applicability, Rule outcomes, Assessment mode, reason/manual state, and
  collection status: **195/195 equal**
- Root RI Assessment execution summaries: **195/195 equal**
- Canonicalized test/object evidence summaries: **195/195 equal**
- Evidence-summary differences: **0**
- Assessment signature differences: **37**, all independently dispositioned as
  semantically equivalent representations
- Diagnostics: **5 on each run**, with identical semantic payloads: 3 collector,
  1 dependency, and 1 evaluation diagnostic

The shared diagnostics are an environmental/RI condition: `unix.interface`
reports unsupported interface hardware type `65534`, propagating to one
variable dependency and one incomplete evaluation. This is not a converter
mismatch and remains visible because the scan status is `DIAGNOSTIC_ONLY`.

`SV-270756`, which differed in the earlier sequential run, evaluated exactly
`3,993` items in both controlled rerun packages with the same FAIL outcome and
complete collection.

## Collection metric scopes

The supplied Go wrapper summary reports **342** collections: 340 complete, 2
incomplete, 3 acquisition failures, and 5 diagnostics. The RI JSONL scheduler
summary is broader and reports, identically for both runs, **385** scheduler
collections, 253 completed, 129 empty, 3 failed, 0 incomplete, and 4,601
items. These are different observability scopes and are retained separately in
the manifest and ledger; they must not be merged.

## Assessment signature disposition

All 37 differences remain **semantically equivalent representation
differences**. They are limited to generated IDs/names, shared-object versus
inline materialization, constant/local Variable identity, and equivalent
native default/wrapper placement. See
`python-go-assessment-difference-disposition-20261215.json`.

## Qualification boundary

This establishes matched Python/Go runtime comparison for the pinned Ubuntu
host and RI build. It does not establish compliance correctness, platform
breadth, release authorization, signing qualification, or authoritative
content replacement. The durable machine-readable evidence is in:

- `python-go-runtime-ledger-20261215.json`
- `python-go-evidence-difference-ledger-20261215.json`
- `python-go-qualification-manifest-20261215.json`

## Reproduction

```bash
python3 scripts/compare_python_go_runtime.py \
  --go-results /home/u1239716047117002/Documents/ChatGPT/ri-440-float-root-test/results/20261215T191638Z-3289719 \
  --py-results /home/u1239716047117002/Documents/ChatGPT/py-go-qualification-20261215/results/20261215T191806Z-3289960 \
  --go-inventory /path/to/go-source-inventory.json \
  --py-trace /path/to/python-source-trace.json \
  --go-package-sha 1a779ca1311094ed11a56171f03a8befe467418ea53e7ab86523faeb0cc68a13 \
  --py-package-sha 67da6a24569a287c4e2ab4fee0a8a8d21a5c941040867fb9c198d058214c0870 \
  --ri-sha 97ac104ded2747b717ac16a91fc89e97e045dad7c445547b4e670e1ec085b9c9 \
  --output python-go-runtime-ledger-20261215.json
```
