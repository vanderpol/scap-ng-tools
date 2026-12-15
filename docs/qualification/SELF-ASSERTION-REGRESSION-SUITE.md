# OVAL Self-Assertion conversion and RI regression suite

This is the reproducible qualification boundary for the pinned OVAL
Self-Assertion corpus. It is not a second converter and it never supplies
expected outcomes to the RI.

## Pinned inputs

| Input | Pin |
|---|---|
| OVAL Self-Assertion source | `d91e6ba33841e3202dc27d3e0d469a7abd939b16` |
| OVAL 5.12.3 schema defaults | `2f140ee5c5dd1ed9606fcd5afc301f6baeb48706` |
| SCAP-NG schema | `2d983fcbd7b2367d567ca8ccc689a378d08905e4` |
| Complete canonical schema family | `dc650646a24e727e68de242027cca3058683accc531f07bf6ace217609755b24` |
| RI Assessment execution family | `56d6e0ace6032a505bdcf61f9140436a1f480d696f7441237c2864ada4ade7d6` |

The complete schema-family digest belongs in converter provenance. Only the
Assessment execution-family digest is supplied at the RI execution boundary.
They are different scopes and are regression-tested as non-interchangeable.

## Conversion lane

Run the production Go conversion command from a clean Tools checkout and a
fresh output directory. The command must record the exact source, schema pin,
OVAL schema pin, worker count, converter commit, and output hashes. A partial
conversion is an authoring diagnostic, not a package or RI input.

```bash
go run ./cmd/scapng-oval-self-assertion \
  --input "$SELF_ASSERTION/SCAP_1.4/OVAL_Test_Content" \
  --schema-root "$SCAP_NG/schema" \
  --pin-file ./canonical-schema-pin.json \
  --oval-schema-root "$OVAL_5123" \
  --workers 4 \
  --output "$OUT/conversion"
```

The source tree is independently hashed before conversion. Generated native
Documents remain joined to the original XML hash, source path, Definition ID,
and source Test IDs. No direct/observation fallback, source rewrite, implicit
cast, or title-derived compliance result is permitted.

## RI execution lane

Execution is owned by the RI repository's permanent
`tools/run_agnostic_definition_qualification.py` runner. It must be invoked
from an exact RI checkout and an exact prebuilt `ri-benchmark` binary. The
runner packages complete Definition Evaluate trees, runs the RI once per
Definition, and joins actual outcomes to a separate source expectation ledger
only after execution.

```bash
python "$RI/tools/run_agnostic_definition_qualification.py" \
  --source-root "$SELF_ASSERTION/SCAP_1.4/OVAL_Test_Content" \
  --schema-root "$SCAP_NG/schema" \
  --converter "$CONVERTER" \
  --ri-root "$RI" \
  --ri-binary "$RI_BINARY" \
  --expectations "$TOOLS/docs/qualification/agnostic-self-assertion/expected-definitions.json" \
  --checker "$TOOLS/tools/check_agnostic_definition_gate.py" \
  --out "$OUT/ri-definition-lane"
```

The runner must fail closed if source XML hashes, source commit, converter
trace, schema family, RI checkout, or RI binary hash differ. A temporary RI
patch is not a qualification input: the receipt must contain one immutable RI
commit and binary SHA-256, with no `+diagnostic-*` suffix. Expected outcomes
must never occur in package Assessments, scanner arguments, Variables, or
fixture values.

The accepted target for the currently valid converted agnostic lane is **33
Definitions, 33/33 expected-result agreements**. The five invalid binary
lexical Definitions remain source-invalid holds and are not silently repaired.
The broader 63-Definition diagnostic lane is retained for investigation, but
its platform rows are not runtime-qualified without the required fixtures and
host contracts.

## Required evidence and dispositions

A run is complete only when it retains:

- the source archive/XML manifest and SHA-256;
- converter and schema pins, including both schema digest scopes;
- per-Definition source trace and native Assessment hash;
- RI checkout and binary SHA-256;
- actual technical outcome and diagnostics;
- independently derived expected outcome and its source authority;
- exact agreement count and every mismatch;
- explicit source-invalid, converter, RI, fixture, privilege, and unsupported
  dispositions.

The current diagnostic records are retained under
`docs/evidence/issue83/`. The 63-Definition receipt used a temporary RI title
decoding patch and therefore remains diagnostic evidence only. RI #439 and
#440 must be fixed generically and carry permanent RI regression tests before
this suite can produce an authoritative runtime result.

## Platform fixture automation

Platform lanes must stage the exact upstream `support.zip` and
`unix_symlink_support.tarz` fixtures into an isolated target, record fixture
SHA-256 and cleanup status, and refuse to run when the required platform,
privilege, collector, or target contract is absent. Fixture setup must not
rewrite source XML or substitute paths in a way that changes regex semantics.
Platform execution is separate from the agnostic 33-Definition gate.
