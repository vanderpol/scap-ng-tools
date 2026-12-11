# Independent reverse XCCDF probe (2026-12-12)

The reverse command was run independently of the converter lowering code over
all 66 packages from the full Q4 `Current` conversion output:

```sh
go run ./cmd/scapng-reverse \
  --input /tmp/scapng-go-prototype-full-20261212b \
  --output /tmp/scapng-go-prototype-full-20261212b-reverse \
  --xccdf-validator /usr/bin/oscap
```

Results:

- 66/66 XML documents were well formed.
- 66/66 passed the external OpenSCAP XCCDF validation probe.
- 8,910/9,293 source Rules were projected; 383 held Rules were not emitted.
- No missing-source-component issue remained after recognizing embedded data-stream components.
- 0/66 packages were marked equivalent. This is expected: the probe does not
  synthesize OVAL Definitions/Tests/Objects/States from native Assessments.

The report identifies the remaining losses independently: Rule metadata and
check content, Group metadata and partial membership, Profile controls, Value
content, and complete OVAL semantic reconstruction. This is diagnostic
conformance evidence, not a semantic-equivalence, RI-execution, or release
qualification.
