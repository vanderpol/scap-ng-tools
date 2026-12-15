# Independent native constant Variable reproduction

This is a manually authored SCAP-NG 0.4.1 package, not converter output. It contains one titled constant integer Variable and one `variable.value` Test requiring `value == 9`.

Run with a development RI binary:

```text
ri-benchmark --allow-unsigned --run-without-root \
  --package <this-directory> --output-dir <out> --profile all \
  --report none --progress off --target local-linux \
  --snapshot independent-constant-repro
```

Expected diagnostic evidence:

- RI base `a9c66ab6352415fb548e4818b89ff91ba91a3422` reports `unknown` with `variable_dependency_collection_incomplete` because the dependency planner strict-decodes a valid declaration containing `title`.
- Temporary one-field RI diagnostic patch reports `true`.

This is a root-cause reproduction, not runtime or release qualification.
