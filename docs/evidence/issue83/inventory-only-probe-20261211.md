# Inventory-only converter probe

The new `--inventory-only` mode was run against the Oracle Linux 8 source
package.

- 1 source package / Benchmark
- 378 source Rules indexed
- 378 `inventory_only` provenance records
- 0 native JSON/YAML documents emitted
- Native lowering was not attempted

This mode is discovery evidence only and cannot be passed to native packaging,
RI execution, signing, or release qualification.
