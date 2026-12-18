# Windows Server 2025 target-content qualification matrix — 2026-12-18

This is a conversion/applicability receipt, not an RI or SCC equivalence claim.
The target was independently queried over SSH as `Microsoft Windows Server 2025
Datacenter`, build `26100`. Observed target facts:

- .NET Framework release registry value: `533509`.
- Microsoft Edge installed in the x86 system location: `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`, version `159.0.4402.55`; the earlier absent result came from an incomplete/invalid path probe that did not resolve the x86 installation.
- IIS `Web-Server` role: installed; one started `Default Web Site` at
  `%SystemDrive%\inetpub\wwwroot`.
- DNS role: absent.
- Windows Firewall service: present.

Conversion used Go Tools commit `6c9d81f1f`, canonical SCAP-NG
`2d983fcbd7b2367d567ca8ccc689a378d08905e4`, OVAL `2f140ee5c5dd1ed9606fcd5afc301f6baeb48706`,
and the exact source ZIPs in the pinned Q4 Current directory. Every emitted
native document passed the converter's pinned native-schema validation. Counts
below are source Rules and held Rules.

| Content | Rules | Held | Target disposition |
|---|---:|---:|---|
| Windows Server 2025 V1R2 | 291 | 4 | Applicable baseline; two accepted deprecated `user_test`/`wmi_object` holds and two source-authored unknown/manual Tests with no Object |
| Microsoft .NET Framework 4.0 | 17 | 4 | Applicable (.NET present); all four are accepted deprecated `wmi_object` constructs |
| Microsoft Edge V2R5 | 61 | 0 | Converts completely and is applicable (Edge is installed; CPE check is satisfied) |
| IIS 10 Server | 40 | 1 | Applicable (IIS role present); one accepted deprecated `wmi_object` hold |
| IIS 10 Site | 44 | 5 | Applicable (started site present); see unresolved source dispositions below |
| Windows Defender Firewall | 21 | 0 | Applicable; converts completely |
| Windows Server DNS | 80 | 0 | Not applicable; DNS role absent |

## IIS 10 Site remaining holds

These are not silently accepted as converted:

- `SV-218741` and `SV-218742`: source `appcmd_test` references an
  `independent:variable_object`. The pinned OVAL Schematron requires an
  `appcmd_object` for `appcmd_test`; this is source-invalid, not a missing RI
  collector.
- `SV-218752`: source uses a valid `variable_object` Set/Filter population.
  The current `variable.value` native contract admits one direct `var_ref`, not
  this dynamic population and its heterogeneous object/state closure. This is a
  documented representability/architecture hold; no fake static paths are
  emitted.
- `SV-278953`: source uses `state_operator="OR"` with two REG_DWORD States,
  but omits the required source `datatype="int"` on both values. OVAL's pinned
  registry-state documentation requires integer datatype/unsigned lexical
  values for REG_DWORD. The converter therefore does not infer an integer or
  weaken the numeric compatibility gate. This requires source correction (or an
  explicit owner-approved compatibility contract), not a silent cast.
- `SV-283673`: source `unknown_test` has no Object and explicitly says an
  auditor must review gathered results. It is an intentional source
  unknown/manual placeholder, not a collector to invent.

Windows 11 and Windows Server 2022 packages were also converted during the
same target-content probe, but are not applicable to this Server 2025 host and
are not promoted by this receipt. Native Windows execution, SCC comparison for
these additional benchmarks, and application/role-specific qualification
remain open gates.

## Edge applicability correction

The source CPE definition is `oval:mil.disa.stig.edge:def:1`. It uses two
registry tests for Edge's 64-bit and 32-bit uninstall locations, each with
`check_existence="none_exist"` and a negated criterion, combined with `OR`.
The Go native applicability assessment preserves that structure as two
`windows.registry` Tests with `require.item_requirement.items_found: none`,
then `or: not test` for each test. The source's historical 64-bit/32-bit
comments and registry-view naming are retained; they are not silently
renamed.

On the target, independent registry/file/signature evidence finds the Edge
installation under the `WOW6432Node` / x86 location. SCC's CPE log reports
`tst:100=false` and `tst:101=true`, and the source OR/negation criteria make
the benchmark applicable. This is consistent with the target, not a
`--enableAll` applicability override. SCC's `--help` separately documents
`--applicableToAll` as the applicability override.
