# Windows Server 2025 target SCC receipt — 2026-12-18

## Execution

SCC 5.16 Windows was copied from the pinned local bundle, extracted under
`C:\support\scc_5.16`, and run as Administrator on `EC2AMAZ-RE7IHD5`.
Each newly installed XML passed SCC's XML schema validation and signed-content
admission. Installed target-focused content:

- Microsoft .NET Framework 4.0 V2R8
- Microsoft Edge V2R5
- IIS 10 Server V3R6
- IIS 10 Site V2R14
- Windows Defender Firewall V2R3

The scan used `cscc.exe --enableAll` followed by plain `cscc.exe`. SCC's own
help distinguishes `--enableAll` (enable all installed content) from
`--applicableToAll` (override applicability), so `--enableAll` does **not**
force a benchmark past its CPE applicability tests. The Edge benchmark ran
because Edge is installed on this target; the earlier probe did not establish absence because its path/query logic did
not resolve the x86 installation.

The scan completed and emitted eight XCCDF result files. The result-file
SHA-256 values are:

```
IIS_10-0_Server_STIG       d9348e8293a87025d5bbd8443533b36ac1877dc274422cddd821602d728a9fb5
IIS_10-0_Site_STIG         627ea810a18f6d7123fd66f8402493ad5cc705b36e718e8001335158814765ba
MS_Defender_Antivirus      8aad63aec8c3b1822d9e48236ac7cbbc40aab0ca8e75c0acdd6d7b1f2e961d08
MS_Dot_Net_Framework        2fd1b218497cf742b576acb9861056a26bbeda9c2777bf4f1c3722b71f5edc7a
MS_Edge_STIG                adb5d1eae3242a5527a6f262aaff4e21e54603819359c50cbf4f5e47f75bb19b
MS_Windows_Server_2025      9bbce0257db967c5ae27761a427555d98ba809901e1f1453c188a3e6a1d03c61
Windows_Firewall            187bbe3f718733b77db5fa54e0ad440e1c51f2338f747e0c94070b977d5ea683
Windows_Updates             3c0f5a52be43653cff5ad9c5400bfebe56f8272f6a3f798aebe71d8f59f314a1
```

## XCCDF result counts

| Benchmark | Rule results | Pass | Fail | Not checked | N/A | Informational |
|---|---:|---:|---:|---:|---:|---:|
| .NET Framework | 17 | 12 | 2 | 3 | 0 | 0 |
| Edge | 61 | 0 | 56 | 5 | 0 | 0 |
| IIS 10 Server | 40 | 10 | 9 | 14 | 7 | 0 |
| IIS 10 Site | 44 | 13 | 16 | 11 | 3 | 1 |
| Windows Server 2025 | 291 | 93 | 118 | 27 | 51 | 2 |
| Windows Firewall | 21 | 5 | 15 | 1 | 0 | 0 |

The target-specific facts independently show .NET, Microsoft Edge, and IIS
present, DNS absent, and one started IIS site. The Edge result is therefore a
valid applicable-content comparison, not a forced absent-application result.
The SCC log records the Edge CPE tests (`tst:100` false and `tst:101` true)
and then evaluates the benchmark; its CPE definition is an OR of the negated
“none_exist” tests, matching the installed Edge result.

Notable SCC results for source holds:

- Server 2025 `SV-278087`: not applicable (standalone/non-domain target); this
  does not exercise the `none satisfy` conversion.
- Server 2025 `SV-278131` and `SV-289259`: informational, consistent with the
  source-authored unknown/manual Tests.
- Server 2025 `SV-278143`: pass in SCC despite the Go converter's deprecated
  `wmi_object` hold; this is a collector/content comparison point, not proof
  that the deprecated construct should be admitted.
- IIS Site `SV-218741`, `SV-218742`, `SV-218752`, and `SV-278953`: SCC reports
  fail; source validation and native representability holds remain, so these
  results require independent appcmd/registry proof before any RI change.
- IIS Site `SV-283673`: informational, matching its source `unknown_test`.
- The four .NET deprecated-WMI held Rules were reported pass by SCC; this does
  not remove their accepted content-update disposition.

Independent Edge proof collected over SSH as Administrator on
`EC2AMAZ-RE7IHD5` (Windows Server 2025 build 26100):

- `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe` exists,
  version `159.0.4402.55`, SHA-256
  `16A60FD58DC3AF1437ACD28130F0B14E5BDEFFB270AB2BEBF2BE5B40CDF7FF43`, and
  `Get-AuthenticodeSignature` reports `Valid` for Microsoft Corporation.
- The 32-bit-view uninstall key
  `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`
  contains `Microsoft Edge`, and the Edge Update client records the same
  version and installation location.
- `Get-Command msedge.exe` returned no result only because that x86 install
  directory is not on the Administrator PowerShell PATH; it was not an
  absence test.

The signed SCC datastream copied for source inspection has SHA-256
`6bcbc2fc88ec89698a7a3a173797e981b7ea46a2d44da7d82c94e86a822d5ebe`.
The raw SCC session is retained on the target under
`C:\Users\Administrator\SCC\Sessions\2026-12-18_132222`; the local copied
XCCDF files and `scc-all-target.log` are the receipt inputs. SCC is an
independent comparator, not an authority: no RI semantic or collector change
is made from these statuses alone.
