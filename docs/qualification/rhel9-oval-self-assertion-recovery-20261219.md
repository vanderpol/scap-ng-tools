# RHEL 9 recovered OVAL/STIG qualification receipt — 2026-12-19

Status: **development qualification complete for the selected RHEL 9 STIG
slice; production release qualification remains held**.

This receipt supersedes the earlier conversion-only note for the selected
RHEL 9 corpus. It records a fresh signed package, a native root-authoritative
RHEL 9.9 run, an independent SCC 5.16 differential, and the one unresolved
collector/evaluation distinction. SCC is comparison evidence, not semantic
authority.

## Exact inputs and artifacts

| Input/artifact | SHA-256 |
|---|---|
| Tools converter | `604078b2a165e93e84f6697068bbdd9e6cbb3359` |
| Canonical schema | `68f030c4ae728604b9969175cfa62171dccc771e`; flat family `04bffe4d5eefd7a2f6b01ae46ee999a0235621913437f7bb045f22bc8433c58a` |
| RI qualification branch | `9706940248e0c049669db1e6a600e51550c964e7` |
| RI binary | `576397a3d976eb4af21bba907c98cf6992862b4ccc09684fe426ee2be9e2f43e` |
| Source RHEL 9 signed ZIP | `dbd705aeed64cbec5ced4594da5a1a9dbd180f719018dd59e07fa2061c897c85` |
| Source XML | `e7e6ac8f0aa159948974b76098ce2d8e2b03ca548113e4fb576cd506906d3020` |
| Signed package tarball | `45297d099d88e36408fa06ddafe34cea503124a688fdaf8aa3854c519a837ecd` |
| Package manifest | `f86889c369dbea29b4bb388384c43133c4ffd37025d5e96d24db33c30d427c79` |
| Package signer certificate | `644ac3043e69efbec5c7b20825f43a600e1fffffe711d2c9f3773e4f4fc0f663` |
| SCC 5.16 CKLB | `ddb938f3195d3bf6d1c4bdcfbf46260874262cec87674dd4b5d5c17d4a726562` |
| RI result archive | `8d81e19e901a4d739aed974799cb1ed325d0dc3d1e6fdd606ae5ab3ef390f256` |
| Differential ledger | `790ecbccedc13f17a60c4db5b6254d5c86e669e5da84871256f2411a772f2424` |

The package contains all 445 selected source Rules and zero omissions. It was
signed with a development qualification certificate and admitted through a
root-owned `/etc/scap-ng-ri/trust-roots` entry on the disposable VM. This is
not a production signing receipt; production signing remains the CAC/content
release gate.

## Native run

Target: RHEL 9.9 (Plow), kernel `5.14.0-741.26.1.el9_9.x86_64`, x86_64.
The scan ran through `sudo` as root with direct-host detection, profile
`i-mission-critical-classified-profile`, local-process security context,
4 workers, queue 8, and a 15-minute timeout. Package signature enforcement
remained enabled; `--allow-unsigned` was not used.

RI summary: **445 Rules** — PASS 151, FAIL 239, ERROR 1, NOT_EVALUATED 26,
NOT_APPLICABLE 28, UNKNOWN 0. Collection reported 635 collections, 634
complete, 1 incomplete, 1 acquisition failure, and 0 unsupported collectors.
The one ERROR is retained and does not contribute to a compliance score.

## SCC differential

SCC and RI both represented all 445 Rules: zero package omissions. There were
444 status agreements:

- PASS/PASS: 151
- FAIL/FAIL: 239
- NOT_APPLICABLE: 28
- NOT_EVALUATED: 26

The only discrepancy is `SV-258174`: SCC reports FAIL/open because its
`postmap` shell test returns 32512 (`command not found`); RI reports ERROR/hold
because the OVAL variable source `postconf alias_maps` cannot be acquired. This
is an intentional evidence-semantics distinction, not silently normalized.
Independent host checks confirmed `postfix`, `postmap`, and `postconf` are not
installed; `postconf` exits 127 with `command not found`. No RI change is
justified without an explicit decision on whether a variable-source acquisition
failure should map to FAIL, and changing that would affect general semantics.

The previously observed symlink case `SV-258233` is now PASS/PASS. RI commit
`970694024` safely follows the final file symlink under OVAL's
`filesystem=all` while refusing implicit directory-symlink traversal.

## Reproduction

```text
# On Linux, from the exact RI and Tools checkouts:
python3 tools/package_canonical_benchmark.py \
  --direct-slice <direct-slice> --output <new-package> \
  --source-zip-sha256 dbd705aeed64cbec5ed4594da5a1a9dbd180f719018dd59e07fa2061c897c85 \
  --source-commit source-archive-q4-2026 \
  --converter-commit 604078b2a165e93e84f6697068bbdd9e6cbb3359 \
  --schema-commit 68f030c4ae728604b9969175cfa62171dccc771e \
  --flat-schema-family-sha256 04bffe4d5eefd7a2f6b01ae46ee999a0235621913437f7bb045f22bc8433c58a \
  --ri-commit 9706940248e0c049669db1e6a600e51550c964e7

sudo ri-benchmark --package <package> --profile i-mission-critical-classified-profile \
  --output-dir <results> --report both --security-context local-process \
  --workers 4 --queue 8 --timeout 900s

python3 tools/compare_scc_ri.py --scc-cklb <SCC.cklb> \
  --ri-ledger <results>/execution-ledger.json --ri-result-dir <results> \
  --out <differential.json>
```

The signed package, private key, VM output and full differential evidence are
retained outside Git under the exact hashes above. No source XML or expected
result was supplied to RI.

## Holds

- Production CAC signing of the installer/content and release publication is
  not proved by this development certificate.
- `SV-258174` remains an explicit SCC FAIL versus RI ERROR semantic hold.
- Status agreement is not proof of item-for-item OVAL equivalence; detailed
  SCC evidence and RI Assessment results remain separately retained.
- Full standalone OVAL Self-Assertion execution and platform-specific Windows,
  Active Directory, and application-environment qualification remain separate
  lanes.
