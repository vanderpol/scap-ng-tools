# 63-Definition Self-Assertion rerun

**Diagnostic only:** this is not RI/runtime qualification. It uses an unsigned development override and a temporary local RI patch.

## Pinned result

- Conversion: 144 XML files / 167 Definitions; 146 converted and 21 held; converter `93b3705`.
- Runtime rows: 63 agnostic/Linux/UNIX converted Definitions.
- Actual outcomes: {'executed_true': 38, 'executed_false': 6, 'executed_unknown': 11, 'executed_error': 8}.
- Expected agreement: 39/63. The agnostic slice has 32 exact agreements; its remaining five source lexical holds and one RI float mismatch are separately classified. The 25 platform rows remain non-authoritatively reconciled because required fixtures/host contracts were not staged.

Expected results come from the hash-bound Self-Assertion README/checklist policy; no expected value was passed to RI.

## Interpretation

- The agnostic root-cause audit is the primary P0 result and is linked from each agnostic row.
- Linux/UNIX failures and mismatches are retained as fixture/host/collector holds, not used to excuse the platform-independent defects.
- The temporary RI title-decode patch is tracked as RI issue #439; the remaining float mismatch is RI issue #440.

Full row-level source IDs, titles, hashes, expected/actual outcomes, diagnostics, and dispositions are in the JSON artifact.
