# Python Windows selector failure baseline

The full Python suite is not green: **552 tests, 13 skipped, 1 error**. The exact error is:

`test_filesystem_selector_compatibility.FilesystemSelectorCompatibilityTests.test_windows_pattern_path_recursion_guard_uses_canonical_selector_map`

At `tests/test_filesystem_selector_compatibility.py:147`, the assertion raises `KeyError: 'acquisition'` while reading `native['acquisition']['filesystem']`.

The same failure reproduces at the frozen PR baseline `164c53bab3061828ced97972e2f5c8d209147222` and current PR head `17d1bd549f7b3886c937e908905b35759ab97dce`, using the exact command and pinned schema/OVAL roots recorded in the JSON receipt. It is therefore pre-existing for this checkpoint, not introduced by the Go converter fixes.
