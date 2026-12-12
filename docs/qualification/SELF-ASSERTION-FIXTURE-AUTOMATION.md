# Self-Assertion fixture automation

`scripts/self_assertion_fixtures.py` stages the authoritative support files from
`OVAL-Community/SCAP-Self-Assertion` without changing source XML. It follows the
pinned `README.txt` instructions:

- Linux: `support.zip` is staged as `opt/support/`; `unix_symlink_support.tarz`
is staged under `opt/`, preserving the `/opt/support/...` symlink targets.
- Windows: `support.zip` is staged as `C/support/`, corresponding to extracting
the archive to `C:\`.

The staged tree is isolated and marked with `.scap-ng-self-assertion-fixture`.
The manifest records the source commit, archive SHA-256 values, extracted member
counts, and the fact that no host root was mutated. A platform-specific runner
may install the staged tree only as an explicit, separately authorized setup
step; the converter and this utility do not silently write `/opt` or `C:\`.

## Commands

```bash
python scripts/self_assertion_fixtures.py prepare \
  --source-root /path/to/SCAP_1.4/OVAL_Test_Content \
  --platform linux \
  --output /tmp/scap-ng-self-assertion-fixture-linux

python scripts/self_assertion_fixtures.py prepare \
  --source-root /path/to/SCAP_1.4/OVAL_Test_Content \
  --platform windows \
  --output /tmp/scap-ng-self-assertion-fixture-windows

python scripts/self_assertion_fixtures.py cleanup \
  --manifest /tmp/scap-ng-self-assertion-fixture-linux/fixture-manifest.json
```

The source root must contain the exact pinned `support.zip` and, for Linux,
`unix_symlink_support.tarz`. Expected-result metadata is never placed in the
fixture tree or passed to the RI. Fixture setup/cleanup is infrastructure
preparation, not converter, source-semantic, or runtime qualification.
