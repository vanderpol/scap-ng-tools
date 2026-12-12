# Python/Go semantic ledger archive

This directory is the durable archive for the complete same-source Python-versus-Go
ledger used by PR #149. The compressed JSON contains **9,293 Rule rows** and
preserves the original ledger data, dispositions, source identity keys, and
qualification status.

| Artifact | SHA-256 |
|---|---|
| `python-go-ledger-v5.json.gz` | `6e230f23779c5c28d9b7ef2ef5ea2c0ad2ff2f280e82888680ba586767348aba` |
| decompressed JSON (source receipt) | `4fc2ced035aea58b8aa3a8265cb7af67ea6c3b77e8f0bcee350bac58e9d95823` |

The ledger is comparison evidence, not runtime equivalence. Its source corpus,
canonical SCAP-NG 0.4.1 profile, Python implementation, and Go implementation
remain identified inside the JSON. The checked-in archive supersedes the prior
unreliable `/tmp/scapng-python-q4-same-1797030162/python-go-ledger-v5.json`
location for review and reproduction.
