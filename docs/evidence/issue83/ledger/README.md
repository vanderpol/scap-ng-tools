# Python/Go semantic ledger archive

This directory contains durable, source-identity-keyed Python-versus-Go
comparison ledgers for PR #149. The latest frozen-corpus refresh is v7.

| Artifact | Rows | SHA-256 |
|---|---:|---|
| `python-go-ledger-v7.json.gz` | 9,293 | `474cde6887ac3db24e5977897d2bf14368bd900a0bfa6b44f0fe1d8c1e7c671d` |
| `python-go-ledger-v6.json.gz` | 9,293 | `1f56ac95372563d6d79ad988107fecb21289e083cb56c9b8f43134b48cac6b1b` |
| `python-go-ledger-v5.json.gz` | 9,293 | `6e230f23779c5c28d9b7ef2ef5ea2c0ad2ff2f280e82888680ba586767348aba` |

The v7 refresh uses the same 66 source packages, canonical SCAP-NG 0.4.1
profile, and pinned OVAL schema defaults. It reports 4,028 equal semantic
projections, 3,706 Go qualification-only status rows, 356 explicit
profile/cardinality holds, 712 Python automated-subset omissions, 433 source
closure/provenance differences, 36 consolidated duplicate omissions, and 22
source/owner disposition holds.

These are comparison artifacts, not runtime equivalence or release evidence.
The current full-corpus receipt and matched before/after explanation are in
`../full-corpus-refresh-20261213.json` and
`../oracle-regression-full-corpus-20261213.json`.
