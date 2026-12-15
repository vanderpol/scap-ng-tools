# Full corpus refresh

The final matched refresh covered all 66 packages and 9,293 Rules with the
pinned schema and OVAL defaults. It emitted 24,441 native documents and held
712 Rules. The refreshed v7 Python/Go ledger is archived under
`ledger/python-go-ledger-v7.json.gz`.

Compared with the matched historical run, 460 Rules recovered through generic
same-Definition check deduplication and multiple-State lowering. No Rule was
newly held. This is not semantic or runtime equivalence proof.
