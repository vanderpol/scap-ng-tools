"""Canonical 2d983fc editor-pack schema snapshot.

The editor exporter and converter share the exact current canonical 0.4.1
schema family; this adapter keeps the editor pin explicit and fail-closed.
"""
from .schema_snapshot_v041 import Pinned041SchemaSnapshot


class Pinned041EditorSchemaSnapshot(Pinned041SchemaSnapshot):
    canonical_commit = "1825b63b8c93002429239cf33b831acb02c1ca96"
    flat_schema_sha256 = "743e3fb9266d5aa18a5426b24e2e9b3b0b8230e941626b75d6ec3853a01b1802"
    assessment_execution_family_sha256 = "56d6e0ace6032a505bdcf61f9140436a1f480d696f7441237c2864ada4ade7d6"
    assessment_closure_sha256 = "56d6e0ace6032a505bdcf61f9140436a1f480d696f7441237c2864ada4ade7d6"
    resource_count = 147
    root_schema_count = 36
    supported_count = 101
    version = "0.4.1"
    prefix = "https://scap-ng.dev/schema/v0.4.1/"
