"""Canonical 2d983fc editor-pack schema snapshot.

The editor exporter and converter share the exact current canonical 0.4.1
schema family; this adapter keeps the editor pin explicit and fail-closed.
"""
from .schema_snapshot_v041 import Pinned041SchemaSnapshot


class Pinned041EditorSchemaSnapshot(Pinned041SchemaSnapshot):
    canonical_commit = "68f030c4ae728604b9969175cfa62171dccc771e"
    flat_schema_sha256 = "04bffe4d5eefd7a2f6b01ae46ee999a0235621913437f7bb045f22bc8433c58a"
    assessment_execution_family_sha256 = "c1da5406d31da69f925a621a7d9c323951a7a1367fccc73a4a22fd14a61c0406"
    assessment_closure_sha256 = "c1da5406d31da69f925a621a7d9c323951a7a1367fccc73a4a22fd14a61c0406"
    resource_count = 147
    root_schema_count = 36
    supported_count = 101
    version = "0.4.1"
    prefix = "https://scap-ng.dev/schema/v0.4.1/"
