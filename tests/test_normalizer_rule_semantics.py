"""Adversarial unit coverage for the independent normalizer audit helpers."""
from __future__ import annotations

import importlib.util
from pathlib import Path


_SPEC = importlib.util.spec_from_file_location(
    "audit_normalizer_rule_semantics",
    Path(__file__).parents[1] / "scripts/audit_normalizer_rule_semantics.py",
)
_AUDIT = importlib.util.module_from_spec(_SPEC)
assert _SPEC.loader is not None
_SPEC.loader.exec_module(_AUDIT)


def test_reference_rewrite_only_rewrites_assessment_reference_values():
    value = {
        "assessment": "old",
        "assessment_title": "old",
        "nested": [{"assessment": "old"}],
    }
    got = _AUDIT.replace_refs(value, {"old": "new"})
    assert got == {
        "assessment": "new",
        "assessment_title": "old",
        "nested": [{"assessment": "new"}],
    }


def test_fingerprint_excludes_identity_metadata_but_retains_semantics():
    left = {
        "id": "a",
        "version": 1,
        "assessment_title": "one",
        "objects": {"o": {"source_id": "x", "value": 1}},
    }
    right = {
        "id": "b",
        "version": 7,
        "assessment_title": "two",
        "objects": {"o": {"source_id": "y", "value": 1}},
    }
    assert _AUDIT.digest(left) == _AUDIT.digest(right)
    right["objects"]["o"]["value"] = "1"
    assert _AUDIT.digest(left) != _AUDIT.digest(right)
