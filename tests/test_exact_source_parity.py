from __future__ import annotations

import importlib.util
from pathlib import Path


SCRIPT = Path(__file__).parents[1] / "scripts" / "compare_exact_source_runs.py"
spec = importlib.util.spec_from_file_location("compare_exact_source_runs", SCRIPT)
assert spec and spec.loader
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def test_source_check_reference_extraction_is_unique_and_recursive() -> None:
    source = [
        "check",
        [],
        None,
        [
            ["check-content-ref", [["name", "oval:def:1"]], None, []],
            ["check-content-ref", [["name", "oval:def:1"]], None, []],
            ["check-content-ref", [["name", "ocil:question:1"]], None, []],
        ],
    ]
    assert module.source_ref_ids(source) == {"oval:def:1", "ocil:question:1"}


def test_assessment_signature_does_not_erase_references_or_cardinality() -> None:
    base = {
        "id": "assessment-a",
        "tests": {"test-a": {"capability": "x", "object": {"value": "a"},
                              "require": {"item_requirement": {"items_found": "none"}}}},
        "evaluate": {"test": "test-a"},
    }
    changed = {
        **base,
        "id": "assessment-b",
        "tests": {"test-b": {"capability": "x", "object": {"value": "a"},
                              "require": {"item_requirement": {"items_found": "one_or_more"}}}},
        "evaluate": {"test": "test-b"},
    }
    assert module.effective_assessment(base) != module.effective_assessment(changed)


def test_assessment_signature_ignores_only_document_identity_and_refs() -> None:
    base = {
        "id": "assessment-a",
        "tests": {"test-a": {"test_title": "title", "capability": "x",
                              "object": {"value": "a"},
                              "require": {"item_requirement": {"items_found": "none"}}}},
        "evaluate": {"test": "test-a"},
    }
    renamed = {
        **base,
        "id": "assessment-b",
        "tests": {"test-b": {"test_title": "different title", "capability": "x",
                              "object": {"value": "a"},
                              "require": {"item_requirement": {"items_found": "none"}}}},
        "evaluate": {"test": "test-b"},
    }
    assert module.effective_assessment(base) == module.effective_assessment(renamed)
