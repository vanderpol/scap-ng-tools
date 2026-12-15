"""Regression tests for the qualification comparison's RI log parsing."""

import importlib.util
import json
from pathlib import Path


SCRIPT = Path(__file__).parents[1] / "scripts" / "compare_python_go_runtime.py"
_spec = importlib.util.spec_from_file_location("compare_python_go_runtime", SCRIPT)
assert _spec and _spec.loader
_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_module)


def test_reads_current_jsonl_scheduler_summary_without_losing_scope(tmp_path):
    log = tmp_path / "scan.jsonl"
    log.write_text(
        json.dumps(
            {
                "code": "collection_summary",
                "counts": {
                    "collections": 393,
                    "items": 4593,
                    "completed": 260,
                    "empty": 133,
                    "incomplete": 0,
                    "unsupported": 0,
                    "failed": 0,
                },
            }
        )
        + "\n"
    )

    assert _module.scan_collection_summary(log) == {
        "collections": 393,
        "items": 4593,
        "completed": 260,
        "empty": 133,
        "incomplete": 0,
        "unsupported": 0,
        "failed": 0,
        "scope": "ri_scheduler_all_collections",
        "available": True,
    }


def test_keeps_legacy_wrapper_summary_compatibility(tmp_path):
    log = tmp_path / "scan.log"
    log.write_text("COLLECTION SUMMARY collections=349 complete=349 incomplete=0\n")

    assert _module.scan_collection_summary(log) == {
        "collections": 349,
        "complete": 349,
        "incomplete": 0,
        "scope": "legacy_wrapper_summary",
        "available": True,
    }


def test_canonical_evidence_ignores_generated_variable_ids_but_keeps_semantics():
    go = {
        "diagnostics": [{
            "id": "go-only-id",
            "code": "variable_dependency_failure",
            "message": "Variable dependency inline:aaaaaaaaaaaaaaaa acquisition failed",
            "resource": "variable=inline:aaaaaaaaaaaaaaaa; source=network-namespace",
        }],
        "evidence_complete": False,
        "expression_execution": {"outcome": "false"},
        "logical_complete": False,
        "objects": [],
        "outcome": "false",
        "population_complete": False,
        "tests": [],
    }
    python = {
        **go,
        "diagnostics": [{
            "id": "python-only-id",
            "code": "variable_dependency_failure",
            "message": "Variable dependency inline:bbbbbbbbbbbbbbbb acquisition failed",
            "resource": "variable=inline:bbbbbbbbbbbbbbbb; source=network-namespace",
        }],
    }
    assert _module.evidence_summary(go) == _module.evidence_summary(python)


def test_canonical_evidence_detects_semantic_outcome_mutation():
    result = {
        "diagnostics": [],
        "evidence_complete": True,
        "expression_execution": {"outcome": "true"},
        "logical_complete": True,
        "objects": [],
        "outcome": "true",
        "population_complete": True,
        "tests": [],
    }
    mutated = {**result, "outcome": "false"}
    assert _module.evidence_summary(result) != _module.evidence_summary(mutated)


def test_canonical_evidence_ignores_selector_indentation_but_not_regex_content():
    base = {
        "diagnostics": [{
            "code": "collection_failed",
            "resource": 'selector: instance={               "greater_than_or_equal": 1             }; pattern={"matches_regex": "a\\\\s+b"}',
        }],
        "evidence_complete": False,
        "expression_execution": {"outcome": "false"},
        "logical_complete": False,
        "objects": [],
        "outcome": "false",
        "population_complete": False,
        "tests": [],
    }
    formatted = {**base, "diagnostics": [{
        "code": "collection_failed",
        "resource": 'selector: instance={ "greater_than_or_equal": 1 }; pattern={ "matches_regex": "a\\\\s+b" }',
    }]}
    changed = {**base, "diagnostics": [{
        "code": "collection_failed",
        "resource": 'selector: instance={ "greater_than_or_equal": 1 }; pattern={ "matches_regex": "a\\\\s+c" }',
    }]}
    assert _module.evidence_summary(base) == _module.evidence_summary(formatted)
    assert _module.evidence_summary(base) != _module.evidence_summary(changed)
