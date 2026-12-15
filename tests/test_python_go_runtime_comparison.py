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
