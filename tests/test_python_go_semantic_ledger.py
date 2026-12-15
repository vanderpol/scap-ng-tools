import importlib.util
import json
from pathlib import Path

spec = importlib.util.spec_from_file_location("ledger", Path(__file__).parents[1] / "scripts" / "build_python_go_semantic_ledger.py")
ledger = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ledger)


def write(root, sha, row):
    package = root / "package-001"
    package.mkdir(parents=True)
    (package / "source-inventory.json").write_text(json.dumps({"source_sha256": sha, "source_path": "x.zip", "records": [row]}))


def test_ledger_uses_source_identity_and_reports_semantic_difference(tmp_path):
    py, go = tmp_path / "py", tmp_path / "go"
    row = {"source_benchmark_id": "bench", "source_rule_id": "rule", "source_rule_ast_sha256": "ast", "status": "converted", "native_id": "r1", "source_test_ids": ["t1"]}
    write(py, "archive", row)
    changed = dict(row, status="held", native_id=None)
    write(go, "archive", changed)
    rows, counts, errors, triage = ledger.build(py, go)
    assert not errors
    assert rows[0]["disposition"] == "status_class+native_presence"
    assert rows[0]["triage_disposition"] == "go_hold_needs_root_cause"
    assert counts["status_class+native_presence"] == 1
    assert triage["go_hold_needs_root_cause"] == 1


def test_ledger_does_not_hide_missing_source_rule(tmp_path):
    py, go = tmp_path / "py", tmp_path / "go"
    write(py, "archive", {"source_benchmark_id": "bench", "source_rule_id": "rule", "source_rule_ast_sha256": "ast"})
    go.mkdir()
    rows, counts, _, _ = ledger.build(py, go)
    assert rows[0]["disposition"] == "missing_go_record"
    assert counts["missing_go_record"] == 1


def test_legacy_trace_status_and_closure_are_normalized(tmp_path):
    root = tmp_path / "py"
    package = root / "package-001"
    package.mkdir(parents=True)
    trace = {
        "source_zip_sha256": "archive",
        "source_benchmark_id": "bench",
        "rules": [{
            "source_rule": "rule", "source_rule_sha256": "python-hash",
            "native_rule": "native-rule", "assessment": "native-assessment",
            "conversion_status": "CONVERTED_UNVERIFIED",
            "definition": "oval:vendor:def:1",
            "dependencies": {
                "oval:vendor:tst:1": {"kind": "test"},
                "oval:vendor:obj:1": {"kind": "object"},
                "oval:vendor:ste:1": {"kind": "state"},
            },
            "source_checks": [{"source": ["oval:vendor:def:1"]}],
        }],
    }
    (package / "source-trace.json").write_text(json.dumps(trace))
    records, errors = ledger.read_records(root, "python")
    assert not errors
    record = next(iter(records.values()))
    assert ledger._status_class(record) == "converted_with_hold"
    assert record["source_test_ids"] == ["oval:vendor:tst:1"]
    assert record["source_check_ids"] == ["oval:vendor:def:1"]
