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
    rows, counts, errors = ledger.build(py, go)
    assert not errors
    assert rows[0]["disposition"] == "status+native_id"
    assert counts["status+native_id"] == 1


def test_ledger_does_not_hide_missing_source_rule(tmp_path):
    py, go = tmp_path / "py", tmp_path / "go"
    write(py, "archive", {"source_benchmark_id": "bench", "source_rule_id": "rule", "source_rule_ast_sha256": "ast"})
    go.mkdir()
    rows, counts, _ = ledger.build(py, go)
    assert rows[0]["disposition"] == "missing_go_record"
    assert counts["missing_go_record"] == 1
