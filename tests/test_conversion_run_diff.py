from __future__ import annotations

import importlib.util
import json
from pathlib import Path


SCRIPT = Path(__file__).parents[1] / "scripts" / "compare_conversion_runs.py"
_spec = importlib.util.spec_from_file_location("compare_conversion_runs", SCRIPT)
assert _spec and _spec.loader
_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mod)


def _write_run(root: Path, package: str, benchmark: str, rule_id: str, *, suffix: str) -> None:
    package_dir = root / package
    native = package_dir / "native"
    native.mkdir(parents=True)
    native_id = f"rule-{rule_id}-{suffix}"
    assessment_id = f"assessment-{rule_id}-{suffix}"
    record = {
        "source_rule_id": rule_id,
        "source_rule_ast_sha256": "ast-" + suffix,
        "source_benchmark_id": benchmark,
        "status": "converted_with_hold",
        "native_id": native_id,
        "assessment_id": assessment_id,
        "reason": "reason-" + suffix,
    }
    (package_dir / "source-inventory.json").write_text(json.dumps({"records": [record]}))
    (native / f"{native_id}.json").write_text(json.dumps({"rule": {"id": native_id, "assessment_choices": {"source": {"assessment": assessment_id}}}}))
    (native / f"{native_id}.yaml").write_text("rule: {}\n")
    (native / f"{assessment_id}.json").write_text(json.dumps({"assessment": {"id": assessment_id, "procedure": suffix}}))
    (native / f"{assessment_id}.yaml").write_text("assessment: {}\n")


def _root(tmp_path: Path, package: str, benchmark: str, rule_id: str, suffix: str) -> Path:
    root = tmp_path / suffix
    root.mkdir()
    _write_run(root, package, benchmark, rule_id, suffix=suffix)
    (root / "run.json").write_text(json.dumps({"results": [{"source_sha256": "source-" + suffix}]}))
    return root


def test_duplicate_rule_ids_are_kept_as_package_benchmark_identities(tmp_path: Path) -> None:
    before = tmp_path / "before"
    after = tmp_path / "after"
    before.mkdir()
    after.mkdir()
    _write_run(before, "package-001", "benchmark-linux", "shared-rule", suffix="same")
    _write_run(before, "package-002", "benchmark-windows", "shared-rule", suffix="same")
    _write_run(after, "package-001", "benchmark-linux", "shared-rule", suffix="same")
    _write_run(after, "package-002", "benchmark-windows", "shared-rule", suffix="changed")
    for root in (before, after):
        (root / "run.json").write_text(json.dumps({"results": [{"source_sha256": "source"}, {"source_sha256": "source"}]}))
    result = _mod.compare(before, after)
    assert len(result["rules"]) == 1
    assert result["rules"][0]["source_benchmark_id"] == "benchmark-windows"


def test_assessment_choice_files_are_attributed_to_the_rule(tmp_path: Path) -> None:
    before = _root(tmp_path, "package-001", "benchmark", "rule", "before")
    after = _root(tmp_path, "package-001", "benchmark", "rule", "after")
    result = _mod.compare(before, after)
    assert result["changed_document_count"] == 8
    assert all(change["source_rule_id"] == "rule" for row in result["rules"] for change in row["document_changes"])
