#!/usr/bin/env python3
"""Build a source-identity keyed Python-versus-Go semantic difference ledger.

The tool compares frozen conversion receipts; it does not run either
converter, normalize their outputs, or infer parity from counts.  A row is
keyed by source archive SHA, Benchmark ID, Rule ID and source AST/XML hash,
then records every observed status, identity, operand/provenance and native
hash difference.  Missing rows are differences, not implicit equality.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import zipfile
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path


def _record_key(source_sha, row):
    return (
        source_sha,
        row.get("source_benchmark_id", row.get("benchmark_id", "")),
        row.get("source_rule_id", row.get("rule_id", "")),
    )


def _legacy_source_benchmark_index(root: Path):
    index = {}
    # Legacy source-trace receipts predate a canonical Benchmark-ID field.
    # Recover it only from the exact archived source bytes, never from names.
    for zip_path in sorted(root.parent.rglob("*.zip")):
        try:
            raw = zip_path.read_bytes()
            source_sha = hashlib.sha256(raw).hexdigest()
            with zipfile.ZipFile(zip_path) as archive:
                for member in archive.namelist():
                    if not member.lower().endswith(".xml"):
                        continue
                    root_node = ET.fromstring(archive.read(member))
                    for node in root_node.iter():
                        if node.tag.rsplit("}", 1)[-1] == "Benchmark" and node.attrib.get("id"):
                            index[source_sha] = node.attrib["id"]
                            raise StopIteration
        except StopIteration:
            continue
        except Exception:
            continue
    return index


def _legacy_source_traces(root: Path, implementation: str):
    records = {}
    errors = []
    benchmark_index = _legacy_source_benchmark_index(root)
    for trace_path in sorted(root.rglob("source-trace.json")):
        try:
            trace = json.loads(trace_path.read_text())
        except Exception as exc:
            errors.append(f"{trace_path}: {exc}")
            continue
        source_sha = trace.get("source_zip_sha256", "")
        benchmark_id = trace.get("source_benchmark_id", "") or benchmark_index.get(source_sha, "")
        if not benchmark_id:
            errors.append(f"{trace_path}: legacy source-trace has no canonical Benchmark ID in source bytes")
        for row in trace.get("rules", []):
            rule_id = row.get("source_rule", "")
            key = (source_sha, benchmark_id, rule_id)
            records[key] = {
                "implementation": implementation, "source_path": str(trace_path),
                "source_sha256": source_sha, "source_benchmark_id": benchmark_id,
                "source_rule_id": rule_id, "source_rule_identity_hash": row.get("source_rule_sha256", ""),
                "status": "converted" if row.get("native_rule") and row.get("assessment") else "held",
                "reason": row.get("reason", row.get("status", "")), "hold_class": "",
                "native_id": row.get("native_rule"), "assessment_id": row.get("assessment"),
                "native_sha256": "", "source_check_ids": [], "source_definition_ids": [row.get("definition", "")] if row.get("definition") else [],
                "source_test_ids": [], "source_object_ids": [], "source_state_ids": [], "source_variable_ids": [],
                "receipt": str(trace_path),
            }
    return records, errors


def read_records(root: Path, implementation: str):
    records = {}
    errors = []
    for inventory_path in sorted(root.glob("package-*/source-inventory.json")):
        try:
            inventory = json.loads(inventory_path.read_text())
        except Exception as exc:
            errors.append(f"{inventory_path}: {exc}")
            continue
        source_sha = inventory.get("source_sha256", "")
        if not source_sha:
            errors.append(f"{inventory_path}: missing source_sha256")
        for row in inventory.get("records", []):
            key = _record_key(source_sha, row)
            if key in records:
                errors.append(f"{inventory_path}: duplicate source key {key}")
            records[key] = {
                "implementation": implementation,
                "source_path": inventory.get("source_path", ""),
                "source_sha256": source_sha,
                "source_benchmark_id": key[1],
                "source_rule_id": key[2],
                "source_rule_identity_hash": row.get("source_rule_ast_sha256", row.get("source_rule_xml_sha256", row.get("source_hash", ""))),
                "status": row.get("status", ""),
                "reason": row.get("reason", ""),
                "hold_class": row.get("hold_class", ""),
                "native_id": row.get("native_id"),
                "assessment_id": row.get("assessment_id"),
                "native_sha256": row.get("native_sha256", row.get("native_hash", "")),
                "source_check_ids": sorted(row.get("source_check_ids", [])),
                "source_definition_ids": sorted(row.get("source_definition_ids", [])),
                "source_test_ids": sorted(row.get("source_test_ids", [])),
                "source_object_ids": sorted(row.get("source_object_ids", [])),
                "source_state_ids": sorted(row.get("source_state_ids", [])),
                "source_variable_ids": sorted(row.get("source_variable_ids", [])),
                "receipt": str(inventory_path),
            }
    legacy, legacy_errors = _legacy_source_traces(root, implementation)
    for key, value in legacy.items():
        if key not in records:
            records[key] = value
    return records, errors + legacy_errors


def differences(py, go):
    fields = ("source_rule_identity_hash", "status", "hold_class", "native_id", "assessment_id", "native_sha256",
              "source_check_ids", "source_definition_ids", "source_test_ids", "source_object_ids",
              "source_state_ids", "source_variable_ids")
    if py is None:
        return ["missing_python_record"]
    if go is None:
        return ["missing_go_record"]
    return [f for f in fields if py.get(f) != go.get(f)]


def build(python_root: Path, go_root: Path):
    py, py_errors = read_records(python_root, "python")
    go, go_errors = read_records(go_root, "go")
    rows = []
    counts = Counter()
    for key in sorted(set(py) | set(go)):
        diff = differences(py.get(key), go.get(key))
        disposition = "equal" if not diff else "+".join(diff)
        counts[disposition] += 1
        row = {
            "source_archive_sha256": key[0], "source_benchmark_id": key[1],
            "source_rule_id": key[2], "source_rule_identity_hash": {"python": (py.get(key) or {}).get("source_rule_identity_hash", ""), "go": (go.get(key) or {}).get("source_rule_identity_hash", "")},
            "disposition": disposition, "differences": diff,
            "python": py.get(key), "go": go.get(key),
        }
        rows.append(row)
    return rows, counts, py_errors + go_errors


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--python-output", required=True, type=Path)
    parser.add_argument("--go-output", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    rows, counts, errors = build(args.python_output, args.go_output)
    digest = hashlib.sha256(json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    report = {
        "format": "scap-ng-tools/python-go-semantic-difference-ledger/1",
        "python_output": str(args.python_output), "go_output": str(args.go_output),
        "source_identity_key": ["source_archive_sha256", "source_benchmark_id", "source_rule_id"],
        "source_hash_comparison": "source_rule_identity_hash is compared as a semantic/provenance field; Python and Go AST hash algorithms may differ and remain visible",
        "rows": rows, "row_count": len(rows), "dispositions": dict(sorted(counts.items())),
        "errors": errors, "ledger_sha256": digest,
        "qualification": "difference ledger only; no semantic equivalence, runtime or release qualification",
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"row_count": len(rows), "dispositions": report["dispositions"], "errors": len(errors), "ledger_sha256": digest}, sort_keys=True))


if __name__ == "__main__":
    main()
