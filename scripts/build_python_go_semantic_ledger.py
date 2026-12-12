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


def _collect_source_ids(value):
    """Collect explicit OVAL/OCIL identifiers from a historical trace AST."""
    found = set()
    if isinstance(value, str) and (value.startswith("oval:") or value.startswith("ocil:")):
        found.add(value)
    elif isinstance(value, dict):
        for item in value.values():
            found.update(_collect_source_ids(item))
    elif isinstance(value, (list, tuple)):
        for item in value:
            found.update(_collect_source_ids(item))
    return found


def _dependency_ids(dependencies):
    """Partition historical trace closure identifiers without guessing IDs."""
    out = {"definition": set(), "test": set(), "object": set(), "state": set(), "variable": set()}
    for ident, value in (dependencies or {}).items():
        kind = str(value.get("kind", "")) if isinstance(value, dict) else ""
        if kind not in out:
            for candidate, token in (("definition", "def"), ("test", "tst"), ("object", "obj"), ("state", "ste"), ("variable", "var")):
                if f":{token}:" in ident:
                    kind = candidate
                    break
        if kind in out and ident:
            out[kind].add(ident)
    return {key: sorted(value) for key, value in out.items()}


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
    trace_paths = sorted(root.rglob("source-trace.json"))
    # Current traces carry the canonical Benchmark ID.  Do not scan every ZIP
    # below /tmp just to support an older trace format; that turns a ledger
    # read into an unbounded XML workload.
    benchmark_index = {}
    for trace_path in trace_paths:
        try:
            trace = json.loads(trace_path.read_text())
        except Exception as exc:
            errors.append(f"{trace_path}: {exc}")
            continue
        source_sha = trace.get("source_zip_sha256", "")
        benchmark_id = trace.get("source_benchmark_id", "")
        if not benchmark_id:
            if not benchmark_index:
                benchmark_index = _legacy_source_benchmark_index(root)
            benchmark_id = benchmark_index.get(source_sha, "")
        if not benchmark_id:
            errors.append(f"{trace_path}: legacy source-trace has no canonical Benchmark ID in source bytes")
        for row in trace.get("rules", []):
            rule_id = row.get("source_rule", "")
            if not rule_id:
                continue
            key = (source_sha, benchmark_id, rule_id)
            closure = _dependency_ids(row.get("dependencies", {}))
            checks = _collect_source_ids(row.get("source_checks", []))
            checks.update(_collect_source_ids(row.get("manual_provenance", {})))
            assessment_id = row.get("assessment")
            native_hash = ""
            if assessment_id:
                for candidate in trace_path.parent.rglob(f"{assessment_id}.json"):
                    native_hash = hashlib.sha256(candidate.read_bytes()).hexdigest()
                    break
            conversion_status = row.get("conversion_status", "")
            status = conversion_status or ("converted" if row.get("native_rule") and assessment_id else "held")
            manual = row.get("manual_provenance", {})
            reason = row.get("reason", conversion_status)
            records[key] = {
                "implementation": implementation, "source_path": str(trace_path),
                "source_sha256": source_sha, "source_benchmark_id": benchmark_id,
                "source_rule_id": rule_id, "source_rule_identity_hash": row.get("source_rule_sha256", ""),
                "status": status, "reason": reason, "hold_class": "manual-only" if "MANUAL" in status.upper() else "",
                "native_id": row.get("native_rule"), "assessment_id": assessment_id,
                "native_sha256": native_hash, "source_check_ids": sorted(checks),
                "source_definition_ids": sorted(set(([row.get("definition", "")] if row.get("definition") else []) + closure["definition"])),
                "source_test_ids": closure["test"], "source_object_ids": closure["object"],
                "source_state_ids": closure["state"], "source_variable_ids": closure["variable"],
                "source_selection_policy": row.get("source_selection_policy", ""),
                "manual_projection": manual.get("projection", "") if isinstance(manual, dict) else "",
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
    # A historical full-package run may fail before producing source-trace.json.
    # Keep that failure visible in the ledger instead of turning it into an
    # unexplained missing row.
    for run_path in sorted(root.glob("package-*.run.json")):
        try:
            run = json.loads(run_path.read_text())
        except Exception as exc:
            legacy_errors.append(f"{run_path}: {exc}")
            continue
        if run.get("status") != "converted":
            legacy_errors.append(f"{run_path}: historical runner {run.get('status', 'unknown')}: {run.get('stderr', '').strip()}")
    return records, errors + legacy_errors


def _status_class(record):
    if record is None:
        return ""
    status = str(record.get("status", "")).lower()
    assessment = str(record.get("assessment_id", "")).lower()
    if "manual" in status or "manual" in assessment or record.get("manual_projection"):
        return "manual"
    if status in {"held", "blocked", "unsupported"} or "held" in status or "blocked" in status:
        return "held"
    if "unverified" in status or "with_hold" in status:
        return "converted_with_hold"
    if "converted" in status:
        return "converted"
    return status


def _semantic_projection(record):
    if record is None:
        return None
    return {
        "status_class": _status_class(record),
        "native_presence": {"rule": bool(record.get("native_id")), "assessment": bool(record.get("assessment_id"))},
        "source_check_ids": record.get("source_check_ids", []),
        "source_definition_ids": record.get("source_definition_ids", []),
        "source_test_ids": record.get("source_test_ids", []),
        "source_object_ids": record.get("source_object_ids", []),
        "source_state_ids": record.get("source_state_ids", []),
        "source_variable_ids": record.get("source_variable_ids", []),
    }


def differences(py, go):
    if py is None:
        return ["missing_python_record"]
    if go is None:
        return ["missing_go_record"]
    left, right = _semantic_projection(py), _semantic_projection(go)
    return [field for field in left if left.get(field) != right.get(field)]


def observed_differences(py, go):
    """Raw receipt differences retained for audit, not semantic parity."""
    fields = ("source_rule_identity_hash", "status", "hold_class", "native_id", "assessment_id", "native_sha256",
              "source_check_ids", "source_definition_ids", "source_test_ids", "source_object_ids",
              "source_state_ids", "source_variable_ids")
    if py is None:
        return ["missing_python_record"]
    if go is None:
        return ["missing_go_record"]
    return [f for f in fields if py.get(f) != go.get(f)]


def triage_disposition(py, go, semantic_differences):
    """Classify a ledger difference without calling either implementation equal."""
    if py is None:
        path = str((go or {}).get("source_path", "")).lower()
        return "consolidated_duplicate_not_admitted" if "consolidated" in path else "python_automated_subset_omission"
    if go is None:
        return "go_source_record_missing"
    if not semantic_differences:
        return "equal_semantic_projection"
    if any(field.startswith("source_") for field in semantic_differences):
        return "source_closure_or_check_provenance_difference"
    go_status = _status_class(go)
    py_status = _status_class(py)
    reason = str(go.get("reason", "")).lower()
    if go_status == "held":
        if any(token in reason for token in ("compatibility", "guard", "cardinality", "state reference", "object reference", "unresolved")):
            return "legitimate_go_profile_or_cardinality_hold"
        if any(token in reason for token in ("deprecated", "sqlext", "source-invalid", "source invalid", "unsupported", "duplicated", "absent from the pinned mapping")):
            return "source_or_owner_disposition_hold"
        return "go_hold_needs_root_cause"
    if py_status == "converted" and go_status == "converted_with_hold":
        return "go_qualification_hold_only"
    if py_status != go_status:
        return "conversion_status_difference"
    if "native_presence" in semantic_differences:
        return "native_presence_difference"
    return "unclassified_semantic_difference"

def build(python_root: Path, go_root: Path):
    py, py_errors = read_records(python_root, "python")
    go, go_errors = read_records(go_root, "go")
    rows = []
    counts = Counter()
    triage_counts = Counter()
    for key in sorted(set(py) | set(go)):
        diff = differences(py.get(key), go.get(key))
        raw_diff = observed_differences(py.get(key), go.get(key))
        disposition = "equal" if not diff else "+".join(diff)
        triage = triage_disposition(py.get(key), go.get(key), diff)
        counts[disposition] += 1
        triage_counts[triage] += 1
        row = {
            "source_archive_sha256": key[0], "source_benchmark_id": key[1],
            "source_rule_id": key[2], "source_rule_identity_hash": {"python": (py.get(key) or {}).get("source_rule_identity_hash", ""), "go": (go.get(key) or {}).get("source_rule_identity_hash", "")},
            "identity_hash_comparison": "not_comparable_different_receipt_algorithms",
            "disposition": disposition, "differences": diff, "triage_disposition": triage,
            "observed_receipt_differences": raw_diff,
            "python_semantic": _semantic_projection(py.get(key)), "go_semantic": _semantic_projection(go.get(key)),
            "python": py.get(key), "go": go.get(key),
        }
        rows.append(row)
    return rows, counts, py_errors + go_errors, triage_counts


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--python-output", required=True, type=Path)
    parser.add_argument("--go-output", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    rows, counts, errors, triage_counts = build(args.python_output, args.go_output)
    digest = hashlib.sha256(json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    report = {
        "format": "scap-ng-tools/python-go-semantic-difference-ledger/2",
        "python_output": str(args.python_output), "go_output": str(args.go_output),
        "source_identity_key": ["source_archive_sha256", "source_benchmark_id", "source_rule_id"],
        "source_hash_comparison": "source_rule_identity_hash values remain visible but are not used as semantic equality because Python and Go receipt hash algorithms differ",
        "rows": rows, "row_count": len(rows), "dispositions": dict(sorted(counts.items())),
        "triage_dispositions": dict(sorted(triage_counts.items())),
        "errors": errors, "error_count": len(errors), "ledger_sha256": digest,
        "qualification": "difference ledger only; no semantic equivalence, runtime or release qualification",
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"row_count": len(rows), "dispositions": report["dispositions"], "triage_dispositions": report["triage_dispositions"], "errors": len(errors), "ledger_sha256": digest}, sort_keys=True))


if __name__ == "__main__":
    main()
