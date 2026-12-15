#!/usr/bin/env python3
"""Build a source-linked hold matrix from schema-first Go converter output.

This is an audit/reporting utility, not conversion logic. It joins each held
Rule to the source closure IDs emitted by the converter and to schema-owned
capability mapping candidates. It never turns a candidate into support and
never changes converter output.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
from typing import Any


def load_mappings(schema_root: Path) -> dict[str, list[str]]:
    result: dict[str, list[str]] = defaultdict(list)
    root = schema_root / "capability-mappings" / "supported"
    for path in sorted(root.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        source = data.get("source", {})
        test = source.get("test")
        if test:
            result[test].append(data.get("capability", path.stem))
    return {key: sorted(set(value)) for key, value in result.items()}


def walk(node: dict[str, Any] | None):
    if not isinstance(node, dict):
        return
    yield node
    for child in node.get("children") or []:
        yield from walk(child)


def source_names(sidecar: dict[str, Any], ids: list[str]) -> dict[str, list[str]]:
    by_id: dict[str, set[str]] = defaultdict(set)
    for entity in sidecar.get("source_entities") or []:
        identifier = entity.get("id")
        name = entity.get("xml_name")
        if identifier and name:
            by_id[identifier].add(name)
    # SourceEntity is the compact cross-component index. Include the full AST
    # where available so a future parser can expose names not present in rows.
    for node in walk(sidecar.get("source_tree")):
        attrs = {a.get("name"): a.get("value") for a in node.get("attributes") or []}
        identifier = attrs.get("id")
        if identifier and node.get("name"):
            by_id[identifier].add(node["name"])
    return {identifier: sorted(by_id.get(identifier, [])) for identifier in ids}


def build(input_root: Path, schema_root: Path) -> dict[str, Any]:
    mappings = load_mappings(schema_root)
    rows: list[dict[str, Any]] = []
    for inventory_path in sorted(input_root.glob("package-*/source-inventory.json")):
        package = inventory_path.parent.name
        inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
        sidecars = sorted((inventory_path.parent / "compatibility" / "xccdf-1.2").glob("metadata-*.json"))
        if not sidecars:
            continue
        sidecar = json.loads(sidecars[0].read_text(encoding="utf-8"))
        benchmark = sidecar.get("benchmark", {})
        rules = {rule.get("id"): rule for rule in benchmark.get("rules") or []}
        for record in inventory.get("records") or []:
            if record.get("status") != "held":
                continue
            test_ids = record.get("source_test_ids") or []
            object_ids = record.get("source_object_ids") or []
            state_ids = record.get("source_state_ids") or []
            variable_ids = record.get("source_variable_ids") or []
            names = source_names(sidecar, test_ids + object_ids + state_ids + variable_ids)
            test_names = sorted({name for identifier in test_ids for name in names.get(identifier, [])})
            candidates = sorted({capability for name in test_names for capability in mappings.get(name, [])})
            rule = rules.get(record.get("source_rule_id"), {})
            rows.append({
                "package": package,
                "source_path": inventory.get("source_path"),
                "source_sha256": inventory.get("source_sha256"),
                "source_benchmark_id": record.get("source_benchmark_id"),
                "source_rule_id": record.get("source_rule_id"),
                "hold_class": record.get("hold_class", "unclassified-hold"),
                "reason": record.get("reason", ""),
                "source_check_ids": record.get("source_check_ids", []),
                "source_definition_ids": record.get("source_definition_ids", []),
                "source_test_ids": test_ids,
                "source_test_names": test_names,
                "source_object_ids": object_ids,
                "source_state_ids": state_ids,
                "source_variable_ids": variable_ids,
                "mapping_candidates": candidates,
                "rule_source_sha256": rule.get("source_tree_sha256"),
            })
    rows.sort(key=lambda row: (row["source_benchmark_id"] or "", row["source_rule_id"] or ""))
    by_class = Counter(row["hold_class"] for row in rows)
    by_reason = Counter(row["reason"] for row in rows)
    by_test = Counter(name for row in rows for name in row["source_test_names"])
    detail_keys = (
        "source_benchmark_id", "source_rule_id", "hold_class", "reason",
        "source_check_ids", "source_definition_ids", "source_test_ids",
        "source_test_names", "source_object_ids", "source_state_ids",
        "source_variable_ids", "mapping_candidates",
    )
    compact_rows = [{key: row.get(key) for key in detail_keys} for row in rows]
    return {
        "format": "scap-ng-tools/schema-first-go-converter/hold-matrix/1",
        "input_root": str(input_root),
        "schema_root": str(schema_root),
        "mapping_capabilities": len(mappings),
        "records": len(rows),
        "summary": {
            "by_hold_class": dict(sorted(by_class.items())),
            "by_reason": dict(sorted(by_reason.items(), key=lambda item: (-item[1], item[0]))),
            "by_source_test": dict(sorted(by_test.items(), key=lambda item: (-item[1], item[0]))),
            "records_without_source_test_name": sum(not row["source_test_names"] for row in rows),
            "records_without_mapping_candidate": sum(not row["mapping_candidates"] for row in rows),
        },
        "qualification": "audit matrix only; no support, semantic equivalence, or runtime proof inferred",
        "records_detail": compact_rows,
    }


def markdown(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        "# Schema-first Go converter hold matrix",
        "",
        "This is an audit matrix generated from converter provenance records. It does not promote mapping candidates into support.",
        "",
        f"- Records: **{report['records']}**",
        f"- Schema-owned capabilities inspected: **{report['mapping_capabilities']}**",
        f"- Records without source Test names: **{summary['records_without_source_test_name']}**",
        f"- Records without mapping candidates: **{summary['records_without_mapping_candidate']}**",
        "",
        "## Hold classes",
        "",
        "| Class | Records |",
        "|---|---:|",
    ]
    for key, value in summary["by_hold_class"].items():
        lines.append(f"| `{key}` | {value} |")
    lines += ["", "## Dominant source Test families", "", "| Source Test | Records |", "|---|---:|"]
    for key, value in list(summary["by_source_test"].items())[:30]:
        lines.append(f"| `{key}` | {value} |")
    lines += ["", "The detailed JSON retains exact source IDs, hashes, reasons, closure IDs, and mapping candidates.", ""]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--schema-root", type=Path, required=True)
    parser.add_argument("--output-json", type=Path, required=True)
    parser.add_argument("--output-md", type=Path, required=True)
    args = parser.parse_args()
    report = build(args.input, args.schema_root)
    args.output_json.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    args.output_md.write_text(markdown(report), encoding="utf-8")
    print(json.dumps({"records": report["records"], "summary": report["summary"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
