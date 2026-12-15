#!/usr/bin/env python3
"""Compare exact-source Python and Go conversion runs.

This is a differential audit, not a qualification claim. It joins both outputs
by the original XCCDF Rule identity and reports executable Assessment signature
differences while separately checking source check/Definition closure, profile
selection, applicability source identities, and benchmark identity policy.
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import zipfile
from pathlib import Path
from typing import Any


def load(path: Path) -> Any:
    return json.loads(path.read_text())


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def python_documents(root: Path) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for path in root.rglob("*.json"):
        try:
            document = load(path)
        except (OSError, ValueError):
            continue
        assessment = document.get("assessment")
        if isinstance(assessment, dict) and assessment.get("id"):
            result[assessment["id"]] = assessment
    return result


def go_documents(package: Path) -> tuple[dict[str, dict[str, Any]], dict[str, Any], int]:
    result: dict[str, dict[str, Any]] = {}
    with zipfile.ZipFile(package) as archive:
        manifest = json.loads(archive.read("manifest.json"))
        members = 0
        for name in archive.namelist():
            if not name.endswith(".json"):
                continue
            try:
                document = json.loads(archive.read(name))
            except (KeyError, ValueError):
                continue
            assessment = document.get("assessment_document", {}).get("assessment")
            if isinstance(assessment, dict) and assessment.get("id"):
                result[assessment["id"]] = assessment
            members += 1
    return result, manifest, members


def source_ref_ids(value: Any) -> set[str]:
    """Extract XCCDF check-content-ref @name values from preserved trace AST."""
    found: set[str] = set()
    if isinstance(value, list):
        if (value and isinstance(value[0], str)
                and value[0].endswith("check-content-ref") and len(value) > 1):
            attrs = value[1]
            if isinstance(attrs, list):
                for pair in attrs:
                    if (isinstance(pair, list) and len(pair) == 2
                            and pair[0] == "name" and isinstance(pair[1], str)):
                        found.add(pair[1])
        for child in value:
            found.update(source_ref_ids(child))
    elif isinstance(value, dict):
        for child in value.values():
            found.update(source_ref_ids(child))
    return found


def effective_assessment(value: dict[str, Any]) -> dict[str, Any]:
    """Build the established executable signature used by the parity lane.

    It removes document identity and maps references to placeholders, while
    materializing the schema-equivalent ``filesystem: all`` default. It does
    not assert that remaining differences are harmless; each difference stays
    in the receipt for Rule-level review.
    """
    def clean(node: Any) -> Any:
        if isinstance(node, dict):
            output: dict[str, Any] = {}
            for name, child in sorted(node.items()):
                if name in {"id", "test_title", "assessment_title", "specification",
                            "version", "references", "evidence_guidance", "procedure",
                            "response", "source_check_ref", "source_catalog_ref",
                            "source_component", "href"}:
                    continue
                # Optional null is the JSON materialization of an absent
                # source entity (for example xsi:nil filename).
                if child is None:
                    continue
                if name in {"test", "variable"}:
                    output[name] = "<ref>"
                    continue
                output[name] = clean(child)
            # Python materializes this schema default; Go may rely on the
            # equivalent native default. Compare both in effective form.
            if isinstance(output.get("object"), dict) and "filesystem" not in output["object"]:
                output["object"]["filesystem"] = "all"
            return output
        if isinstance(node, list):
            return [clean(child) for child in node]
        # JSON has one numeric value domain for comparison purposes; preserve
        # datatype/operator provenance separately rather than treating 10 and
        # 10.0 as executable differences.
        if isinstance(node, float) and node.is_integer():
            return int(node)
        return node
    tests = value.get("tests", {})
    return {"tests": sorted(json.dumps(clean(test), sort_keys=True) for test in tests.values()),
            "test_count": len(tests), "evaluate": clean(value.get("evaluate"))}


def rule_signature(rule: dict[str, Any]) -> dict[str, Any]:
    def normalize(value: Any) -> Any:
        if isinstance(value, str):
            return " ".join(value.split())
        if value is None:
            return {}
        if isinstance(value, dict):
            return {key: normalize(child) for key, child in sorted(value.items())
                    if child not in (None, {}, [])}
        if isinstance(value, list):
            return [normalize(child) for child in value]
        if isinstance(value, float) and value.is_integer():
            return int(value)
        return value
    return normalize({key: rule.get(key) for key in (
        "version", "title", "severity", "role", "weight", "discussion", "requires",
        "conflicts", "parameters", "organizational_input_requirements")})


def application_sources(document: dict[str, Any]) -> set[tuple[str, str, str, str]]:
    return {
        (source.get("kind", ""), source.get("id", ""), source.get("idref", ""), source.get("href", ""))
        for condition in document.get("applicability", {}).get("conditions", {}).values()
        for source in [condition.get("source", {})]
    }


def compare(go_package: Path, go_inventory: Path, python_root: Path,
            python_trace: Path, python_benchmark: Path) -> dict[str, Any]:
    inventory = load(go_inventory)
    go_records = {row["source_rule_id"]: row for row in inventory.get("records", [])}
    trace = load(python_trace)
    python_records = {row["source_rule"]: row for row in trace.get("rules", [])}
    python_docs = python_documents(python_root)
    go_assessments, manifest, member_count = go_documents(go_package)

    go_raw: dict[str, Any] = {}
    with zipfile.ZipFile(go_package) as archive:
        for name in archive.namelist():
            if name.endswith(".json"):
                try:
                    go_raw[name] = json.loads(archive.read(name))
                except ValueError:
                    pass
    go_rules = {
        document["rule"]["id"]: document["rule"]
        for document in go_raw.values() if isinstance(document.get("rule"), dict)
    }
    python_rule_docs = {}
    for path in python_root.rglob("*.json"):
        try:
            document = load(path)
        except (OSError, ValueError):
            continue
        rule = document.get("rule")
        if isinstance(rule, dict) and rule.get("id"):
            python_rule_docs[rule["id"]] = rule

    counts = {"source_rule_ids_equal": set(go_records) == set(python_records),
              "source_rules_go": len(go_records), "source_rules_python": len(python_records),
              "rule_metadata_equal": 0, "rule_metadata_different": 0,
              "assessment_semantics_equal": 0, "assessment_semantics_different": 0,
              "missing_bindings": 0, "source_check_sets_equal": 0,
              "source_definition_sets_equal": 0}
    differences: list[dict[str, Any]] = []
    for source_rule in sorted(set(go_records) & set(python_records)):
        go_row, python_row = go_records[source_rule], python_records[source_rule]
        python_rule = python_rule_docs.get(python_row.get("native_rule", ""))
        go_rule = go_rules.get(go_row.get("native_id", ""))
        if not python_rule or not go_rule:
            counts["missing_bindings"] += 1
            continue
        if rule_signature(python_rule) == rule_signature(go_rule):
            counts["rule_metadata_equal"] += 1
        else:
            counts["rule_metadata_different"] += 1
            differences.append({"source_rule": source_rule, "kind": "rule_metadata"})
        python_assessment = python_docs.get(python_row.get("assessment", ""))
        go_assessment = go_assessments.get(go_row.get("assessment_id", ""))
        if not python_assessment or not go_assessment:
            counts["missing_bindings"] += 1
            continue
        if effective_assessment(python_assessment) == effective_assessment(go_assessment):
            counts["assessment_semantics_equal"] += 1
        else:
            counts["assessment_semantics_different"] += 1
            differences.append({"source_rule": source_rule, "kind": "assessment_semantics",
                                "python_id": python_assessment["id"],
                                "go_id": go_assessment["id"],
                                "python_tests": len(python_assessment.get("tests", {})),
                                "go_tests": len(go_assessment.get("tests", {}))})
        python_checks = {ref for check in python_row.get("source_checks", [])
                         for ref in source_ref_ids(check.get("source"))}
        if python_checks == set(go_row.get("source_check_ids", [])):
            counts["source_check_sets_equal"] += 1
        python_definitions = {ref for ref, data in python_row.get("dependencies", {}).items()
                              if data.get("kind") == "definition"}
        if python_definitions == set(go_row.get("source_definition_ids", [])):
            counts["source_definition_sets_equal"] += 1

    with zipfile.ZipFile(go_package) as archive:
        go_app = json.loads(archive.read("applicability.json"))
    python_app = load(python_root / "applicability.json")
    python_benchmark_doc = load(python_benchmark)
    go_benchmark_doc = json.loads(zipfile.ZipFile(go_package).read("benchmark.json"))
    python_profiles = {profile["source_id"]: profile for profile in trace.get("profiles", [])}
    go_profiles = {profile.get("parameters", {}).get("source_profile_id"): profile
                   for profile in go_benchmark_doc.get("benchmark", {}).get("profiles", [])
                   if profile.get("parameters", {}).get("source_profile_id")}
    profile_equal = 0
    profile_differences = []
    for source_id, profile in python_profiles.items():
        native = go_profiles.get(source_id)
        if not native:
            profile_differences.append(source_id)
            continue
        python_selected = {rule_id for rule_id, selected in profile.get("selected", {}).items() if selected}
        disabled = set(native.get("disabled_rules", []))
        go_selected = {source_id for source_id, row in go_records.items()
                       if row.get("native_id") not in disabled}
        if python_selected == go_selected:
            profile_equal += 1
        else:
            profile_differences.append({"id": source_id, "python_selected": len(python_selected),
                                        "go_selected": len(go_selected)})

    python_sources = application_sources(python_app)
    go_sources = application_sources(go_app)
    return {
        "format": "scap-ng-tools/exact-source-parity/1",
        "source_archive_sha256": inventory.get("source_sha256"),
        "python_source_archive_sha256": trace.get("source_zip_sha256"),
        "source_bytes_equal": inventory.get("source_sha256") == trace.get("source_zip_sha256"),
        "canonical_commit": manifest.get("build_provenance", {}).get("canonical_commit"),
        "schema_family_sha256": manifest.get("build_provenance", {}).get("flat_schema_family_sha256"),
        "assessment_execution_family_sha256": manifest.get("build_provenance", {}).get("assessment_execution_family_sha256"),
        "benchmark_identity": {
            "go": manifest.get("benchmark_id"),
            "python": python_benchmark_doc.get("benchmark", {}).get("id"),
            "policy": "Go preserves source XCCDF Benchmark identity; Python normalized a compatibility ID. Short human-readable IDs remain deferred to 0.5.0."
        },
        "counts": {**counts, "profiles_go": len(go_profiles), "profiles_python": len(python_profiles),
                   "profiles_effective_selection_equal": profile_equal,
                   "profiles_effective_selection_different": len(profile_differences),
                   "applicability_conditions_go": len(go_sources), "applicability_conditions_python": len(python_sources),
                   "applicability_source_id_sets_equal": {(x[1], x[2], x[3]) for x in go_sources} == {(x[1], x[2], x[3]) for x in python_sources}},
        "package": {"sha256": sha(go_package), "manifest_json_member_count": member_count},
        "differences": differences,
        "profile_differences": profile_differences,
        "qualification": "exact-source differential evidence; not runtime equivalence or release qualification"
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go-package", type=Path, required=True)
    parser.add_argument("--go-inventory", type=Path, required=True)
    parser.add_argument("--python-root", type=Path, required=True)
    parser.add_argument("--python-trace", type=Path, required=True)
    parser.add_argument("--python-benchmark", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = compare(args.go_package, args.go_inventory, args.python_root, args.python_trace, args.python_benchmark)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps(result["counts"], sort_keys=True))


if __name__ == "__main__":
    main()
