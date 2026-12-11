#!/usr/bin/env python3
"""Audit source numeric/string comparisons against Go native output.

This is an independent audit, not a converter implementation.  It reads the
original signed SCAP 1.4 XML members and the emitted native JSON, joins them by
source state identity, and reports every source state comparison whose declared
field can be numeric in the pinned capability profile.  It deliberately does
not infer a cast from lexical appearance.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import zipfile
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from pathlib import Path

NUMERIC = {"int", "integer", "long", "unsigned_int", "unsigned_long", "float", "number"}
COMPARISONS = {
    "equals", "not_equal", "less_than", "less_than_or_equal", "greater_than",
    "greater_than_or_equal", "case_insensitive_equals", "case_insensitive_not_equal",
    "bitwise_and", "bitwise_or", "pattern_match", "subset_of", "superset_of",
}

def local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]

def text(node: ET.Element) -> str:
    return "".join(node.itertext()).strip()

def attr(node: ET.Element, name: str) -> str:
    return node.attrib.get(name, "")

def norm_datatype(value: str) -> str:
    return value.strip().lower()

def numeric_value(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)

def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def native_test_id(source_id: str) -> str:
    slug = ""
    for char in source_id.lower():
        if ("a" <= char <= "z") or ("0" <= char <= "9"):
            slug += char
        elif slug and not slug.endswith("-"):
            slug += "-"
    slug = slug.strip("-") or "source"
    short = sha256(source_id.encode()).lower()[:8]
    candidate = f"test-{slug}-{short}-test"
    return candidate if len(candidate) <= 64 else f"test-{short}-test"

def load_profile(schema_root: Path, pin_path: Path):
    pin = json.loads(pin_path.read_text())
    mappings = {}
    for path in sorted((schema_root / "capability-mappings" / "supported").glob("*.json")):
        data = json.loads(path.read_text())
        if data.get("capability"):
            mappings[data["capability"]] = data
    for capability, rules in pin.get("datatype_compatibility", {}).items():
        mappings.setdefault(capability, {}).setdefault("native", {})["datatype_compatibility"] = rules
    by_state = {}
    for capability, mapping in mappings.items():
        source = mapping.get("source", {})
        state = source.get("state")
        if state:
            by_state[(state.lower(), source.get("namespace", ""))] = (capability, mapping)
    return pin, mappings, by_state

def iter_xml_members(zip_bytes: bytes):
    with zipfile.ZipFile(__import__("io").BytesIO(zip_bytes)) as zf:
        for name in zf.namelist():
            if not name.lower().endswith(".xml"):
                continue
            yield name, zf.read(name)

def source_comparisons(zip_path: Path, by_state):
    raw_zip = zip_path.read_bytes()
    records = []
    try:
        members = list(iter_xml_members(raw_zip))
    except Exception as exc:
        return raw_zip, [], [f"zip parse: {exc}"]
    errors = []
    for member, raw in members:
        try:
            root = ET.fromstring(raw)
        except ET.ParseError as exc:
            errors.append(f"{member}: XML parse: {exc}")
            continue
        constants = {}
        for variable in root.iter():
            if local(variable.tag) != "constant_variable" or not attr(variable, "id"):
                continue
            values = [child for child in list(variable) if local(child.tag) == "value"]
            if len(values) == 1:
                constants[attr(variable, "id")] = (attr(variable, "datatype"), text(values[0]))
        tests_by_state = defaultdict(list)
        for test_node in root.iter():
            if not local(test_node.tag).endswith("_test") or not attr(test_node, "id"):
                continue
            for state_ref in list(test_node):
                if local(state_ref.tag) == "state":
                    state_id = attr(state_ref, "state_ref")
                    if state_id:
                        tests_by_state[state_id].append(attr(test_node, "id"))
        for node in root.iter():
            name = local(node.tag)
            if not name.endswith("_state") or not attr(node, "id"):
                continue
            namespace = node.tag.split("}", 1)[0].lstrip("{") if node.tag.startswith("{") else ""
            mapping_entry = by_state.get((name.lower(), namespace))
            if mapping_entry is None:
                # Some valid fixtures omit a namespace on the OVAL state.
                mapping_entry = by_state.get((name.lower(), ""))
            if mapping_entry is None:
                continue
            capability, mapping = mapping_entry
            state_map = mapping.get("native", {}).get("state_field_map", {})
            crosswalk = mapping.get("migration_crosswalk", {}).get("state", {})
            native_fields = mapping.get("native", {}).get("field_datatypes", {})
            compatibility = mapping.get("native", {}).get("datatype_compatibility", [])
            value_maps = mapping.get("migration_crosswalk", {})
            state_crosswalk = mapping.get("native", {}).get("state_value_crosswalk", {})
            guard_values = defaultdict(list)
            for guard_child in list(node):
                guard_source = local(guard_child.tag)
                guard_target = state_map.get(guard_source, crosswalk.get(guard_source, ""))
                guard_datatype = norm_datatype(attr(guard_child, "datatype"))
                guard_text = text(guard_child)
                if attr(guard_child, "var_ref") in constants:
                    guard_datatype, guard_text = constants[attr(guard_child, "var_ref")]
                    guard_datatype = norm_datatype(guard_datatype)
                if guard_target and guard_datatype == "string" and guard_text != "":
                    map_name = state_crosswalk.get(guard_source, guard_source)
                    mapped = value_maps.get(map_name, {}).get(guard_text, guard_text)
                    guard_values[guard_target].append(mapped)
            for child in list(node):
                source_field = local(child.tag)
                target = state_map.get(source_field, crosswalk.get(source_field, ""))
                if "." in target:
                    continue
                datatype = norm_datatype(attr(child, "datatype"))
                operation = attr(child, "operation") or "equals"
                if not datatype and not attr(child, "var_ref"):
                    continue
                if operation not in COMPARISONS and operation.replace(" ", "_") not in COMPARISONS:
                    continue
                records.append({
                    "archive": zip_path.name,
                    "zip_sha256": sha256(raw_zip),
                    "member": member,
                    "state_id": attr(node, "id"),
                    "state_name": name,
                    "capability": capability,
                    "source_field": source_field,
                    "native_field": target,
                    "source_datatype": datatype,
                    "operation": operation,
                    "value": text(child),
                    "var_ref": attr(child, "var_ref"),
                    "native_datatypes": native_fields.get(target, []),
                    "compatibility": compatibility,
                    "guard_values": dict(guard_values),
                    "source_test_ids": sorted(set(tests_by_state[attr(node, "id")])),
                })
    return raw_zip, records, errors

def load_output(output: Path):
    records_by_state = defaultdict(list)
    assessments = {}
    package_count = 0
    for package in sorted(output.glob("package-*")):
        if not package.is_dir():
            continue
        package_count += 1
        for inventory_path in package.glob("source-inventory.json"):
            inventory = json.loads(inventory_path.read_text())
            for record in inventory.get("records", []):
                for state_id in record.get("source_state_ids", []):
                    item = dict(record)
                    item["package"] = package.name
                    records_by_state[(inventory.get("source_sha256", ""), state_id)].append(item)
                assessment_id = record.get("assessment_id")
                if assessment_id:
                    path = package / "native" / f"{assessment_id}.json"
                    if path.exists() and assessment_id not in assessments:
                        try:
                            assessments[assessment_id] = json.loads(path.read_text())
                        except json.JSONDecodeError:
                            pass
    return package_count, records_by_state, assessments

def output_predicates(assessment, native_field, allowed_test_ids=None):
    result = []
    body = assessment.get("assessment", {}) if assessment else {}
    tests = body.get("tests", {})
    if not isinstance(tests, dict):
        return result
    for test_id, test in tests.items():
        if allowed_test_ids is not None and test_id not in allowed_test_ids:
            continue
        fields = test.get("require", {}).get("fields", {}) if isinstance(test, dict) else {}
        if not isinstance(test, dict) or fields.get(native_field) is None:
            continue
        predicate = fields[native_field]
        if not isinstance(predicate, dict):
            continue
        for operation, value in predicate.items():
            if operation in {"values_found", "values_matching", "value_match"}:
                continue
            result.append({"test_id": test_id, "operation": operation, "value": value})
    return result

def guard_proven(rule, source_record):
    guard = rule.get("guard_field", "")
    if not guard:
        return False
    # This independent audit only credits a statically visible literal guard.
    # Variable guards remain unproved rather than being guessed.
    return False

def profile_proven(source):
    operation = source["operation"].replace(" ", "_")
    for rule in source["compatibility"]:
        if rule.get("field") != source["native_field"]:
            continue
        if source["source_datatype"] not in {x.lower() for x in rule.get("source_datatypes", [])}:
            continue
        if operation not in {x.lower() for x in rule.get("operations", [])}:
            continue
        if set(source.get("guard_values", {}).get(rule.get("guard_field", ""), [])) & set(rule.get("guard_values", [])):
            return True
    return False

def classify(source, linked, assessments):
    if not linked:
        return "source_comparison_unlinked", []
    source_dt = source["source_datatype"]
    native_types = {x.lower() for x in source["native_datatypes"]}
    candidates = []
    allowed_test_ids = set()
    for source_test_id in source.get("source_test_ids", []):
        allowed_test_ids.add(native_test_id(source_test_id))
    for link in linked:
        assessment = assessments.get(link.get("assessment_id"))
        candidates.extend(output_predicates(assessment, source["native_field"], allowed_test_ids))
    native_numeric = [x for x in candidates if numeric_value(x["value"])]
    native_string = [x for x in candidates if isinstance(x["value"], str)]
    numeric_capable = bool(native_types & {"integer", "float", "number"})
    source_numeric = source_dt in NUMERIC
    profiled = profile_proven(source)
    if source_dt == "string" and numeric_capable:
        if native_numeric:
            return ("string_to_numeric_emitted_profiled" if profiled else "string_to_numeric_without_profile_proof"), candidates
        if native_string:
            return ("profiled_guard_string_preserved" if profiled else "string_preserved"), candidates
        return ("profiled_compatibility_held" if profiled else "string_comparison_held_or_missing"), candidates
    if source_numeric and native_numeric:
        return "source_numeric_emitted_numeric", candidates
    if source_numeric and candidates:
        if all(isinstance(x["value"], dict) and "variable" in x["value"] for x in candidates):
            return "source_numeric_variable_reference", candidates
        return "source_numeric_type_mismatch", candidates
    if source_dt == "string":
        return "string_non_numeric_field", candidates
    return "other", candidates

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--schema-root", required=True, type=Path)
    parser.add_argument("--pin-file", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    pin, mappings, by_state = load_profile(args.schema_root, args.pin_file)
    package_count, links, assessments = load_output(args.output)
    all_records = []
    errors = []
    for zip_path in sorted(args.input.glob("*.zip")):
        _, records, parse_errors = source_comparisons(zip_path, by_state)
        all_records.extend(records)
        errors.extend(parse_errors)
    counts = Counter()
    details = []
    for source in all_records:
        linked = links.get((source["zip_sha256"], source["state_id"]), [])
        classification, candidates = classify(source, linked, assessments)
        counts[classification] += 1
        if classification in {
            "string_to_numeric_emitted_profiled", "string_to_numeric_without_profile_proof",
            "profiled_guard_string_preserved", "profiled_compatibility_held",
            "string_comparison_held_or_missing", "source_numeric_type_mismatch",
            "source_numeric_variable_reference",
            "source_comparison_unlinked",
        }:
            details.append({
                "archive": source["archive"], "member": source["member"], "state_id": source["state_id"],
                "capability": source["capability"], "field": source["source_field"],
                "native_field": source["native_field"], "source_datatype": source["source_datatype"],
                "operation": source["operation"], "value": source["value"], "var_ref": source["var_ref"],
                "native_datatypes": source["native_datatypes"], "classification": classification,
                "linked_statuses": sorted({x.get("status", "") for x in linked}),
                "linked_rules": sorted({x.get("source_rule_id", "") for x in linked}),
                "native_candidates": candidates,
                "compatibility_rules": source["compatibility"],
                "profile_proven": profile_proven(source),
            })
    report = {
        "format": "scap-ng-tools/go-numeric-string-audit/1",
        "schema_version": pin.get("schema_version"),
        "canonical_sha": pin.get("canonical_sha"),
        "input_root": str(args.input),
        "output_root": str(args.output),
        "packages": package_count,
        "source_comparison_count": len(all_records),
        "classifications": dict(sorted(counts.items())),
        "numeric_capable_string_comparisons": sum(1 for x in all_records if x["source_datatype"] == "string" and set(x["native_datatypes"]) & {"integer", "float", "number"}),
        "linked_comparisons": sum(1 for source in all_records if links.get((source["zip_sha256"], source["state_id"]))),
        "linked_numeric_capable_string_comparisons": sum(
            1 for source in all_records
            if links.get((source["zip_sha256"], source["state_id"]))
            and source["source_datatype"] == "string"
            and set(source["native_datatypes"]) & {"integer", "float", "number"}
        ),
        "errors": errors,
        "details": sorted(details, key=lambda x: (x["archive"], x["state_id"], x["field"])),
        "qualification": "audit_only; no RI execution or semantic equivalence claim",
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({k: report[k] for k in ("packages", "source_comparison_count", "numeric_capable_string_comparisons", "classifications", "errors")}, indent=2, sort_keys=True))

if __name__ == "__main__":
    main()
