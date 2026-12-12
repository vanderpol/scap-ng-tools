#!/usr/bin/env python3
"""Independently audit source comparisons against Go native output.

This script is an audit only.  It never invokes converter lowering and never
credits a cast from lexical appearance.  Every comparison is joined by the
frozen source archive hash, source Rule/Test/State identity, and the emitted
assessment/test.  It records operands, operations, cardinality guards, parser
and range provenance so a mutation of either side is visible.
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


def namespace(tag: str) -> str:
    return tag.split("}", 1)[0].lstrip("{") if tag.startswith("{") else ""


def text(node: ET.Element) -> str:
    return "".join(node.itertext()).strip()


def attr(node: ET.Element, name: str) -> str:
    return node.attrib.get(name, "")


def norm_datatype(value: str) -> str:
    return value.strip().lower()


def normalize_token(value: str, default: str = "") -> str:
    value = (value or "").strip().lower().replace("-", "_").replace(" ", "_")
    return value or default


def numeric_value(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def native_id(prefix: str, source_id: str, suffix: str = "") -> str:
    slug = ""
    for char in source_id.lower():
        if ("a" <= char <= "z") or ("0" <= char <= "9"):
            slug += char
        elif slug and not slug.endswith("-"):
            slug += "-"
    slug = slug.strip("-") or "source"
    short = sha256(source_id.encode()).lower()[:8]
    candidate = f"{prefix}-{slug}-{short}{suffix}".strip("-")
    return candidate if len(candidate) <= 64 else f"{prefix}-{short}{suffix}".strip("-")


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
            if name.lower().endswith(".xml"):
                yield name, zf.read(name)


def _definition_tests(node: ET.Element, definitions: dict[str, ET.Element], seen=None) -> set[str]:
    seen = set() if seen is None else seen
    result = set()
    definition_id = attr(node, "id")
    if definition_id and definition_id in seen:
        return result
    if definition_id:
        seen.add(definition_id)
    for child in node.iter():
        name = local(child.tag)
        if name == "criterion" and attr(child, "test_ref"):
            result.add(attr(child, "test_ref"))
        elif name == "extend_definition" and attr(child, "definition_ref"):
            ref = definitions.get(attr(child, "definition_ref"))
            if ref is not None:
                result |= _definition_tests(ref, definitions, seen)
    return result


def _source_graph(roots: list[ET.Element]):
    constants = {}
    definitions = {}
    rules = []
    tests = {}
    for root in roots:
        for node in root.iter():
            name = local(node.tag)
            if name == "constant_variable" and attr(node, "id"):
                values = [child for child in list(node) if local(child.tag) == "value"]
                if len(values) == 1:
                    constants[attr(node, "id")] = {
                        "datatype": attr(node, "datatype"), "value": text(values[0]),
                        "value_count": len(values),
                    }
            elif name == "definition" and attr(node, "id"):
                definitions[attr(node, "id")] = node
            elif name.endswith("_test") and attr(node, "id"):
                tests[attr(node, "id")] = node
            elif name == "Rule" and attr(node, "id"):
                rules.append(node)
    test_rules = defaultdict(set)
    for rule in rules:
        definition_refs = []
        for ref in rule.iter():
            if local(ref.tag) == "check-content-ref":
                definition_id = attr(ref, "name") or attr(ref, "idref")
                if definition_id:
                    definition_refs.append(definition_id)
        for definition_id in definition_refs:
            for test_id in _definition_tests(definitions.get(definition_id, ET.Element("missing")), definitions):
                test_rules[test_id].add(attr(rule, "id"))
    tests_by_state = defaultdict(list)
    for test_id, test_node in tests.items():
        for child in list(test_node):
            if local(child.tag) == "state" and attr(child, "state_ref"):
                tests_by_state[attr(child, "state_ref")].append(test_id)
    return constants, test_rules, tests_by_state, tests


def source_comparisons(zip_path: Path, by_state):
    raw_zip = zip_path.read_bytes()
    try:
        members = list(iter_xml_members(raw_zip))
    except Exception as exc:
        return raw_zip, [], [f"zip parse: {exc}"]
    roots, errors = [], []
    for member, raw in members:
        try:
            roots.append(ET.fromstring(raw))
        except ET.ParseError as exc:
            errors.append(f"{member}: XML parse: {exc}")
    constants, test_rules, tests_by_state, tests = _source_graph(roots)
    records = []
    for member, raw in members:
        try:
            root = ET.fromstring(raw)
        except ET.ParseError:
            continue
        for node in root.iter():
            name = local(node.tag)
            if not name.endswith("_state") or not attr(node, "id"):
                continue
            mapping_entry = by_state.get((name.lower(), namespace(node.tag))) or by_state.get((name.lower(), ""))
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
                    constant = constants[attr(guard_child, "var_ref")]
                    guard_datatype, guard_text = norm_datatype(constant["datatype"]), constant["value"]
                if guard_target and guard_datatype == "string" and guard_text != "":
                    map_name = state_crosswalk.get(guard_source, guard_source)
                    mapped = value_maps.get(map_name, {}).get(guard_text, guard_text)
                    guard_values[guard_target].append(mapped)
            state_tests = sorted(set(t for t in tests_by_state[attr(node, "id")]))
            state_rules = sorted({r for t in state_tests for r in test_rules.get(t, ())})
            for child in list(node):
                source_field = local(child.tag)
                target = state_map.get(source_field, crosswalk.get(source_field, ""))
                if "." in target:
                    continue
                datatype = norm_datatype(attr(child, "datatype"))
                operation = attr(child, "operation") or "equals"
                if not datatype and not attr(child, "var_ref"):
                    continue
                if operation not in COMPARISONS and normalize_token(operation) not in COMPARISONS:
                    continue
                value_map_name = state_crosswalk.get(source_field, source_field)
                mapped_value = value_maps.get(value_map_name, {}).get(text(child), text(child))
                records.append({
                    "archive": zip_path.name, "zip_sha256": sha256(raw_zip), "member": member,
                    "state_id": attr(node, "id"), "state_name": name, "capability": capability,
                    "source_field": source_field, "native_field": target, "source_datatype": datatype,
                    "operation": operation, "value": text(child), "expected_native_value": mapped_value,
                    "var_ref": attr(child, "var_ref"),
                    "constant_variable": constants.get(attr(child, "var_ref")),
                    "expected_native_operation": (mapping.get("migration_crosswalk", {}).get("operation", {}).get(operation) or ("matches_regex" if normalize_token(operation) == "pattern_match" else normalize_token(operation, "equals"))),
                    "source_entity_check": attr(child, "entity_check") or "all",
                    "source_check_existence": attr(child, "check_existence") or "at_least_one_exists",
                    "source_var_check": attr(child, "var_check") or "all",
                    "native_datatypes": native_fields.get(target, []), "compatibility": compatibility,
                    "guard_values": dict(guard_values), "guard_operands": [
                        {"field": local(g.tag), "native_field": state_map.get(local(g.tag), crosswalk.get(local(g.tag), "")),
                         "datatype": norm_datatype(attr(g, "datatype")), "value": text(g),
                         "operation": attr(g, "operation") or "equals", "entity_check": attr(g, "entity_check") or "all",
                         "check_existence": attr(g, "check_existence") or "at_least_one_exists",
                         "var_check": attr(g, "var_check") or "all", "var_ref": attr(g, "var_ref")}
                        for g in list(node) if state_map.get(local(g.tag), crosswalk.get(local(g.tag), ""))
                    ],
                    "source_test_ids": state_tests, "source_rule_ids": state_rules,
                    "source_state_operator": next((attr(tests[t], "state_operator") or "and" for t in state_tests), "and"),
                    "source_test_existence": next((attr(tests[t], "check_existence") or "at_least_one_exists" for t in state_tests), "at_least_one_exists"),
                })
    return raw_zip, records, errors


def load_output(output: Path):
    records_by_state = defaultdict(list)
    records_by_rule = defaultdict(list)
    assessments = {}
    package_count = 0
    package_status = {}
    for package in sorted(output.glob("package-*")):
        if not package.is_dir():
            continue
        package_count += 1
        inventory_paths = list(package.glob("source-inventory.json"))
        for inventory_path in inventory_paths:
            inventory = json.loads(inventory_path.read_text())
            zip_sha = inventory.get("source_sha256", "")
            package_status[zip_sha] = {"status": inventory.get("status", ""), "reason": inventory.get("reason", "")}
            for record in inventory.get("records", []):
                item = dict(record)
                item["package"] = package.name
                records_by_rule[(zip_sha, record.get("source_rule_id", ""))].append(item)
                for state_id in record.get("source_state_ids", []):
                    records_by_state[(zip_sha, state_id)].append(item)
                assessment_id = record.get("assessment_id")
                if assessment_id:
                    path = package / "native" / f"{assessment_id}.json"
                    if path.exists() and assessment_id not in assessments:
                        try:
                            assessments[assessment_id] = json.loads(path.read_text())
                        except json.JSONDecodeError:
                            pass
    return package_count, records_by_state, records_by_rule, assessments, package_status


def output_predicates(assessment, native_field, allowed_test_ids=None):
    result = []
    body = assessment.get("assessment", {}) if assessment else {}
    tests = body.get("tests", {})
    if not isinstance(tests, dict):
        return result
    for test_id, test in tests.items():
        if allowed_test_ids is not None and test_id not in allowed_test_ids:
            continue
        if not isinstance(test, dict):
            continue
        fields = test.get("require", {}).get("fields", {})
        predicate = fields.get(native_field)
        if not isinstance(predicate, dict):
            continue
        result.append({
            "test_id": test_id, "operation": next((k for k in predicate if k not in {"values_found", "values_matching", "value_match"}), ""),
            "value": next((v for k, v in predicate.items() if k not in {"values_found", "values_matching", "value_match"}), None),
            "predicate": predicate, "all_fields": fields, "require": test.get("require", {}),
        })
    return result


def profile_rule_for(source):
    operation = normalize_token(source["operation"], "equals")
    for rule in source["compatibility"]:
        if rule.get("field") != source["native_field"]:
            continue
        if source["source_datatype"] not in {x.lower() for x in rule.get("source_datatypes", [])}:
            continue
        if operation not in {normalize_token(x) for x in rule.get("operations", [])}:
            continue
        guards = set(source.get("guard_values", {}).get(rule.get("guard_field", ""), []))
        if guards & set(rule.get("guard_values", [])):
            return rule
    return None


def guard_proven(rule, source):
    if not rule:
        return False
    if source.get("source_state_operator", "and") not in rule.get("state_operators", []):
        return False
    if source.get("source_test_existence", "at_least_one_exists") not in rule.get("test_existence", []):
        return False
    guard = rule.get("guard_field", "")
    operands = [x for x in source.get("guard_operands", []) if x.get("native_field") == guard]
    if len(operands) != 1:
        return False
    operand = operands[0]
    if normalize_token(operand.get("operation"), "equals") != "equals":
        return False
    if operand.get("entity_check", "all") not in rule.get("guard_entity_checks", []):
        return False
    if operand.get("check_existence", "at_least_one_exists") not in rule.get("guard_existence", []):
        return False
    if operand.get("var_ref") and operand.get("var_check", "all") not in rule.get("guard_var_checks", []):
        return False
    return bool(set(source.get("guard_values", {}).get(guard, [])) & set(rule.get("guard_values", [])))


def _parse_compat(value, rule):
    if rule.get("parser") != "canonical_unsigned_decimal":
        return None, "unsupported parser"
    if not re.fullmatch(r"0|[1-9][0-9]*", value or ""):
        return None, "noncanonical decimal"
    parsed = int(value)
    if parsed >= 1 << int(rule.get("bits", 0)):
        return None, "out of range"
    return parsed, "canonical_unsigned_decimal"


def expected_operand(source, rule):
    if not source.get("var_ref") and rule and source.get("source_datatype") == "string":
        parsed, parser = _parse_compat(source.get("value", ""), rule)
        return parsed, parser
    if source.get("var_ref"):
        # A source Variable is only inlined under the explicit profile contract
        # for singleton constants and an admitted var_check. Otherwise the
        # independent expected operand remains a Variable reference.
        constant = source.get("constant_variable")
        if rule and constant and constant.get("value_count") == 1 and source.get("source_var_check", "all") in rule.get("literal_variable_checks", []):
            parsed, parser = _parse_compat(constant["value"], rule)
            return parsed, parser
        return {"variable": native_id("variable", source["var_ref"], "-variable")}, "variable_reference"
    source_datatype = norm_datatype(source.get("source_datatype", ""))
    if source_datatype in NUMERIC:
        try:
            # OVAL integer-like datatypes are emitted as JSON numbers.  Keep
            # the independent expectation typed; comparing the lexical XML
            # spelling to a JSON number would manufacture an operand mismatch.
            if source_datatype in {"float", "number"}:
                return float(source["value"]), "source_numeric"
            return int(source["value"]), "source_numeric"
        except (TypeError, ValueError):
            return source["value"], "source_invalid_numeric"
    if source_datatype in {"boolean", "bool"}:
        # Boolean lexical values are source typed, not arbitrary strings.
        # Do not accept alternate spellings or silently coerce malformed
        # source text: malformed booleans remain visible to the audit.
        lexical = norm_datatype(source.get("value", ""))
        if lexical == "true":
            return True, "source_boolean"
        if lexical == "false":
            return False, "source_boolean"
        return source.get("value", ""), "source_invalid_boolean"
    mapped = source.get("expected_native_value", source.get("value", ""))
    return mapped, "source_crosswalk" if mapped != source.get("value", "") else "source_lexical"


def compare_candidate(source, candidate, rule):
    if not candidate:
        return ["missing_native_operand"]
    mismatches = []
    expected_op = source.get("expected_native_operation") or normalize_token(source["operation"], "equals")
    if expected_op == "pattern_match":
        expected_op = "matches_regex"
    op = candidate.get("operation", "")
    # Mappings are schema-owned and supplied in the source record where the
    # audit can recompute operation normalization independently.
    if op != expected_op:
        mismatches.append("operation_mismatch")
    expected, parser = expected_operand(source, rule)
    if parser in {"source_invalid_boolean", "source_invalid_numeric", "noncanonical decimal", "out of range", "unsupported parser"}:
        # Preserve the operand mismatch while exposing that the lexical source
        # itself is not admissible for the typed/profiled comparison.
        mismatches.append("source_invalid_lexical")
    if candidate.get("value") != expected:
        mismatches.append("operand_mismatch")
    source_require = candidate.get("require", {})
    if source_require.get("item_requirement", {}).get("items_found") not in {"none", "one_or_more", "every"}:
        mismatches.append("invalid_item_existence_guard")
    if source.get("source_var_check", "all") != "all" and source.get("var_ref") and not rule:
        mismatches.append("unprofiled_variable_matching")
    if rule and source.get("source_entity_check", "all") not in rule.get("value_entity_checks", []):
        mismatches.append("entity_cardinality_mismatch")
    native_fields = candidate.get("all_fields", {})
    for guard in source.get("guard_operands", []):
        target = guard.get("native_field")
        if not target or target == source.get("native_field"):
            continue
        native_guard = native_fields.get(target)
        if not isinstance(native_guard, dict):
            mismatches.append("guard_operand_missing")
            continue
        native_guard_op = next((k for k in native_guard if k not in {"values_found", "values_matching", "value_match"}), "")
        if native_guard_op != "equals":
            mismatches.append("guard_operation_mismatch")
        if guard.get("var_ref"):
            expected_guard = {"variable": native_id("variable", guard["var_ref"], "-variable")}
            native_guard_value = next((v for k, v in native_guard.items() if k not in {"values_found", "values_matching", "value_match"}), None)
            if native_guard_value != expected_guard:
                mismatches.append("guard_operand_mismatch")
        else:
            expected_guard = source.get("guard_values", {}).get(target, [])
            native_guard_value = next((v for k, v in native_guard.items() if k not in {"values_found", "values_matching", "value_match"}), None)
            if expected_guard and native_guard_value not in expected_guard:
                mismatches.append("guard_operand_mismatch")
    return mismatches



def mismatch_disposition(classification, causes, linked):
    """Separate an observed mismatch from its qualification disposition.

    A ``converted_with_hold`` record is diagnostic native output, not a
    semantic-success claim.  Its mismatch is therefore a legitimate hold until
    the source contract is proven; it is not a converter defect.  Only a
    mismatch attached to a fully converted Rule is a defect candidate.
    """
    if classification != "semantic_mismatch":
        return ""
    statuses = {row.get("status", "") for row in linked}
    if "source_invalid_lexical" in causes or any(c in {"source_invalid_boolean", "source_invalid_numeric"} for c in causes):
        return "source_invalid_lexical"
    if "converted" in statuses:
        return "converter_defect_candidate"
    if "converted_with_hold" in statuses:
        return "legitimate_conversion_hold"
    if "held" in statuses:
        return "held_without_qualified_native"
    return "unclassified_mismatch"

def classify(source, linked, assessments, records_by_rule=None, package_status=None):
    rule = profile_rule_for(source)
    proven = guard_proven(rule, source)
    if not linked:
        # Cause classification is intentionally based on source reachability
        # and emitted Rule dispositions, never on the count alone.
        if "consolidated" in source.get("archive", "").lower():
            if source.get("source_rule_ids"):
                return "consolidated_source_duplicate_not_admitted", [], ["same source Rule is audited from a consolidated archive and an individual package"]
            return "nested_or_consolidated_source_not_admitted", [], ["consolidated component state is not reachable from an XCCDF Rule definition"]
        if source["capability"].lower().startswith("sqlext"):
            return "intentional_exclusion", [], ["owner-excluded SQLEXT capability"]
        rule_rows = []
        for rule_id in source.get("source_rule_ids", []):
            rule_rows.extend((records_by_rule or {}).get((source["zip_sha256"], rule_id), []))
        if not source.get("source_rule_ids"):
            return "nested_or_consolidated_source_not_admitted", [], ["state is not reachable from an XCCDF Rule definition"]
        if not rule_rows:
            return "missing_provenance", [], ["reachable source Rule has no emitted Rule record"]
        if any(row.get("status") == "held" for row in rule_rows):
            reasons = sorted({row.get("reason", "") for row in rule_rows if row.get("status") == "held"})
            if any("source-invalid" in x.lower() for x in reasons):
                return "source_invalid", [], reasons
            return "unsupported_source_construct", [], reasons
        return "missing_provenance", [], ["emitted Rule record omits source State linkage"]
    candidates = []
    allowed_test_ids = {native_id("test", x, "-test") for x in source.get("source_test_ids", [])}
    for link in linked:
        assessment = assessments.get(link.get("assessment_id"))
        candidates.extend(output_predicates(assessment, source["native_field"], allowed_test_ids))
    # Include source constants in the exact operand comparison without making
    # the converter or host data an authority.
    for candidate in candidates:
        candidate["source_profile_proven"] = proven
    native_candidate_numeric = any(numeric_value(candidate.get("value")) for candidate in candidates)
    if source.get("source_datatype") == "string" and native_candidate_numeric and rule is None:
        return "unauthorized_cast", candidates, ["native numeric operand has no compatibility profile rule"]
    mismatches = []
    for candidate in candidates:
        mismatches.extend(compare_candidate(source, candidate, rule))
    if candidates and mismatches:
        return "semantic_mismatch", candidates, sorted(set(mismatches))
    if not candidates:
        return "missing_provenance", candidates, ["linked Rule has no matching native field predicate"]
    source_dt = source["source_datatype"]
    native_types = {x.lower() for x in source["native_datatypes"]}
    native_numeric = [x for x in candidates if numeric_value(x["value"])]
    native_string = [x for x in candidates if isinstance(x["value"], str)]
    numeric_capable = bool(native_types & {"integer", "float", "number"})
    if source_dt == "string" and numeric_capable and native_numeric and not proven:
        return "unauthorized_cast", candidates, ["native numeric operand lacks a complete profiled guard/cardinality proof"]
    if source_dt == "string" and numeric_capable:
        if native_numeric:
            return ("string_to_numeric_emitted_profiled" if proven else "string_to_numeric_without_profile_proof"), candidates, []
        if native_string:
            return ("profiled_guard_string_preserved" if proven else "string_preserved"), candidates, []
        return ("profiled_compatibility_held" if proven else "string_comparison_held_or_missing"), candidates, []
    if source_dt in NUMERIC and native_numeric:
        return "source_numeric_emitted_numeric", candidates, []
    if source_dt in NUMERIC and candidates:
        return "source_numeric_type_mismatch", candidates, []
    if source_dt == "string":
        return "string_non_numeric_field", candidates, []
    return "other", candidates, []


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--schema-root", required=True, type=Path)
    parser.add_argument("--pin-file", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    pin, mappings, by_state = load_profile(args.schema_root, args.pin_file)
    package_count, links, records_by_rule, assessments, package_status = load_output(args.output)
    all_records, errors = [], []
    for zip_path in sorted(args.input.glob("*.zip")):
        _, records, parse_errors = source_comparisons(zip_path, by_state)
        all_records.extend(records)
        errors.extend(parse_errors)
    counts = Counter()
    details = []
    for source in all_records:
        linked = links.get((source["zip_sha256"], source["state_id"]), [])
        classification, candidates, causes = classify(source, linked, assessments, records_by_rule, package_status)
        counts[classification] += 1
        rule = profile_rule_for(source)
        expected, parser_provenance = expected_operand(source, rule)
        details.append({
            **{k: source.get(k) for k in ("archive", "zip_sha256", "member", "state_id", "source_test_ids", "source_rule_ids", "capability", "source_field", "native_field", "source_datatype", "operation", "expected_native_operation", "value", "expected_native_value", "var_ref", "constant_variable", "source_entity_check", "source_check_existence", "source_var_check", "source_state_operator", "source_test_existence")},
            "native_datatypes": source["native_datatypes"], "classification": classification, "causes": causes,
            "mismatch_disposition": mismatch_disposition(classification, causes, linked),
            "linked_statuses": sorted({x.get("status", "") for x in linked}), "linked_rules": sorted({x.get("source_rule_id", "") for x in linked}),
            "native_candidates": candidates, "compatibility_rule": rule, "guard_proven": guard_proven(rule, source),
            "unlinked_cause": classification if not linked else "",
            "expected_native_operand": expected, "operand_provenance": parser_provenance,
            "comparison_level_provenance": {"source_archive_sha256": source["zip_sha256"], "source_state_id": source["state_id"], "source_test_ids": source.get("source_test_ids", []), "source_rule_ids": source.get("source_rule_ids", [])},
        })
    compat = [x for x in all_records if x["source_datatype"] == "string" and set(x["native_datatypes"]) & {"integer", "float", "number"}]
    mismatch_dispositions = Counter(x["mismatch_disposition"] for x in details if x["mismatch_disposition"])
    report = {
        "format": "scap-ng-tools/go-numeric-string-audit/2", "schema_version": pin.get("schema_version"),
        "canonical_sha": pin.get("canonical_sha"), "input_root": str(args.input), "output_root": str(args.output),
        "packages": package_count, "source_comparison_count": len(all_records), "classifications": dict(sorted(counts.items())),
        "numeric_capable_string_comparisons": len(compat), "linked_comparisons": sum(bool(links.get((x["zip_sha256"], x["state_id"]))) for x in all_records),
        "linked_numeric_capable_string_comparisons": sum(bool(links.get((x["zip_sha256"], x["state_id"]))) for x in compat),
        "unlinked_source_comparison_count": sum(not bool(links.get((x["zip_sha256"], x["state_id"]))) for x in all_records),
        "mismatch_dispositions": dict(sorted(mismatch_dispositions.items())),
        "unlinked_cause_counts": {cause: Counter(x["unlinked_cause"] for x in details if x["unlinked_cause"]).get(cause, 0) for cause in (
            "intentional_exclusion", "unsupported_source_construct", "missing_provenance",
            "converter_defect", "source_invalid", "consolidated_source_duplicate_not_admitted",
            "nested_or_consolidated_source_not_admitted")},
        "errors": errors, "details": sorted(details, key=lambda x: (x["archive"], x["state_id"], x["source_field"])),
        "qualification": "audit_only; no RI execution or semantic equivalence claim",
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({k: report[k] for k in ("packages", "source_comparison_count", "numeric_capable_string_comparisons", "classifications", "errors")}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
