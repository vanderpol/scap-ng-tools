import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location("audit_go_numeric_string", Path(__file__).parents[1] / "scripts" / "audit_go_numeric_string.py")
audit = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(audit)


def source(**overrides):
    row = {
        "zip_sha256": "zip", "state_id": "state", "source_test_ids": ["test"], "source_rule_ids": ["rule"],
        "capability": "windows.registry", "source_field": "value", "native_field": "value",
        "source_datatype": "string", "operation": "equals", "expected_native_operation": "equals",
        "value": "7", "var_ref": "", "constant_variable": None, "source_entity_check": "all",
        "source_check_existence": "at_least_one_exists", "source_var_check": "all",
        "source_state_operator": "and", "source_test_existence": "at_least_one_exists",
        "native_datatypes": ["string", "integer"],
        "guard_values": {"type": ["dword"]},
        "guard_operands": [{"native_field": "type", "operation": "equals", "entity_check": "all", "check_existence": "at_least_one_exists", "var_check": "all"}],
        "compatibility": [{
            "field": "value", "source_datatypes": ["string"], "native_datatype": "integer",
            "guard_field": "type", "guard_values": ["dword"], "operations": ["equals"],
            "parser": "canonical_unsigned_decimal", "bits": 32,
            "state_operators": ["and"], "test_existence": ["at_least_one_exists"],
            "guard_entity_checks": ["all"], "guard_existence": ["at_least_one_exists"], "guard_var_checks": ["all"],
            "value_entity_checks": ["all"], "value_existence": ["at_least_one_exists"], "literal_variable_checks": ["all"],
        }],
    }
    row.update(overrides)
    return row


def candidate(value=7, operation="equals", guard_value="dword"):
    return [{
        "test_id": audit.native_id("test", "test", "-test"), "operation": operation, "value": value,
        "predicate": {operation: value},
        "all_fields": {"value": {operation: value}, "type": {"equals": guard_value}},
        "require": {"item_requirement": {"items_found": "one_or_more"}},
    }]


def test_wrong_operand_is_detected():
    row = source()
    classification, _, causes = audit.classify(row, [{"status": "converted", "source_rule_id": "rule", "assessment_id": "a"}], {"a": {"assessment": {"tests": {audit.native_id("test", "test", "-test"): {"require": {"item_requirement": {"items_found": "one_or_more"}, "fields": {"value": {"equals": 8}, "type": {"equals": "dword"}}}}}}}}, {})
    assert classification == "semantic_mismatch"
    assert "operand_mismatch" in causes


def test_invalid_guard_blocks_cast_credit():
    row = source(source_state_operator="or")
    classification, _, causes = audit.classify(row, [{"status": "converted", "source_rule_id": "rule", "assessment_id": "a"}], {"a": {"assessment": {"tests": {audit.native_id("test", "test", "-test"): {"require": {"item_requirement": {"items_found": "one_or_more"}, "fields": {"value": {"equals": 7}, "type": {"equals": "dword"}}}}}}}}, {})
    assert classification == "unauthorized_cast"
    assert causes


def test_unauthorized_cast_is_detected_without_profile_rule():
    row = source(compatibility=[], guard_values={})
    classification, _, _ = audit.classify(row, [{"status": "converted", "source_rule_id": "rule", "assessment_id": "a"}], {"a": {"assessment": {"tests": {audit.native_id("test", "test", "-test"): {"require": {"item_requirement": {"items_found": "one_or_more"}, "fields": {"value": {"equals": 7}}}}}}}}, {})
    assert classification == "unauthorized_cast"


def test_wrong_operation_is_detected():
    row = source()
    classification, _, causes = audit.classify(row, [{"status": "converted", "source_rule_id": "rule", "assessment_id": "a"}], {"a": {"assessment": {"tests": {audit.native_id("test", "test", "-test"): {"require": {"item_requirement": {"items_found": "one_or_more"}, "fields": {"value": {"less_than": 7}, "type": {"equals": "dword"}}}}}}}}, {})
    assert classification == "semantic_mismatch"
    assert "operation_mismatch" in causes


def test_missing_source_linkage_is_not_converted():
    row = source()
    classification, _, causes = audit.classify(row, [], {}, {}, {})
    assert classification == "missing_provenance"
    assert causes


def test_noncanonical_numeric_literal_is_reported():
    row = source(value="01")
    classification, _, causes = audit.classify(row, [{"status": "converted", "source_rule_id": "rule", "assessment_id": "a"}], {"a": {"assessment": {"tests": {audit.native_id("test", "test", "-test"): {"require": {"item_requirement": {"items_found": "one_or_more"}, "fields": {"value": {"equals": 1}, "type": {"equals": "dword"}}}}}}}}, {})
    assert classification == "semantic_mismatch"
    assert "operand_mismatch" in causes


def test_out_of_range_numeric_literal_is_reported():
    row = source(value="4294967296")
    classification, _, causes = audit.classify(row, [{"status": "converted", "source_rule_id": "rule", "assessment_id": "a"}], {"a": {"assessment": {"tests": {audit.native_id("test", "test", "-test"): {"require": {"item_requirement": {"items_found": "one_or_more"}, "fields": {"value": {"equals": 4294967296}, "type": {"equals": "dword"}}}}}}}}, {})
    assert classification == "semantic_mismatch"
    assert "operand_mismatch" in causes


def test_boolean_lexical_operand_is_compared_as_boolean():
    row = source(source_datatype="boolean", value="false", compatibility=[], native_datatypes=["boolean"])
    candidate_row = candidate(value=False)
    assert audit.compare_candidate(row, candidate_row[0], None) == []


def test_invalid_boolean_lexical_operand_is_not_coerced():
    row = source(source_datatype="boolean", value="0", compatibility=[], native_datatypes=["boolean"])
    candidate_row = candidate(value=False)
    assert "operand_mismatch" in audit.compare_candidate(row, candidate_row[0], None)


def test_float_lexical_operand_is_compared_as_number():
    row = source(source_datatype="float", value="10.0", compatibility=[], native_datatypes=["number"])
    candidate_row = candidate(value=10)
    assert audit.compare_candidate(row, candidate_row[0], None) == []


def test_schema_crosswalk_operand_is_compared_after_mapping():
    row = source(source_datatype="string", value="reg_dword", expected_native_value="dword", compatibility=[], native_datatypes=["string"])
    candidate_row = candidate(value="dword")
    assert audit.compare_candidate(row, candidate_row[0], None) == []


def test_hold_mismatch_is_not_reported_as_converter_defect():
    assert audit.mismatch_disposition("semantic_mismatch", ["guard_operation_mismatch"], [{"status": "converted_with_hold"}]) == "legitimate_conversion_hold"


def test_fully_converted_mismatch_is_defect_candidate():
    assert audit.mismatch_disposition("semantic_mismatch", ["operand_mismatch"], [{"status": "converted"}]) == "converter_defect_candidate"


def test_invalid_typed_lexical_value_gets_explicit_source_disposition():
    row = source(source_datatype="boolean", value="0", compatibility=[], native_datatypes=["boolean"])
    assert "source_invalid_lexical" in audit.compare_candidate(row, candidate(value=False)[0], None)
