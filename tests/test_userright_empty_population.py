"""Source-shape regression tests for empty Windows user-right assignments."""
import sys
from pathlib import Path
import unittest
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src" / "scap_ng_tools" / "converter" / "_v04_runtime"))
from v04_direct_converter import AssessmentConverter
from v04_direct_scap_source import OVAL


WINDOWS = OVAL + "#windows"
MAPPING = {
    "capability": "windows.userright",
    "source": {"namespace": WINDOWS, "test": "userright_test",
                "object": "userright_object", "state": "userright_state"},
    "native": {
        "test_source": {"kind": "object"},
        "selector_map": {"userright": "userright"},
        "state_field_map": {"trustee_name": "trustee_name"},
        "field_datatypes": {"trustee_name": ["string"]},
    },
}


class Source:
    def __init__(self, state):
        self.nodes = {"component": {
            "obj": ET.fromstring(f'<userright_object xmlns="{WINDOWS}" id="obj"><userright>RIGHT</userright></userright_object>'),
            "state": state,
        }}

    def node(self, component, identifier, _kind):
        return self.nodes[component][identifier]

    def object_uses(self, _component, _identifier, _kind):
        return {}


def convert(state_xml, *, check_existence=None, state_operator=None):
    state = ET.fromstring(state_xml)
    source = Source(state)
    attrs = 'check="all"'
    if check_existence is not None:
        attrs += f' check_existence="{check_existence}"'
    if state_operator is not None:
        attrs += f' state_operator="{state_operator}"'
    test = ET.fromstring(
        f'<userright_test xmlns="{WINDOWS}" id="tst" {attrs}>'
        '<object object_ref="obj"/><state state_ref="state"/></userright_test>')
    visitor = AssessmentConverter(source, "component", [MAPPING], human_compact=False)
    visitor.same_family = lambda *_args: None
    visitor.reference = lambda identifier, kind: (
        {"fields": {"trustee_name": {"equals": "", "values_found": "one_or_more", "values_matching": "every"}}}
        if kind == "state" else {"capability": "windows.userright"})
    result = visitor.convert_test(test)
    return visitor.tests[result["test"]], visitor.conversion_warnings


class EmptyUserRightPopulationTests(unittest.TestCase):
    def test_empty_trustee_state_allows_authoritative_empty_population(self):
        test, warnings = convert(
            f'<userright_state xmlns="{WINDOWS}" id="state"><trustee_name/></userright_state>')
        self.assertEqual(test["require"]["item_requirement"]["items_found"], "zero_or_more")
        self.assertEqual(test["require"]["item_requirement"]["items_satisfying"], "every")
        self.assertEqual(warnings[-1]["code"], "oval_userright_empty_trustee_allows_empty_population")

    def test_assigned_trustee_state_keeps_required_population(self):
        test, warnings = convert(
            f'<userright_state xmlns="{WINDOWS}" id="state"><trustee_name>Administrators</trustee_name></userright_state>')
        self.assertEqual(test["require"]["item_requirement"]["items_found"], "one_or_more")
        self.assertFalse(any(w["code"] == "oval_userright_empty_trustee_allows_empty_population" for w in warnings))

    def test_multi_state_test_is_not_rewritten(self):
        test, warnings = convert(
            f'<userright_state xmlns="{WINDOWS}" id="state"><trustee_name/></userright_state>',
            state_operator="OR")
        self.assertEqual(test["require"]["item_requirement"]["items_found"], "one_or_more")
        self.assertFalse(any(w["code"] == "oval_userright_empty_trustee_allows_empty_population" for w in warnings))

    def test_explicit_only_one_existence_is_not_rewritten(self):
        test, warnings = convert(
            f'<userright_state xmlns="{WINDOWS}" id="state"><trustee_name/></userright_state>',
            check_existence="only_one_exists")
        self.assertEqual(test["require"]["item_requirement"]["items_found"], "exactly_one")
        self.assertFalse(any(w["code"] == "oval_userright_empty_trustee_allows_empty_population" for w in warnings))


if __name__ == "__main__":
    unittest.main()
