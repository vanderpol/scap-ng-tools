"""XCCDF Rule-role conversion remains explicit and source-faithful."""
import xml.etree.ElementTree as ET
import unittest
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src/scap_ng_tools/converter/_v04_runtime"))

from scap_ng_tools.converter._v04_runtime.v04_direct_scap_source import (
    UnsupportedSource, effective_xccdf_role,
)

XCCDF = 'http://checklists.nist.gov/xccdf/1.2'


class RuleRoleTests(unittest.TestCase):
    def element(self, role_marker=None):
        rule = ET.Element(f'{{{XCCDF}}}Rule')
        if role_marker is not None:
            rule.set('role', role_marker)
        return rule

    def test_omitted_role_is_legacy_full(self):
        self.assertEqual(effective_xccdf_role(self.element()), 'full')

    def test_explicit_roles_are_preserved(self):
        for role in ('full', 'unscored', 'unchecked'):
            with self.subTest(role=role):
                self.assertEqual(effective_xccdf_role(self.element(role)), role)

    def test_unknown_or_empty_role_is_not_silently_coerced(self):
        for role in ('', 'future-role', ' Full '):
            with self.subTest(role=role), self.assertRaises(UnsupportedSource):
                effective_xccdf_role(self.element(role))

    def test_validated_override_takes_precedence(self):
        self.assertEqual(effective_xccdf_role(self.element('unscored'), override='full'), 'full')
        with self.assertRaises(UnsupportedSource):
            effective_xccdf_role(self.element(), override='future-role')


if __name__ == '__main__':
    unittest.main()

class ConvertedRuleRoleTests(unittest.TestCase):
    def test_manual_projection_carries_explicit_unscored_role(self):
        from scap_ng_tools.converter.manual04 import manual_rule
        OCIL = 'http://scap.nist.gov/schema/ocil/2'
        rule = ET.fromstring(
            f'<Rule xmlns="{XCCDF}" id="role-manual" role="unscored">'
            '<version>1</version><title>Role witness</title>'
            f'<check system="{OCIL}" selector="manual">'
            '<check-content>Review the source procedure.</check-content></check></Rule>')
        source = type('Source', (), {
            'nodes': {'benchmark': {'role-manual': rule}},
            'benchmark_component': 'benchmark', 'catalog': {}, 'components': {},
        })()
        documents, _ = manual_rule(source, rule, title='Role witness',
                                   rule_id='role-manual', assessment_id='role-assessment')
        native = documents['authoring/direct-slice/rules/role-manual.json']['rule']
        self.assertEqual(native['role'], 'unscored')
