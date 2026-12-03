"""Record-member policy must survive the shared authoring projection."""
import unittest
from copy import deepcopy

from scap_ng_tools.converter._v04_runtime.v04_direct_authoring_contract import test_requirement


class RecordAuthoringPolicyTests(unittest.TestCase):
    def test_record_policy_preserved_in_mixed_conditions(self):
        pair = {'values_found': 'one_or_more', 'values_matching': 'every'}
        record = {'record': {'records_found': 'one_or_more',
                             'records_matching': 'every',
                             'fields': {
                                 'name': {'equals': 'Administrator', **pair},
                                 'enabled': {'equals': True, **pair},
                                 'roles': {'equals': 'admin', 'values_found': 'one_or_more',
                                           'values_matching': 'exactly_one'},
                                 'missing': {'values_found': 'none'},
                             }}}
        source = {'items_found': 'one_or_more', 'items_satisfying': 'every',
                  'and': [{'fields': {'ordinary': {'equals': 1, **pair}}},
                          {'fields': {'result': record}}]}
        original = deepcopy(source)
        got = test_requirement(source)
        self.assertEqual(source, original)
        self.assertEqual(got['field_requirement'], pair)
        self.assertEqual(got['and'][0]['fields']['ordinary'], {'equals': 1})
        self.assertEqual(got['and'][1]['fields']['result'], record)

    def test_nested_record_inherits_nearest_complete_policy(self):
        outer = {'values_found': 'one_or_more', 'values_matching': 'every'}
        inner = {'values_found': 'exactly_one', 'values_matching': 'one_or_more'}
        source = {'items_found': 'one_or_more', 'items_satisfying': 'every',
                  'field_requirement': outer,
                  'fields': {'result': {'record': {
                      'records_found': 'one_or_more', 'records_matching': 'every',
                      'field_requirement': inner,
                      'fields': {'nested': {'record': {
                          'records_found': 'exactly_one', 'records_matching': 'every',
                          'fields': {'value': {'equals': 7}}
                      }}, 'absent': {'values_found': 'none'}}
                  }}}}
        got = test_requirement(source)
        fields = got['fields']['result']['record']['fields']
        self.assertEqual(fields['nested']['record']['fields']['value'],
                         {'equals': 7, **inner})
        self.assertEqual(fields['absent'], {'values_found': 'none'})

    def test_incomplete_member_override_rejected(self):
        source = {'items_found': 'one_or_more', 'items_satisfying': 'every',
                  'field_requirement': {'values_found': 'one_or_more', 'values_matching': 'every'},
                  'fields': {'result': {'record': {
                      'records_found': 'one_or_more', 'records_matching': 'every',
                      'fields': {'value': {'equals': 1, 'values_found': 'exactly_one'}}
                  }}}}
        with self.assertRaisesRegex(ValueError, 'incomplete field override'):
            test_requirement(source)

    def test_record_absence_unchanged(self):
        source = {'items_found': 'one_or_more', 'items_satisfying': 'every',
                  'fields': {'result': {'record': {'records_found': 'none'}}}}
        self.assertEqual(test_requirement(source)['fields'], source['fields'])
