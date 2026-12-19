#!/usr/bin/env python3
"""Fresh direct-0.4 experiment: pinned SCAP -> an explicitly partial automated subset.

Conversion uses current capability metadata, not old NG renderers or IRs.
Public validation, compilation and independent proof are separate commands.
"""
import argparse
from contextlib import contextmanager, nullcontext
from copy import deepcopy
import json
from pathlib import Path
import re
import time
import zipfile

from v04_direct_scap_source import (
    SourceModel, UnsupportedSource, OVAL, XCCDF, attributes, digest, ensure,
    local_name, native_identifier, source_native_identifier, benchmark_native_identifier,
    artifact_filename, effective_xccdf_role, xml_identity,
)

from v04_direct_datatypes import SOURCE_TYPES, SPECIAL_TYPES, native_datatype, literal, comparison

ROOT = Path(__file__).resolve().parents[1]
SUPPORT = json.loads(Path(__file__).with_name('v04_direct_capabilities.json').read_text())
CAPABILITIES = tuple(SUPPORT['enabled'])
DEPRECATED_SOURCE_TESTS = {
    f"{{{row['namespace']}}}{row['name']}": row
    for row in SUPPORT.get('deprecated_source_tests', [])
}
DEPRECATED_SOURCE_OBJECTS = {
    f"{{{row['namespace']}}}{row['name']}": row
    for row in SUPPORT.get('deprecated_source_objects', [])
}
ensure(SUPPORT['specification_version'] == '0.4.1' and len(CAPABILITIES) == len(set(CAPABILITIES)),
       'invalid direct capability activation registry')
EXISTENCE = {'at_least_one_exists': 'one_or_more', 'none_exist': 'none',
             'only_one_exists': 'exactly_one', 'any_exist': 'zero_or_more'}
FIELD_EXISTENCE = {**EXISTENCE, 'all_exist': 'every'}
MATCHING = {'all': 'every', 'at least one': 'one_or_more', 'none satisfy': 'none', 'none exist': 'none', 'only one': 'exactly_one'}
COMPARISONS = {'equals': 'equals', 'not equal': 'not_equal', 'pattern match': 'matches_regex',
               'case insensitive equals': 'case_insensitive_equals', 'less than': 'less_than',
               'greater than': 'greater_than', 'greater than or equal': 'greater_than_or_equal',
               'less than or equal': 'less_than_or_equal',
               'case insensitive not equal': 'case_insensitive_not_equal',
               'subset of': 'subset_of', 'superset of': 'superset_of',
               'bitwise and': 'bitwise_and', 'bitwise or': 'bitwise_or'}
SET_OPERATORS = {'UNION': 'union', 'INTERSECTION': 'intersection', 'COMPLEMENT': 'difference'}
_REGEX_META = set('.^$*+?{}[]\\|()')
_LITERAL_FUNCTION_MAX_VALUES = 4096
_LITERAL_FUNCTION_MAX_BYTES = 1 << 20


def escape_regex_literal(value):
    """Escape exactly the Perl/OVAL regular-expression metacharacters."""
    return ''.join('\\' + character if character in _REGEX_META else character
                   for character in value)


def glob_to_regex_literal(pattern, *, glob_noescape=False):
    """Lower one literal OVAL 5.12.3 glob to its anchored Perl-style regex.

    This is intentionally a literal-only adapter.  Dynamic components remain
    unsupported because SCAP-NG 0.4.1 has no glob function expression.  The
    conversion preserves slash boundaries, hidden-name guards, bracket
    classes, and OVAL's ``glob_noescape`` backslash rule.
    """
    result = ['^']
    segment_start = True
    index = 0
    while index < len(pattern):
        character = pattern[index]
        if character == '/':
            result.append('/')
            segment_start = True
            index += 1
            continue
        if segment_start:
            escaped_dot = (character == '\\' and index + 1 < len(pattern)
                           and pattern[index + 1] == '.')
            if character != '.' and not escaped_dot:
                result.append('(?=[^\\.])')
            segment_start = False
        if character == '\\' and not glob_noescape:
            index += 1
            if index == len(pattern):
                result.append('\\\\')
                break
            result.append(escape_regex_literal(pattern[index]))
            index += 1
            continue
        if character == '\\' and glob_noescape:
            result.append('\\\\')
            index += 1
            continue
        if character == '*':
            result.append('[^/]*')
            index += 1
            continue
        if character == '?':
            result.append('[^/]')
            index += 1
            continue
        if character == '[':
            # Preserve POSIX classes such as [[:digit:]] while rejecting an
            # unterminated class as the OVAL function does.
            nested = 0
            cursor = index + 1
            closed = False
            while cursor < len(pattern):
                if pattern[cursor] == '[':
                    nested += 1
                elif pattern[cursor] == ']':
                    if nested:
                        nested -= 1
                    else:
                        closed = True
                        break
                cursor += 1
            ensure(closed, 'invalid glob_to_regex bracket expression')
            result.append(pattern[index:cursor + 1])
            index = cursor + 1
            continue
        result.append(('\\' + character) if character in _REGEX_META else character)
        index += 1
    result.append('$')
    return ''.join(result)


def legacy_wmi_selected_field(wql):
    """Return the one projected field permitted by legacy OVAL WMI."""
    match = re.fullmatch(r'\s*select\s+([A-Za-z_][A-Za-z0-9_]*)\s+from\s+\S+.*', wql or '', re.IGNORECASE | re.DOTALL)
    ensure(match is not None, 'legacy WMI query is not a single named field projection')
    return match.group(1)


def legacy_wmi_record_predicate(element, field, visitor):
    """Adapt one legacy scalar result State to the existing WMI record State."""
    attributes(element, {'id', 'version', 'comment', 'operator'})
    children = list(element)
    ensure(len(children) == 1 and local_name(children[0]) == 'result' and not len(children[0]),
           'legacy WMI State requires exactly one scalar result')
    child = children[0]
    value = visitor.predicate(child, visitor._wmi_mapping, record_field=True)
    found = element.get('check_existence', 'at_least_one_exists')
    matching = element.get('entity_check', 'all')
    ensure(found in FIELD_EXISTENCE and found != 'none_exist' and matching in MATCHING,
           'legacy WMI State record absence/quantifier outside bounded proof')
    return {'fields': {'result': {'record': {
        'records_found': FIELD_EXISTENCE[found],
        'records_matching': MATCHING[matching],
        'fields': {field: value}}}}}


def native_items_found(source_value):
    """Lower the OVAL Test population to the native 0.4 cardinality."""
    ensure(source_value in EXISTENCE or source_value == 'all_exist',
           f'unsupported Test existence: {source_value}')
    # SCAP-NG 0.4 has no synthetic absent Items. Its approved contract maps
    # OVAL all_exist and at_least_one_exists to one_or_more; source spelling
    # remains available through the binding provenance emitted for recovery.
    return 'one_or_more' if source_value == 'all_exist' else EXISTENCE[source_value]


def userright_empty_trustee_state(source, component_id, state_refs):
    """Identify OVAL's generic "no user-right assignment" State shape.

    The Windows ``userright_state`` grammar uses an empty ``trustee_name``
    entity to ask whether the selected right has no assigned trustee.  That
    assertion is true for a complete empty Item population: requiring a
    synthetic Item would turn an authoritative empty collection into FALSE.
    Keep this narrowly tied to the typed source shape (one empty trustee
    entity), rather than changing all ``all_exist`` or all empty fields.
    """
    if len(state_refs) != 1:
        return False
    state = source.node(component_id, state_refs[0], 'state')
    if local_name(state) != 'userright_state' or len(state) != 1:
        return False
    trustee = state[0]
    return (local_name(trustee) == 'trustee_name' and not trustee.attrib and
            not (trustee.text or '').strip())


def load_mappings():
    mappings = [json.loads((ROOT / f'schema/capability-mappings/supported/{name}.json').read_text())
                for name in CAPABILITIES]
    ensure(all(mapping['specification_version'] == '0.4.1' for mapping in mappings), 'mapping version mismatch')
    ensure(all((mapping['source']['namespace'].rsplit('#', 1)[-1] in ('independent', 'linux', 'unix', 'windows', 'macos') or
                mapping['capability'].startswith('solaris.') or
                mapping['capability'] in {'iosxe.line', 'iosxe.global'})
               for mapping in mappings), 'capability outside approved direct-converter scope')
    return mappings


def logical_condition(operator, children):
    ensure(operator in ('AND', 'OR', 'ONE', 'XOR') and children, f'unsupported/empty logical operator: {operator}')
    # A sole AND/OR operand preserves all six results; no two-valued rewrites.
    return children[0] if len(children) == 1 and operator in ('AND', 'OR') else {operator.lower(): children}


class AssessmentConverter:
    """One typed recursive visitor per component/Assessment, with explicit caches.

    References return native dictionaries/literal arrays, never an intermediate
    representation. `used` is external provenance; other containers are native
    declarations. Cached values are copied so a consumer cannot mutate a peer.
    """
    def __init__(self, source, component_id, mappings, *, canonical_variable_functions=False,
                 human_compact=True, native_recovery=False):
        self.source, self.component_id, self.mappings = source, component_id, mappings
        # Opt-in migration probe only. Production output and source-proof paths
        # retain their current syntax until coordinated compiler migration.
        self.canonical_variable_functions = canonical_variable_functions
        self.preserve_source_variables = False
        # Never emit candidate syntax against a historical frozen schema.
        self.native_specification_version = '0.4.1'  # sole supported native authoring contract
        # Recovery candidates are opt-in until their changed golden deltas are
        # owner-accepted; the historical default remains byte-compatible.
        self.native_recovery = native_recovery
        # Opt-in authoring projection; a new program digest needs fresh review.
        self.human_compact = human_compact
        self.human_compaction = []
        self.active, self.cache, self.used = set(), {}, {}
        self.native_names = {}
        self.tests, self.variables, self.shared_objects = {}, {}, {}
        # Native constants materialized from a finite OVAL Variable Object Set
        # are not source Variable declarations. Keep their source Object and
        # constant-Variable lineage explicit for independent parity tooling.
        self.synthetic_variables = []
        self.inlined_variables = []
        self.enum_projection_cache = {}
        self.object_uses = None
        self.selector_equivalences = []
        self.enum_variable_copies = {}
        self.enum_variable_equivalences = []
        # Source OVAL Object Sets can contain several logical Items.  The
        # canonical variable.value Test shape has one Variable-backed Item,
        # so a finite UNION is lowered to child Tests plus a native Evaluate
        # expression rather than flattening the operands into one population.
        self.expanded_set_tests = []
        self._expanding_variable_set = False
        self.conversion_warnings = []
        self.bound_exports, self.inputs, self.policy_parameters, self.input_bindings = {}, {}, {}, {}

    def capability(self, element, kind):
        deprecated = (DEPRECATED_SOURCE_TESTS.get(element.tag) if kind == 'test'
                      else DEPRECATED_SOURCE_OBJECTS.get(element.tag) if kind == 'object'
                      else None)
        if deprecated:
            reinstated = next((row for row in SUPPORT.get('reinstated_source_tests', [])
                               if row.get('namespace') == element.tag[1:].split('}', 1)[0]
                               and row.get('name') == local_name(element)), None)
            if reinstated and kind == 'test':
                self.conversion_warnings.append({
                    'code': 'oval_deprecated_source_reinstated_scope',
                    'source_capability': reinstated['name'],
                    'source_schema_status': reinstated['source_schema_status'],
                    'reinstatement': reinstated['reinstatement'],
                    'reinstatement_commit': reinstated['reinstatement_commit'],
                    'scope': reinstated['scope'],
                    'scanner_evaluated': False,
                })
            else:
                raise UnsupportedSource(
                    f"deprecated source capability: {deprecated['name']} "
                    f"(OVAL {deprecated['since']}; {deprecated['reason']})")
        matches = [mapping for mapping in self.mappings if element.tag ==
                   f'{{{mapping["source"]["namespace"]}}}{mapping["source"].get(kind)}']
        if not matches and self.native_recovery and element.tag == f'{{{OVAL}#windows}}wmi_{kind}':
            # OVAL 5.12.3 legacy wmi_* has the same namespace/query selectors
            # as wmi57_*, but its scalar result must be wrapped as a named
            # record member.  Keep this alias opt-in and fail closed elsewhere.
            matches = [mapping for mapping in self.mappings
                       if mapping['capability'] == 'windows.wmi.query']
        ensure(len(matches) == 1, f'unsupported {kind} capability: {element.tag}')
        return matches[0]

    def native_name(self, element, suffix, title=None):
        identifier = native_identifier(element, suffix, title)
        # Resolve ambiguous source comments from source semantics, before the
        # first reference is allocated. Cache only the immutable node index;
        # SourceModel.index replaces that index and invalidates this cache.
        nodes = getattr(self.source, 'nodes', {}).get(self.component_id, {})
        if self.native_recovery and nodes and suffix in ('object', 'test', 'variable'):
            from collections import Counter
            cache = getattr(self.source, '_native_name_census', {})
            entry = cache.get((self.component_id, suffix))
            if entry is None or entry[0] is not nodes:
                peers = [n for n in nodes.values() if local_name(n).endswith('_' + suffix)]
                counts = Counter(native_identifier(n, suffix) for n in peers)
                entry = (nodes, counts); cache[(self.component_id, suffix)] = entry
                self.source._native_name_census = cache
            if entry[1][identifier] > 1:
                values = [(n.text or '').strip() for n in element.iter()
                          if not len(n) and (n.text or '').strip()]
                controls = [value for n in element.iter() if n is not element
                            for key, value in sorted(n.attrib.items())
                            if key not in ('id', 'version', 'comment') and not key.endswith('_ref')]
                if values:
                    # The shortened ambiguous comment lost distinguishing
                    # targets. Name the source kind, controls and target instead.
                    identifier = native_identifier(element, suffix,
                        ' '.join([local_name(element), *controls, *values]))
        original = element.get('id')
        ensure(isinstance(original, str) and original, 'source node lacks identity for native naming')
        key = suffix, identifier
        if key in self.native_names and self.native_names[key] != original:
            # Readable comments are not identities. If the source-derived
            # descriptor is ambiguous (including identical comments,
            # controls, and values), append a deterministic source-ID token.
            # This is required in the production path too: native_recovery is
            # an authoring mode, not a license for two source Tests to alias.
            token = digest(original)[:10]
            stem = identifier.removesuffix('-' + suffix)
            budget = 64 - len(suffix) - len(token) - 2
            ensure(budget >= 1, 'native identity discriminator exceeds identifier budget')
            identifier = stem[:budget].rstrip('-') + '-' + token + '-' + suffix
            key = suffix, identifier
        ensure(key not in self.native_names or self.native_names[key] == original,
               f'native {suffix} name collision {identifier}: {self.native_names.get(key)} vs {original}')
        self.native_names[key] = original
        return identifier

    def reference(self, identifier, kind):
        if self.object_uses is None:
            self.object_uses = self.source.object_uses(self.component_id, identifier, kind)
        key = kind, identifier
        ensure(key not in self.active, f'cyclic {kind} dependency: {identifier}')
        if key in self.cache:
            return deepcopy(self.cache[key])
        element = self.source.node(self.component_id, identifier, kind)
        permitted = {'definition': {'class'}, 'test': {'check', 'check_existence', 'state_operator'},
                     'object': set(), 'state': {'operator'}, 'variable': {'datatype'}}
        attributes(element, {'id', 'version', 'comment'} | permitted[kind])
        if kind in ('definition', 'variable'):
            ensure(element.tag.startswith(f'{{{OVAL}}}'), 'Definition/Variable namespace mismatch')
        self.active.add(key)
        self.used[identifier] = {'kind': kind, 'sha256': digest(xml_identity(element))}
        tokens=[]
        def datatype_tokens(node,path=()):
            if 'datatype' in node.attrib:
                tokens.append({'path':list(path),'qname':node.tag,'token':node.get('datatype'),
                               'entity_sha256':digest(xml_identity(node))})
            for i,child in enumerate(node):datatype_tokens(child,(*path,i))
        datatype_tokens(element)
        if tokens:self.used[identifier]['original_datatype_tokens']=tokens
        try:
            result = getattr(self, 'convert_' + kind)(element)
            if (kind == 'variable' and local_name(element) == 'constant_variable' and
                    isinstance(result, list)):
                # Standalone source parity needs to distinguish a constant
                # Variable intentionally inlined into a predicate/function
                # from a dropped declaration. This records lineage only; it
                # does not alter the native expression or claim equivalence.
                if identifier not in self.inlined_variables:
                    self.inlined_variables.append(identifier)
            self.cache[key] = result
            return deepcopy(result)
        finally:
            self.active.remove(key)

    def convert_definition(self, element):
        criteria = element.findall(f'{{{OVAL}}}criteria')
        ensure(len(criteria) == 1, 'one Definition criteria boundary required')
        return self.criteria(criteria[0])

    def criteria(self, element):
        attributes(element, {'operator', 'comment', 'negate'})
        ensure(element.get('negate', 'false') in ('true', 'false'), 'unsupported negate lexical')
        children = []
        for child in element:
            if child.tag == f'{{{OVAL}}}criteria':
                value = self.criteria(child)
            else:
                kind = {'criterion': 'test', 'extend_definition': 'definition'}.get(local_name(child))
                ensure(kind and child.tag == f'{{{OVAL}}}{local_name(child)}', 'unsupported criteria child')
                attributes(child, {kind + '_ref', 'comment', 'negate'})
                value = self.reference(child.get(kind + '_ref'), kind)
                ensure(child.get('negate', 'false') in ('true', 'false'), 'unsupported negate lexical')
                if child.get('negate') == 'true':
                    value = {'not': value}
            children.append(value)
        value = logical_condition(element.get('operator', 'AND'), children)
        return {'not': value} if element.get('negate') == 'true' else value

    def resolve_test_capability(self, element):
        """Resolve a Test's executable capability from its typed references.

        OVAL source files occasionally use the wrong platform Test element
        around an Object/State pair.  The source grammar makes the referenced
        Object and State declarations authoritative for acquisition and
        comparison semantics; when every direct State has the same capability
        as the Object, using that capability is lossless and generic.  This is
        deliberately narrower than accepting arbitrary cross-capability
        references: a missing reference, a mixed pair, or a deprecated Test
        remains a fail-closed source disposition.  Object filters are checked
        later by the normal same-family path and therefore do not get this
        fallback.
        """
        original = None
        original_error = None
        try:
            original = self.capability(element, 'test')
        except UnsupportedSource as error:
            # A deprecated Test is an explicit source disposition, not an
            # accidental wrapper typo that the typed references may override.
            if str(error).startswith('deprecated source capability:'):
                raise
            original_error = error

        test_namespace = element.tag[1:].split('}', 1)[0] if element.tag.startswith('{') else ''
        object_refs = [child.get('object_ref') for child in element
                       if local_name(child) == 'object' and
                       child.tag == f'{{{test_namespace}}}object']
        state_refs = [child.get('state_ref') for child in element
                      if local_name(child) == 'state' and
                      child.tag == f'{{{test_namespace}}}state']
        # OVAL existence is evaluated before State references.  In particular,
        # ``none_exist`` deliberately need not resolve a State graph (and a
        # source fixture may omit that unreachable node), so preserve the
        # ordinary mapping path rather than turning an absence check into a
        # capability-inference dependency.
        if element.get('check_existence', 'at_least_one_exists') == 'none_exist':
            if original is not None:
                return original
            raise original_error or UnsupportedSource('none_exist Test has no executable capability mapping')
        # A malformed or state-less Test must retain the ordinary mapping/error
        # path; this fallback only applies to a complete Object/State pair.
        if len(object_refs) != 1 or not state_refs or any(not ref for ref in (*object_refs, *state_refs)):
            if original is not None:
                return original
            raise original_error or UnsupportedSource('Test has no typed Object/State capability pair')

        object_id = object_refs[0]
        object_node = self.source.node(self.component_id, object_id, 'object')
        object_mapping = self.capability(object_node, 'object')
        state_mappings = []
        for state_id in state_refs:
            state_node = self.source.node(self.component_id, state_id, 'state')
            state_mappings.append(self.capability(state_node, 'state'))
        capabilities = {object_mapping['capability'],
                        *(mapping['capability'] for mapping in state_mappings)}
        if len(capabilities) != 1:
            if original is not None:
                return original
            raise original_error or UnsupportedSource(
                'Object/State capability mismatch: ' + ', '.join(sorted(capabilities)))
        inferred = object_mapping
        if original is not None and original['capability'] == inferred['capability']:
            return original
        warning = {
            'code': 'oval_test_capability_inferred_from_object_state',
            'source_test': element.get('id'),
            'source_test_sha256': digest(xml_identity(element)),
            'source_test_element': local_name(element),
            'source_test_capability': original['capability'] if original else None,
            'inferred_capability': inferred['capability'],
            'source_object': object_id,
            'source_object_element': local_name(object_node),
            'source_object_sha256': digest(xml_identity(object_node)),
            'source_state_refs': state_refs,
            'source_state_elements': [local_name(self.source.node(self.component_id, state_id, 'state'))
                                      for state_id in state_refs],
            'source_state_sha256': [digest(xml_identity(self.source.node(self.component_id, state_id, 'state')))
                                    for state_id in state_refs],
            'semantic_basis': 'typed Object and all direct State references share one authoritative capability',
            'source_test_resolution_error': str(original_error) if original_error else None,
            'scanner_evaluated': False,
        }
        self.conversion_warnings.append(warning)
        return inferred

    def convert_test(self, element):
        mapping = self.resolve_test_capability(element)
        if mapping['native'].get('fixed_result') is not None:
            ensure(mapping['native']['fixed_result'] == 'unknown' and
                   mapping['native'].get('test_source', {}).get('kind') == 'none' and not len(element),
                   'unsupported fixed-result Test shape')
            ensure(element.get('check') in MATCHING and
                   element.get('check_existence', 'at_least_one_exists') in set(EXISTENCE) | {'all_exist'},
                   'invalid fixed-result source controls')
            # OVAL unknown_test always returns unknown; its required legacy
            # count attributes do not govern that result. The approved native
            # grammar still requires this uniform structured requirement.
            identifier = self.native_name(element, 'test')
            self.tests[identifier] = {'test_title': element.get('comment', ''), 'capability': mapping['capability'],
                'require': {'item_requirement': {'items_found': 'one_or_more'}},
                'reported_elements': 'all'}
            return {'test': identifier}
        # Reference wrappers belong to the source Test's namespace.  The
        # inferred capability may intentionally come from a different Object/State
        # namespace when the wrapper element was mistyped.
        test_namespace = element.tag[1:].split('}', 1)[0] if element.tag.startswith('{') else ''
        objects = element.findall(f'{{{test_namespace}}}object')
        ensure(len(objects) == 1, 'one Test Object required')
        found = element.get('check_existence', 'at_least_one_exists')
        conditions = []
        state_refs = []
        self._wmi_legacy_fields = {}
        self._wmi_mapping = mapping
        object_id = objects[0].get('object_ref')
        object_source = self.source.node(self.component_id, object_id, 'object')
        self._variable_result_datatype = ""
        # OVAL evaluates the Test check over logical Items produced by an
        # Object Set.  Flattening a UNION of Variable Objects into one
        # Variable Item loses that boundary (for example [0] and [1,2,3]
        # become [0,1,2,3]) and changes `only one`/`all` semantics.  The
        # active 0.4.1 grammar can represent the same boundary as child
        # Tests and one shared Evaluate expression, with no schema extension.
        if (mapping['capability'] == 'variable.value' and
                local_name(object_source) == 'variable_object' and
                not self._expanding_variable_set):
            expanded = self.expand_static_variable_set_test(element, mapping, object_source)
            if expanded is not None:
                return expanded
        if mapping['capability'] == 'variable.value' and local_name(object_source) == 'variable_object':
            variable_refs = [child.text.strip() for child in object_source
                             if local_name(child) == 'var_ref' and (child.text or '').strip()]
            if len(variable_refs) == 1:
                variable_source = self.source.node(self.component_id, variable_refs[0], 'variable')
                if variable_source.get('datatype') == 'int' or any(local_name(child) == 'time_difference'
                                                                    for child in variable_source):
                    self._variable_result_datatype = 'int'
        preserve_object_graph_variables = any(
            local_name(node) in ('set', 'filter') for node in object_source.iter())
        if local_name(object_source) == 'wmi_object':
            wql = next((child.text for child in object_source
                        if local_name(child) == 'wql'), None)
            field = legacy_wmi_selected_field(wql)
            # Establish the projection before State references are evaluated.
            self._wmi_legacy_fields = {child.get('state_ref'): field
                                       for child in element if local_name(child) == 'state'}
            self.conversion_warnings.append({
                'code': 'legacy_wmi_migrated_to_wmi_query',
                'source_test': element.get('id'),
                'source_object': object_id,
                'source_states': sorted(self._wmi_legacy_fields),
                'selected_field': field,
                'source_test_sha256': digest(xml_identity(element)),
                'source_object_sha256': digest(xml_identity(object_source)),
                'mapping': 'windows.wmi.query',
                'semantic_basis': 'OVAL legacy wmi selects exactly one named simple field; native wmi query returns a record with that named field',
                'independent_static_proof': 'UNPROVED',
                'scanner_evaluated': False,
            })
        with (self.source_variable_scope() if preserve_object_graph_variables else nullcontext()):
            for child in element:
                kind = local_name(child)
                # OVAL Test notes are descriptive metadata, not execution
                # children. Preserve them in source provenance but do not
                # reject otherwise executable Tests that carry notes.
                if kind == 'notes':
                    continue
                ensure(kind in ('object', 'state') and child.tag == f'{{{test_namespace}}}{kind}', 'Test child namespace/shape')
                attributes(child, {kind + '_ref'})
                ensure(not len(child), 'Test reference has children')
                if kind == 'state':
                    state_refs.append(child.get('state_ref'))
                    # No Item can satisfy a none_exist Test. OVAL resolves
                    # existence before State matching, so do not execute or
                    # require the State graph merely to lower the absence
                    # result. This applies in both production and recovery
                    # conversion; native_recovery must not change source
                    # semantics.
                    if found != 'none_exist':
                        self.same_family(child.get('state_ref'), 'state', mapping)
                        conditions.append(self.reference(child.get('state_ref'), 'state'))
        # Native 0.4.1's item_requirement explicitly maps OVAL all_exist to
        # one_or_more.  The canonical contract has no synthetic
        # does-not-exist Items, so the source spelling is retained in the
        # source-test provenance below while the executable requirement uses
        # the approved one_or_more cardinality.  This is a representability
        # mapping, not an independent source-runtime equivalence claim.
        requirement = {'items_found': native_items_found(found)}
        # In OVAL Windows userright content, an empty trustee_name State is
        # the source-language assertion that no trustee is assigned.  A
        # complete empty population therefore satisfies the State through the
        # normal common evaluator's vacuous ``every`` matching; insisting on
        # one wrapper Item is not equivalent and would cause false failures.
        # Do not broaden this to generic all_exist/empty-field cases: only the
        # typed, single-state userright form has this source meaning.
        if (mapping['capability'] == 'windows.userright' and
                found in ('at_least_one_exists', 'all_exist') and
                element.get('check', 'all') == 'all' and
                element.get('state_operator', 'AND') == 'AND' and
                userright_empty_trustee_state(self.source, self.component_id, state_refs)):
            requirement['items_found'] = 'zero_or_more'
            self.conversion_warnings.append({
                'code': 'oval_userright_empty_trustee_allows_empty_population',
                'source_test': element.get('id'),
                'source_test_sha256': digest(xml_identity(element)),
                'source_state_refs': list(state_refs),
                'original_check_existence': found,
                'native_items_found': 'zero_or_more',
                'semantic_basis': 'OVAL Windows userright empty trustee_name means no assigned trustee; complete empty population is decisive under common every matching',
                'independent_static_proof': 'OVAL_5_12_3_WINDOWS_USERRIGHT_EMPTY_TRUSTEE',
                'scanner_evaluated': False,
            })
        if found == 'none_exist' and state_refs:
            # OVAL Test existence is evaluated before State matching. An
            # absent population has no Items on which a comparator or State
            # expression can operate, so preserve only the absence
            # requirement and retain the dropped source controls.
            self.conversion_warnings.append({
                'code': 'oval_test_absence_controls_ignored',
                'source_test': element.get('id'),
                'source_test_sha256': digest(xml_identity(element)),
                'source_check': element.get('check'),
                'source_state_operator': element.get('state_operator', 'AND'),
                'source_state_refs': state_refs,
                'semantic_basis': 'OVAL check_existence none_exist takes precedence',
                'independent_static_proof': 'OVAL_5_12_3_EXISTENCE_PRECEDENCE',
            })
        if conditions:
            ensure(element.get('check') in MATCHING, 'unsupported Test matching/absence combination')
            requirement.update(items_satisfying=MATCHING[element.get('check')])
            requirement.update(logical_condition(element.get('state_operator', 'AND'), conditions))
            if self._expanding_variable_set:
                # The source Test quantifier is represented by the parent
                # Evaluate expression. Each child Test decides only whether
                # its one Object-Set operand satisfies the State.
                requirement['items_satisfying'] = 'every'
            if self.human_compact:
                from v04_human_authoring_compact import compact_test_requirement
                compacted, edit = compact_test_requirement(requirement)
                if edit:
                    self.human_compaction.append({'source_test': element.get('id'), **edit})
                    requirement = compacted
        from v04_direct_authoring_contract import test_requirement
        requirement = test_requirement(requirement)
        # A variable Object is represented by one native Variable Item whose
        # value field retains the complete ordered source population. OVAL's
        # Test `check` therefore applies to the values in that field, rather
        # than only to the single wrapper Item. Preserve that quantifier in the
        # field requirement; leaving the default `every` would incorrectly
        # turn a valid at-least-one/only-one source Test into FALSE.
        if (mapping['capability'] == 'variable.value' and
                local_name(object_source) == 'variable_object' and conditions and
                not self._expanding_variable_set):
            source_check = element.get('check')
            ensure(source_check in MATCHING, 'unsupported Variable Test matching quantifier')
            fields = requirement.get('fields', {})
            field_requirement = requirement.get('field_requirement')
            ensure(len(fields) == 1 and isinstance(field_requirement, dict),
                   'variable population quantifier requires one complete value field')
            # A Variable Object is represented by one native wrapper Item.
            # Preserve the source Test `check` at the wrapper/value boundary
            # only when the State did not explicitly author an entity_check.
            # An explicit OVAL entity_check governs the values inside that
            # wrapper and must not be overwritten by the Test-level check.
            state_has_entity_check = False
            for state_ref in state_refs:
                state_source = self.source.node(self.component_id, state_ref, 'state')
                state_has_entity_check |= any('entity_check' in child.attrib for child in state_source)
            if not state_has_entity_check:
                field_requirement['values_matching'] = MATCHING[source_check]
            # The native representation has one wrapper Item containing the
            # complete Variable value population. The source Test check is a
            # value-level quantifier after this projection, not a second
            # wrapper-Item existence quantifier. Keep the wrapper present and
            # let field_requirement.values_matching carry the source result.
            requirement['item_requirement']['items_satisfying'] = 'every'
            self.conversion_warnings.append({
                'code': 'variable_test_quantifier_projected_to_value_field',
                'source_test': element.get('id'),
                'source_check': source_check,
                'native_values_matching': MATCHING[source_check],
                'semantic_basis': 'OVAL Test check applies to variable population; native Variable Item retains population in value field',
                'independent_static_proof': 'SOURCE_QUANTIFIER_CROSSWALK',
            })
        self.same_family(object_id, 'object', mapping)
        acquisition = self.reference(object_id, 'object')
        if isinstance(acquisition, dict):
            acquisition.pop('capability')  # Test inheritance; Variable/private Objects keep their own capability.
        identifier = self.native_name(element, 'test')
        self.tests[identifier] = {'test_title': element.get('comment', ''), 'capability': mapping['capability'],
                                  'object': acquisition, 'require': requirement, 'reported_elements': 'all'}
        if mapping['native'].get('test_source', {}).get('kind') == 'none':
            # The version-local contract deliberately omits meaningless source
            # singleton Objects. The source dependency remains in provenance.
            ensure(acquisition == {}, 'singleton system source must have no acquisition parameters')
            self.tests[identifier].pop('object')
        elif mapping['native'].get('test_source', {}).get('kind') == 'variable':
            ensure(set(acquisition) == {'variable'}, 'Variable Test source cannot carry acquisition modifiers')
            self.tests[identifier]['variable'] = acquisition['variable']
            self.tests[identifier].pop('object')
        return {'test': identifier}

    def expand_static_variable_set_test(self, element, mapping, object_source):
        """Lower a finite UNION Variable Object Set without losing Item groups.

        OVAL's Test ``check`` quantifies the logical Items returned by the
        Object, not the scalar values inside one Variable Item.  A native
        variable.value Object has one wrapper Item, therefore a static UNION
        is represented as one native Test per source operand and a native
        Evaluate expression (and/or/one/not-or).  This is a lossless lowering
        for the finite UNION form used by the pinned self-assertion corpus.
        Dynamic/filtered sets and non-UNION operators stay on the existing
        fail-closed/materialization path until their Item-set semantics have
        an independently reviewed mapping.
        """
        sets = [child for child in object_source if local_name(child) == 'set']
        if len(sets) != 1 or len(object_source) != 1:
            return None

        def leaves(set_node):
            operator = set_node.get('set_operator', 'UNION')
            if operator != 'UNION':
                return None
            if any(local_name(child) == 'filter' for child in set_node):
                return None
            refs = [child for child in set_node
                    if local_name(child) == 'object_reference']
            nested = [child for child in set_node if local_name(child) == 'set']
            if bool(refs) == bool(nested) or not (refs or nested):
                return None
            if len(refs) + len(nested) > 4096:
                raise UnsupportedSource('Variable Object Set operand budget exceeded')
            output = []
            for ref in refs:
                if len(ref) or not (ref.text or '').strip():
                    return None
                identifier = (ref.text or '').strip()
                source_operand = self.source.node(self.component_id, identifier, 'object')
                # Each leaf must itself be a finite one-Variable Object.  Do
                # not expand a host/dynamic Object or guess its cardinality.
                if local_name(source_operand) != 'variable_object':
                    return None
                var_refs = [child for child in source_operand
                            if local_name(child) == 'var_ref']
                if len(var_refs) != 1 or len(source_operand) != 1:
                    return None
                variable = self.source.node(self.component_id,
                                            (var_refs[0].text or '').strip(),
                                            'variable')
                if local_name(variable) != 'constant_variable':
                    return None
                output.append(identifier)
            for nested_node in nested:
                nested_leaves = leaves(nested_node)
                if nested_leaves is None:
                    return None
                output.extend(nested_leaves)
            return output

        operands = leaves(sets[0])
        if not operands:
            return None
        check = element.get('check', 'all')
        if check not in MATCHING:
            raise UnsupportedSource('unsupported Variable Object Set Test check: ' + check)
        source_test_id = element.get('id', '')
        source_title = element.get('comment', '')
        child_expressions = []
        previous = self._expanding_variable_set
        self._expanding_variable_set = True
        try:
            for number, operand in enumerate(operands, 1):
                child = deepcopy(element)
                child.set('id', f'{source_test_id}-set-operand-{number}')
                child.set('comment', f'{source_title} (Object Set operand {number})')
                object_children = [node for node in child
                                   if local_name(node) == 'object']
                if len(object_children) != 1:
                    raise UnsupportedSource('Variable Object Set Test requires one Object child')
                object_children[0].set('object_ref', operand)
                result = self.convert_test(child)
                if not isinstance(result, dict) or set(result) != {'test'}:
                    raise UnsupportedSource('Variable Object Set operand did not produce one native Test')
                child_expressions.append(result)
                self.expanded_set_tests.append({
                    'source_test': source_test_id,
                    'native_test': result['test'],
                    'source_object': operand,
                    'operand': number,
                })
        finally:
            self._expanding_variable_set = previous

        # The Test check is the quantifier over the logical object results;
        # child Tests must retain their per-Item state/entity checks.
        if check == 'all':
            expression = logical_condition('AND', child_expressions)
        elif check == 'at least one':
            expression = logical_condition('OR', child_expressions)
        elif check == 'none satisfy':
            expression = {'not': logical_condition('OR', child_expressions)}
        else:  # only one
            expression = logical_condition('ONE', child_expressions)
        self.conversion_warnings.append({
            'code': 'oval_variable_object_set_grouped_tests',
            'source_test': source_test_id,
            'source_object': object_source.get('id'),
            'source_set_operator': 'UNION',
            'source_check': check,
            'operand_count': len(operands),
            'semantic_basis': 'OVAL Test check quantifies Object Set logical Items; native child Tests preserve operand groups',
            'independent_static_proof': 'SOURCE_OBJECT_SET_ITEM_GROUPING',
            'scanner_evaluated': False,
        })
        return expression

    def same_family(self, identifier, kind, mapping):
        node = self.source.node(self.component_id, identifier, kind)
        ensure(self.capability(node, kind)['capability'] == mapping['capability'], f'{kind} capability mismatch: {identifier}')

    def convert_state(self, element):
        from v04_direct_system_policy import policy_entity
        mapping = self.capability(element, 'state')
        if local_name(element) == 'wmi_state':
            field = getattr(self, '_wmi_legacy_fields', {}).get(element.get('id'))
            ensure(field and getattr(self, '_wmi_mapping', None) is mapping,
                   'legacy WMI State requires a paired legacy WMI Test projection')
            return legacy_wmi_record_predicate(element, field, self)
        conditions, seen = [], set()
        for child in element:
            source_field = local_name(child)
            ensure(child.tag.startswith(f'{{{mapping["source"]["namespace"]}}}'),
                   'unsupported State field/namespace')
            field = source_field
            # OVAL 5.12.3 retains a small number of deprecated State field
            # names whose canonical SCAP-NG mapping explicitly identifies the
            # replacement field. Apply only that reviewed, one-to-one
            # migration crosswalk; never guess an arbitrary spelling or
            # silently drop a source predicate.
            if field not in mapping['native']['state_field_map']:
                deprecated_fields = mapping.get('migration_crosswalk', {}).get('deprecated_state_fields', {})
                if field in deprecated_fields:
                    ensure(False, f'deprecated source State field: {field} ({deprecated_fields[field]})')
                deprecated = mapping.get('migration_crosswalk', {}).get('deprecated', {})
                replacement = deprecated.get(field, '')
                prefix = 'migration_error_replaced_by_'
                if replacement.startswith(prefix):
                    field = replacement[len(prefix):]
                ensure(field in mapping['native']['state_field_map'],
                       'unsupported State field/namespace')
            ensure(field not in seen, 'repeated State field outside bounded proof')
            seen.add(field)
            if mapping['capability'] == 'windows.fileeffectiverights':
                types = tuple(mapping['native']['field_datatypes'][mapping['native']['state_field_map'][field]])
                datatype = {('string',): 'string', ('boolean',): 'boolean'}.get(types)
                # Original EntityStateBoolType requires explicit datatype;
                # the String type permits the string default. Never infer bool.
                ensure(datatype and child.get('datatype', 'string') == datatype,
                       'file-rights State field requires original datatype ' + str(datatype))
            conditions.append({'fields': {mapping['native']['state_field_map'][field]:
                                          self.predicate(policy_entity(child, mapping), mapping)}})
        condition = logical_condition(element.get('operator', 'AND'), conditions)
        if self.human_compact:
            from v04_human_authoring_compact import compact_source_state
            compacted, edit = compact_source_state(condition)
            if edit:
                self.human_compaction.append({'source_state': element.get('id'), **edit})
                return compacted
        return condition

    def convert_object(self, element):
        from v04_direct_scalar_behaviors import behavior_routes, scalar_behaviors, split_behaviors
        mapping = self.capability(element, 'object')
        acquisition = {'capability': mapping['capability']}
        if mapping['native'].get('test_source', {}).get('kind') == 'variable':
            references = element.findall(f'{{{mapping["source"]["namespace"]}}}var_ref')
            # Standalone OVAL self-assertion includes static Variable Objects
            # whose Set operands are constant Variables.  Materialize that
            # finite, source-authored population as one typed native constant
            # Variable.  This does not evaluate host data or silently lower a
            # dynamic Set/Filter; non-static graphs remain held below.
            if element.find(f'{{{OVAL}}}set') is not None:
                # A dynamic UNION of Variable Objects can remain a native
                # Variable population when every operand is itself a Variable
                # expression.  This is deliberately separate from static
                # literal materialization: no host values are evaluated at
                # conversion time and no source Object/Filter graph is
                # flattened into a guessed literal.
                if self._dynamic_variable_union_candidate(element):
                    dynamic = self.dynamic_variable_object_set(element)
                    dynamic['capability'] = mapping['capability']
                    return dynamic
                static = self.static_variable_object(element)
                static['capability'] = mapping['capability']
                return static
            ensure(len(element) == len(references) == 1, 'Variable source requires one var_ref; Sets/Filters unsupported')
            # OVAL variable_object permits the entity's datatype/operation
            # controls on its var_ref. A direct native Variable source has no
            # second selector comparator, so drop them only after proving the
            # source is the default string equality boundary.
            if self.native_recovery:
                attributes(references[0], {'datatype', 'operation'})
                ensure(references[0].get('datatype', 'string') == 'string' and
                       references[0].get('operation', 'equals') == 'equals',
                       'Variable source var_ref comparator/type outside bounded proof')
            else:
                attributes(references[0], set())
            ensure(not len(references[0]), 'Variable source var_ref has children')
            if self.native_recovery and references[0].attrib:
                self.conversion_warnings.append({
                'code': 'oval_variable_source_ref_controls_ignored',
                'source_object': element.get('id'),
                'source_object_sha256': digest(xml_identity(element)),
                'source_var_ref_attributes': dict(references[0].attrib),
                'semantic_basis': 'native Variable source is already the selected equality domain',
                'independent_static_proof': 'SOURCE_TYPED_EQUALITY_BOUNDARY',
                })
            acquisition['variable'] = self.named_variable((references[0].text or '').strip())
            return acquisition
        if mapping['native'].get('test_source', {}).get('kind') == 'none':
            ensure(not len(element), 'singleton system source cannot have selectors, Sets or Filters')
            return acquisition
        sets = element.findall(f'{{{OVAL}}}set')
        if sets:
            ensure(len(element) == 1, 'Set cannot mix with leaf acquisition or direct Filters')
            acquisition['set'] = self.set_expression(sets[0], mapping)
        else:
            selectors = mapping['native'].get('selector_map', {})
            parameters = mapping['native'].get('collection_parameter_source_map', {})
            filters = []
            behaviors = None
            for child in element:
                if child.tag == f'{{{OVAL}}}filter':
                    filters.append(self.filter(child, mapping))
                    continue
                field = local_name(child)
                # OVAL Object notes are descriptive metadata, not acquisition
                # selectors.  The source XML/object hash remains in the
                # provenance trace; omitting this non-executable child keeps
                # canonical common-namespace oval:notes and the deprecated
                # definitions-namespace oval-def:notes from changing native
                # execution semantics.  Retain a warning for the deprecated
                # spelling so source classification is never silently lost.
                if field == 'notes':
                    common_notes = '{http://oval.mitre.org/XMLSchema/oval-common-5}notes'
                    deprecated_notes = f'{{{OVAL}}}notes'
                    ensure(child.tag in (common_notes, deprecated_notes),
                           'unsupported Object notes namespace')
                    if child.tag == deprecated_notes:
                        self.conversion_warnings.append({
                            'code': 'oval_deprecated_object_notes_ignored',
                            'source_object': element.get('id'),
                            'source_object_sha256': digest(xml_identity(element)),
                            'source_namespace': OVAL,
                            'semantic_basis': 'OVAL object notes are descriptive metadata and do not affect acquisition',
                            'independent_static_proof': 'OVAL_5_12_3_DEPRECATED_NOTES_REPLACED_BY_OVAL_NOTES',
                        })
                    continue
                if field == 'behaviors' and (mapping['capability'] in (
                        'independent.textfilecontent', 'independent.shellcommand') or
                        mapping['native'].get('traversal_definition') in ('file_traversal', 'windows_file_traversal', 'hierarchy_traversal') or
                        behavior_routes(mapping)):
                    ensure(child.tag == f'{{{mapping["source"]["namespace"]}}}behaviors' and behaviors is None,
                           'duplicate/foreign acquisition behaviors')
                    behaviors = child
                    continue
                ensure(child.tag.startswith(f'{{{mapping["source"]["namespace"]}}}') and
                       field in selectors.keys() | parameters.keys(), f'unsupported Object field: {field}')
                target = selectors.get(field, parameters.get(field))
                ensure(target not in acquisition, 'duplicate Object field')
                if mapping['capability'] == 'windows.cmdlet':
                    from v04_direct_cmdlet_inputs import cmdlet_input
                    contract = mapping['native']['collection_parameters'][target]
                    acquisition[target] = cmdlet_input(child, contract,
                        lambda entity: self.predicate(entity, mapping, selector=True),
                        lambda entity: self.parameter(
                            entity, datatype=contract.get('semantic_datatype', contract.get('type', 'string'))),
                        native_recovery=self.native_recovery)
                else:
                    if field in selectors:
                        acquisition[target] = self.predicate(child, mapping, selector=True)
                    else:
                        operations = ('equals',)
                        if mapping['capability'] == 'independent.shellcommand':
                            # Shell and command acquisition inputs have
                            # capability-specific case semantics. Pattern is
                            # a regex input; command/shell may also use the
                            # source's case-insensitive equality boundary.
                            allowed = ('equals', 'case insensitive equals', 'pattern match')
                            operations = tuple(op for op in mapping['native'].get(
                                'collection_parameter_source_operations', {}).get(field, ())
                                if op in allowed)
                        acquisition[target] = self.parameter(child, operations=operations)
                if (field in selectors and child.get('operation') == 'case insensitive equals'
                        and 'equals' in acquisition[target]):
                    self.selector_equivalences.append({'source_object': element.get('id'),
                        'source_selector': {'tag': child.tag, 'attributes': dict(child.attrib), 'value': child.text},
                        'native_selector': target,
                        'native_comparator': 'equals', 'reason': 'closed Registry hive domain equality',
                        'source_contract': 'OVAL 5.12.3 EntityObjectRegistryHiveType/EntityItemRegistryHiveType'})
            for path, value in mapping.get('migration_crosswalk', {}).get('materialized_defaults', {}).items():
                ensure(path.startswith('behaviors.'), 'unrecognized acquisition default')
                source = path.split('.')[1]
                acquisition[behavior_routes(mapping).get(source, source)] = value
            if mapping['capability'] == 'independent.yamlfilecontent':
                from v04_direct_yaml_records import yaml_acquisition
                yaml_acquisition(acquisition, behaviors)
            scalar_part, traversal_part = behaviors, behaviors
            if behavior_routes(mapping) and mapping['native'].get('traversal_definition') in (
                    'file_traversal', 'windows_file_traversal', 'hierarchy_traversal'):
                traversal_fields = ({'max_depth', 'recurse_direction'}
                    if mapping['native']['traversal_definition'] == 'hierarchy_traversal' else
                    {'max_depth', 'recurse', 'recurse_direction', 'recurse_file_system'})
                scalar_part, traversal_part = split_behaviors(behaviors, behavior_routes(mapping),
                    traversal_fields)
            if behavior_routes(mapping):
                acquisition.update(scalar_behaviors(scalar_part, mapping))
            if mapping['capability'] == 'independent.textfilecontent':
                from v04_direct_file_behaviors import file_behaviors, textfile_path_controls
                text_part, traversal_part = split_behaviors(behaviors,
                    {'ignore_case', 'multiline', 'singleline', 'item_creation'},
                    {'max_depth', 'recurse', 'recurse_direction', 'recurse_file_system'})
                textfile_path_controls(traversal_part, acquisition, native_recovery=self.native_recovery,
                                     warnings=self.conversion_warnings)
                acquisition.update(file_behaviors(text_part))
            if mapping['capability'] == 'independent.shellcommand':
                from v04_direct_command_behaviors import command_behaviors
                acquisition.update(command_behaviors(behaviors))
            if mapping['native'].get('traversal_definition') in ('file_traversal', 'windows_file_traversal'):
                # FileBehaviors defaults recurse_file_system to all, including
                # exact full_path acquisition. Sets inherit it on each leaf.
                if 'content' not in acquisition:
                    from v04_direct_file_behaviors import traversal_behaviors
                    acquisition.update(traversal_behaviors(traversal_part, acquisition,
                        windows=mapping['native']['traversal_definition'] == 'windows_file_traversal',
                        selector_map=mapping['native'].get('selector_map', {}),
                        native_recovery=self.native_recovery, warnings=self.conversion_warnings))
                if 'content' not in acquisition:
                    acquisition.setdefault('filesystem', 'all')
            if mapping['native'].get('traversal_definition') == 'hierarchy_traversal':
                from v04_direct_file_behaviors import hierarchy_behaviors
                acquisition.update(hierarchy_behaviors(traversal_part, acquisition,
                                                       native_recovery=self.native_recovery,
                                                       warnings=self.conversion_warnings))
            if filters:
                acquisition['filters'] = filters
        # Source identity, not payload equality, determines shared acquisitions.
        if self.object_uses[element.get('id')] > 1:
            title = self.object_title(element, mapping)
            identifier = self.native_name(element, 'object', title=title)
            acquisition['object_title'] = title
            self.shared_objects[identifier] = acquisition
            return identifier
        return acquisition

    def _dynamic_variable_union_candidate(self, element):
        """Return whether a Variable Object graph is a native value UNION.

        The active 0.4.1 Variable expression grammar can flatten multiple
        ordered scalar populations with ``unique``.  That is a candidate only
        for an unfiltered UNION whose leaves are Variable Objects containing a
        single ``var_ref``.  Variable-Object filters and non-UNION operators
        have different OVAL population semantics and remain fail-closed.
        """
        dynamic_seen = False

        def set_ok(set_node, active):
            if set_node.get('set_operator', 'UNION') != 'UNION':
                return False
            operands = list(set_node)
            if not operands or len(operands) > 4096:
                return False
            for operand in operands:
                if local_name(operand) == 'object_reference':
                    identifier = (operand.text or '').strip()
                    if not identifier or identifier in active:
                        return False
                    source = self.source.node(self.component_id, identifier, 'object')
                    if not variable_object_ok(source, active):
                        return False
                elif local_name(operand) == 'set':
                    if not set_ok(operand, active):
                        return False
                else:
                    return False
            return True

        def variable_object_ok(node, active):
            if local_name(node) != 'variable_object' or node.get('id') in active:
                return False
            children = list(node)
            var_refs = [child for child in children if local_name(child) == 'var_ref']
            sets = [child for child in children if local_name(child) == 'set']
            filters = [child for child in children if local_name(child) == 'filter']
            if filters or len(children) not in (1,):
                return False
            if var_refs:
                nonlocal dynamic_seen
                if not (len(var_refs) == 1 and not len(var_refs[0]) and bool((var_refs[0].text or '').strip())):
                    return False
                variable = self.source.node(self.component_id, (var_refs[0].text or '').strip(), 'variable')
                dynamic_seen |= local_name(variable) != 'constant_variable'
                return True
            return len(sets) == 1 and set_ok(sets[0], active | {node.get('id')})

        sets = [child for child in element if local_name(child) == 'set']
        return len(sets) == 1 and variable_object_ok(element, set()) and dynamic_seen

    def dynamic_variable_object_set(self, element):
        """Lower an unfiltered UNION of dynamic Variable populations.

        OVAL variable_object Set UNION returns the unique scalar values from
        each operand after its referenced Variable has been evaluated.  The
        native ``unique`` expression has the same source-order flattening,
        duplicate elimination and status-preserving contract.  Each operand
        remains a named Variable expression, so collected ``values``,
        ``concat`` and ``regex_capture`` graphs are evaluated at scan time.
        """
        source_variables = []
        source_datatypes = set()

        def operand_expression(identifier, active):
            ensure(identifier and identifier not in active,
                   'cyclic dynamic Variable Object Set: ' + str(identifier))
            active = set(active)
            active.add(identifier)
            node = self.source.node(self.component_id, identifier, 'object')
            children = list(node)
            refs = [child for child in children if local_name(child) == 'object_reference']
            sets = [child for child in children if local_name(child) == 'set']
            filters = [child for child in children if local_name(child) == 'filter']
            ensure(not filters and not (refs and sets),
                   'dynamic Variable Object Set filters/mixed operands are not representable')
            if sets:
                ensure(len(sets) == 1 and len(node) == 1 and
                       sets[0].get('set_operator', 'UNION') == 'UNION',
                       'dynamic Variable Object Set requires UNION-only nested sets')
                values = [operand_expression((child.text or '').strip(), active)
                          for child in sets[0] if local_name(child) == 'object_reference']
                nested = [nested_expression(child, active) for child in sets[0]
                          if local_name(child) == 'set']
                values.extend(nested)
                ensure(values, 'dynamic Variable Object Set has no operands')
                return {'unique': values if len(values) > 1 else values[0]}
            ensure(local_name(node) == 'variable_object' and len(refs) == 0 and
                   len(children) == 1,
                   'dynamic Variable Object Set leaf is not a single var_ref')
            var_refs = [child for child in children if local_name(child) == 'var_ref']
            ensure(len(var_refs) == 1 and not len(var_refs[0]),
                   'dynamic Variable Object Set leaf is not a single var_ref')
            variable_id = (var_refs[0].text or '').strip()
            ensure(variable_id, 'dynamic Variable Object Set leaf has an empty var_ref')
            source_variables.append(variable_id)
            variable_source = self.source.node(self.component_id, variable_id, 'variable')
            source_datatypes.add(variable_source.get('datatype', 'string'))
            ensure(len(source_datatypes) == 1,
                   'dynamic Variable Object Set mixes source Variable datatypes')
            value = self.reference(variable_id, 'variable')
            if isinstance(value, list):
                # A mixed static/dynamic UNION is still represented as a
                # runtime Variable reference, preserving declaration identity
                # and duplicate/cardinality semantics rather than inlining it.
                return {'variable': self.named_variable(variable_id)}
            ensure(isinstance(value, dict) and set(value) == {'variable'},
                   'dynamic Variable Object Set leaf Variable is not native')
            return value

        def nested_expression(set_node, active):
            ensure(set_node.get('set_operator', 'UNION') == 'UNION',
                   'dynamic Variable Object Set requires UNION-only nested sets')
            values = []
            for child in set_node:
                if local_name(child) == 'object_reference':
                    values.append(operand_expression((child.text or '').strip(), active))
                elif local_name(child) == 'set':
                    values.append(nested_expression(child, active))
                else:
                    ensure(False, 'dynamic Variable Object Set has unsupported Set child')
            ensure(values, 'dynamic Variable Object Set has no nested operands')
            return {'unique': values if len(values) > 1 else values[0]}

        root_set = next(child for child in element if local_name(child) == 'set')
        ensure(root_set.get('set_operator', 'UNION') == 'UNION',
               'dynamic Variable Object Set requires UNION')
        expressions = []
        for child in root_set:
            if local_name(child) == 'object_reference':
                expressions.append(operand_expression((child.text or '').strip(), {element.get('id')}))
            elif local_name(child) == 'set':
                expressions.append(nested_expression(child, {element.get('id')}))
            else:
                ensure(False, 'dynamic Variable Object Set has unsupported Set child')
        ensure(expressions, 'dynamic Variable Object Set has no operands')
        identifier = self.native_name(element, 'variable', title=element.get('comment'))
        self.variables[identifier] = {
            'kind': 'local',
            'expression': {'unique': expressions if len(expressions) > 1 else expressions[0]},
        }
        self.conversion_warnings.append({
            'code': 'oval_dynamic_variable_object_union_lowered',
            'source_object': element.get('id'),
            'source_object_sha256': digest(xml_identity(element)),
            'source_variable_ids': sorted(set(source_variables)),
            'source_variable_datatypes': sorted(source_datatypes),
            'source_set_operator': 'UNION',
            'native_expression': 'unique',
            'semantic_basis': 'OVAL Variable Object UNION over runtime scalar populations maps to native unique flattening',
            'independent_static_proof': 'SOURCE_XSD_SET_UNION_PLUS_NATIVE_UNIQUE_CONTRACT',
            'scanner_evaluated': False,
        })
        return {'variable': identifier}

    def static_variable_object(self, element):
        """Materialize a finite constant Variable Object Set safely.

        OVAL Variable Objects in the self-assertion corpus use UNION,
        INTERSECTION, or COMPLEMENT over constant Variable Objects.  The
        canonical 0.4.1 Variable grammar has no source Variable-Object Set
        wrapper, so a finite static population is represented as a typed
        constant declaration.  Dynamic Variables, Filters, mixed datatypes,
        cycles, and oversized populations fail closed rather than becoming a
        guessed host result.
        """
        source_variable_ids = set()

        def unique(values):
            output, seen = [], set()
            for value in values:
                marker = json.dumps(value, sort_keys=True, separators=(',', ':'))
                if marker not in seen:
                    seen.add(marker)
                    output.append(value)
            return output

        def combine(set_node, active):
            children = list(set_node)
            filters = [child for child in children if local_name(child) == 'filter']
            refs = [child for child in children
                    if local_name(child) == 'object_reference' and
                    child.tag == f'{{{OVAL}}}object_reference']
            nested = [child for child in children
                      if local_name(child) == 'set' and child.tag == f'{{{OVAL}}}set']
            ensure(not filters and len(refs) + len(nested) in (1, 2),
                   'dynamic or filtered Variable Object Set is held')
            operands = [values_for_object((ref.text or '').strip(), active)
                        for ref in refs]
            operands.extend(combine(child, active) for child in nested)
            datatypes = {datatype for _, datatype in operands}
            ensure(len(datatypes) == 1, 'mixed static Variable Object datatypes')
            left = operands[0][0]
            right = operands[1][0] if len(operands) == 2 else []
            operator = set_node.get('set_operator', 'UNION')
            if operator == 'UNION':
                output = unique(left + right)
            elif operator == 'INTERSECTION':
                right_keys = {json.dumps(value, sort_keys=True, separators=(',', ':'))
                              for value in right}
                output = unique([value for value in left
                                 if json.dumps(value, sort_keys=True, separators=(',', ':'))
                                 in right_keys])
            elif operator == 'COMPLEMENT':
                excluded = {json.dumps(value, sort_keys=True, separators=(',', ':'))
                            for value in right}
                output = [value for value in left
                          if json.dumps(value, sort_keys=True, separators=(',', ':'))
                          not in excluded]
            else:
                ensure(False, 'unsupported static Variable Object Set operator: ' + operator)
            ensure(len(output) <= 4096, 'static Variable Object Set population exceeds bound')
            return output, next(iter(datatypes))

        def values_for_object(identifier, active):
            ensure(identifier and identifier not in active,
                   'cyclic static Variable Object Set: ' + str(identifier))
            active = set(active)
            active.add(identifier)
            node = self.source.node(self.component_id, identifier, 'object')
            # Variable Object references are OVAL-definition elements, not
            # capability elements; in the pinned 5.12.3 corpus their
            # ``var_ref`` child is in the base OVAL namespace.  Match by local
            # name plus the permitted source namespace so a prefix spelling
            # cannot turn a static source into a false blocker.
            var_refs = [child for child in node
                        if local_name(child) == 'var_ref' and
                        child.tag in (f'{{{OVAL}}}var_ref',
                                      f'{{{OVAL}#independent}}var_ref')]
            if len(var_refs) == 1 and len(node) == 1:
                variable_id = (var_refs[0].text or '').strip()
                source_variable_ids.add(variable_id)
                variable = self.source.node(self.component_id, variable_id, 'variable')
                ensure(local_name(variable) == 'constant_variable',
                       'dynamic Variable Object Set is not a static population')
                value = self.reference(variable.get('id'), 'variable')
                ensure(isinstance(value, list) and len(value) <= 4096,
                       'static Variable Object population exceeds bound')
                return list(value), variable.get('datatype', 'string')
            sets = [child for child in node
                    if local_name(child) == 'set' and child.tag == f'{{{OVAL}}}set']
            ensure(len(sets) == 1 and len(node) == 1,
                   'unsupported Variable Object shape')
            return combine(sets[0], active)

        values, datatype = values_for_object(element.get('id'), set())
        identifier = self.native_name(element, 'variable', title=element.get('comment'))
        self.variables[identifier] = {'kind': 'constant', 'expression': {
            'literal': {'datatype': native_datatype(datatype), 'value': values}}}
        self.synthetic_variables.append({
            'native_id': identifier,
            'source_object': element.get('id'),
            'source_object_sha256': digest(xml_identity(element)),
            'source_variable_ids': sorted(source_variable_ids),
            'set_operator': element.find(f'{{{OVAL}}}set').get('set_operator', 'UNION'),
            'population_size': len(values),
        })
        self.conversion_warnings.append({
            'code': 'oval_static_variable_object_set_materialized',
            'source_object': element.get('id'),
            'source_object_sha256': digest(xml_identity(element)),
            'population_size': len(values),
            'source_set_operator': element.find(f'{{{OVAL}}}set').get('set_operator', 'UNION'),
            'semantic_basis': 'finite constant Variable Object Set materialized as native typed constant Variable',
            'independent_static_proof': 'SOURCE_STATIC_POPULATION_ONLY',
            'scanner_evaluated': False,
        })
        return {'variable': identifier}

    def object_title(self, element, mapping):
        """Describe source acquisition facts, never infer an unstated purpose."""
        comment = (element.get('comment') or '').strip()
        def words(value):
            return ' '.join(value.lower().replace('.', ' ').replace('_', ' ').replace('-', ' ').split())
        generic = {words(mapping['capability']), words(mapping['capability'] + ' object'),
                   words(mapping['capability'] + ' acquisition'), words(local_name(element))}
        if comment and words(comment) not in generic:
            return comment
        details = []
        described_fields = (mapping['native'].get('selector_map', {}).keys() |
                            mapping['native'].get('collection_parameter_source_map', {}).keys())
        for child in element:
            if local_name(child) in described_fields:
                value = 'from a source Variable' if child.get('var_ref') else repr(child.text or '')
                details.append(f'{local_name(child)} {child.get("operation", "equals")} {value}')
        ensure(details, 'shared acquisition has no source-grounded title')
        return local_name(element).removesuffix('_object').replace('_', ' ').capitalize() + ': ' + '; '.join(details)

    @contextmanager
    def source_variable_scope(self):
        previous = self.preserve_source_variables
        self.preserve_source_variables = True
        try:
            yield
        finally:
            self.preserve_source_variables = previous

    def set_expression(self, element, mapping):
        with self.source_variable_scope():
            return self._set_expression(element, mapping)

    def _set_expression(self, element, mapping):
        attributes(element, {'set_operator'})
        operator = element.get('set_operator', 'UNION')
        ensure(operator in SET_OPERATORS, f'unsupported Set operator: {operator}')
        nested = element.findall(f'{{{OVAL}}}set')
        references = element.findall(f'{{{OVAL}}}object_reference')
        filters = element.findall(f'{{{OVAL}}}filter')
        ensure(bool(nested) != bool(references), 'Set must contain nested Sets or Object references, not both')
        ensure(1 <= len(nested or references) <= 2, 'OVAL Set arity outside 1..2')
        ensure(len(element) == len(nested) + len(references) + len(filters) and not (nested and filters), 'unsupported Set child/filter placement')
        operands = []
        if nested:
            operands = [{'set': self.set_expression(child, mapping)} for child in nested]
        else:
            predicates = [self.filter(child, mapping) for child in filters]
            for reference in references:
                attributes(reference, set())
                ensure(not len(reference), 'object_reference has children')
                identifier = (reference.text or '').strip()
                self.same_family(identifier, 'object', mapping)
                # OVAL applies each ordered Filter to EACH operand before the
                # operator. A root post-Set Filter would change that boundary.
                acquisition = self.reference(identifier, 'object')
                if isinstance(acquisition, dict):
                    acquisition.pop('capability')  # Inherit down this same-family Set boundary.
                operands.append({'object': acquisition, 'filters': deepcopy(predicates)})
        return {'operator': SET_OPERATORS[operator], 'operands': operands}

    def filter(self, element, mapping):
        with self.source_variable_scope():
            return self._filter(element, mapping)

    def _filter(self, element, mapping):
        attributes(element, {'action'})
        ensure(not len(element), 'Filter must reference a State')
        action = element.get('action', 'exclude')
        ensure(action in ('include', 'exclude'), f'unsupported Filter action: {action}')
        identifier = (element.text or '').strip()
        self.same_family(identifier, 'state', mapping)
        return {action: self.filter_condition(self.reference(identifier, 'state'))}

    def filter_condition(self, condition):
        # The approved Filter grammar names a single field directly; Test
        # conditions use a `fields` leaf. Quantifiers and logical boundaries
        # are identical. Render this typed condition, never arbitrary records.
        if 'fields' in condition:
            fields = condition['fields']
            ensure(bool(fields), 'Filter requires at least one field')
            # Presentation compaction can combine a single source State's
            # scalar AND into one fields map. Filter grammar still needs one
            # named field per leaf: restore the explicit AND, without changing
            # source operators, field quantifiers or record boundaries.
            if len(fields) > 1:
                return {'and': [{name: predicate} for name, predicate in fields.items()]}
            return fields
        operator, children = next(iter(condition.items()))
        return {operator: [self.filter_condition(child) for child in children]}

    def convert_variable(self, element):
        datatype = element.get('datatype')
        ensure(datatype in SOURCE_TYPES, f'unsupported Variable datatype: {datatype}')
        if local_name(element) == 'external_variable' and (
                getattr(self.source, 'draft_compatibility', False) or
                getattr(self.source, 'native_recovery', False)):
            from v04_draft_inputs import external_input
            return external_input(self, element)
        if local_name(element) == 'constant_variable':
            ensure(len(element) and all(child.tag == f'{{{OVAL}}}value' and not child.attrib and not len(child) for child in element), 'malformed constant Variable')
            # Immutable source constants become typed expected arrays. Keep the
            # consumer's var_check separately; never infer it from array length.
            return [self.literal(datatype, child.text or '') for child in element]
        ensure(local_name(element) == 'local_variable' and len(element) == 1, 'external/malformed Variable unsupported')
        identifier = self.native_name(element, 'variable')
        # OVAL literal_component/@datatype is optional; when omitted, its
        # enclosing local_variable datatype is the source type boundary.
        # Carry that boundary into the visitor without emitting a native
        # declaration-level datatype or applying a consumer-directed cast.
        child = element[0]
        # The enclosing declaration supplies the type only for a direct
        # literal_component. Function operands have their own OVAL typing
        # boundary; in particular time_difference returns integer while its
        # date components remain string/int lexical inputs.
        if local_name(child) != 'literal_component':
            expression = self.function(child)
        else:
            previous_datatype = getattr(self, '_variable_source_datatype', None)
            self._variable_source_datatype = datatype
            try:
                expression = self.function(child)
            finally:
                if previous_datatype is None:
                    self.__dict__.pop('_variable_source_datatype', None)
                else:
                    self._variable_source_datatype = previous_datatype
        if self.canonical_variable_functions:
            from v04_variable_function_migration import canonical_expression
            expression = canonical_expression(expression)
        # Source OVAL datatype remains in provenance. Only the canonical
        # native expression determines the result type under SCAP-NG 0.4.1.
        self.variables[identifier] = {'kind': 'local', 'expression': expression}
        return {'variable': identifier}

    def named_variable(self, source_id):
        """Keep constant collections named when a source/function consumes them.

        Scalar predicate constants still use the existing inline-array form;
        Test sources and multivalue function inputs need a first-class Variable.
        No values, Cartesian products or collection statuses are evaluated here.
        """
        ensure(not self.renamed_enum_projection(source_id),
               'renamed enum projection requires a matching enum consumer')
        value = self.reference(source_id, 'variable')
        if isinstance(value, list):
            element = self.source.node(self.component_id, source_id, 'variable')
            identifier = self.native_name(element, 'variable')
            datatype = element.get('datatype')
            self.variables[identifier] = {'kind': 'constant',
                'expression': {'literal': {'datatype': native_datatype(datatype),
                                           'value': value}}}
            return identifier
        if 'input' in value:
            # A standalone OVAL external Variable is an invocation-bound Input,
            # but variable.value Tests require a named native Variable reference.
            # Preserve that graph boundary with a local declaration whose
            # expression is the Input; never turn the Input into a fixture,
            # default, or scalar cast.  Input cardinality remains on the Input
            # contract and is enforced by the binding evaluator.
            element = self.source.node(self.component_id, source_id, 'variable')
            identifier = self.native_name(element, 'variable')
            self.variables[identifier] = {'kind': 'local', 'expression': value}
            return identifier
        ensure('variable' in value, 'unsupported named runtime Variable source')
        return value['variable']

    def static_string_component_values(self, element):
        """Return a finite string component for literal-only functions."""
        operation = local_name(element)
        if operation == 'literal_component':
            attributes(element, {'datatype'})
            ensure(element.get('datatype', 'string') == 'string' and not len(element),
                   'literal-only string function requires a string literal')
            return [element.text or '']
        if operation == 'variable_component':
            attributes(element, {'var_ref'})
            ensure(not len(element), 'literal-only string function component has children')
            variable = self.source.node(self.component_id, element.get('var_ref'), 'variable')
            ensure(local_name(variable) == 'constant_variable' and
                   variable.get('datatype') == 'string',
                   'literal-only string function requires a constant string Variable')
            values = self.reference(element.get('var_ref'), 'variable')
            ensure(isinstance(values, list) and all(isinstance(value, str) for value in values),
                   'literal-only string function requires finite string values')
            return list(values)
        ensure(False, 'literal-only string function requires a literal or constant Variable')

    def literal_function_result(self, element, operation):
        values = self.static_string_component_values(next(iter(element)))
        ensure(len(values) <= _LITERAL_FUNCTION_MAX_VALUES,
               'literal function population exceeds bound')
        source_bytes = sum(len(value.encode('utf-8')) for value in values)
        ensure(source_bytes <= _LITERAL_FUNCTION_MAX_BYTES,
               'literal function source bytes exceed bound')
        if operation == 'escape_regex':
            result = [escape_regex_literal(value) for value in values]
        else:
            ensure(operation == 'glob_to_regex', 'unsupported literal function')
            raw = element.get('glob_noescape', 'false').lower()
            ensure(raw in ('true', 'false'), 'glob_noescape must be boolean')
            result = [glob_to_regex_literal(value, glob_noescape=raw == 'true')
                      for value in values]
        result_bytes = sum(len(value.encode('utf-8')) for value in result)
        ensure(result_bytes <= _LITERAL_FUNCTION_MAX_BYTES,
               'literal function result bytes exceed bound')
        self.conversion_warnings.append({
            'code': 'oval_literal_function_materialized',
            'source_function': operation,
            'source_options': dict(element.attrib),
            'value_count': len(result),
            'source_bytes': source_bytes,
            'result_bytes': result_bytes,
            'independent_static_proof': 'SOURCE_LITERAL_FUNCTION_LOWERING',
            'scanner_evaluated': False,
        })
        return {'literal': {'datatype': 'string',
                            'value': result[0] if len(result) == 1 else result}}

    def function(self, element):
        ensure(element.tag.startswith(f'{{{OVAL}}}'), 'function namespace mismatch')
        operation = local_name(element)
        if operation in ('escape_regex', 'glob_to_regex'):
            attributes(element, {'glob_noescape'} if operation == 'glob_to_regex' else set())
            ensure(len(element) == 1, operation + ' requires one component')
            child = next(iter(element))
            # Literal and constant-string cases are materialized with a bounded
            # static proof for compatibility. Dynamic Components retain an
            # active recursive expression and are qualified by RI, never
            # universal-string-cast or silently dropped.
            if local_name(child) == 'literal_component':
                return self.literal_function_result(element, operation)
            if local_name(child) == 'variable_component':
                try:
                    return self.literal_function_result(element, operation)
                except ValueError:
                    variable = self.source.node(self.component_id, child.get('var_ref'), 'variable')
                    if local_name(variable) != 'external_variable' and local_name(variable) != 'local_variable':
                        raise
                    # Dynamic/non-constant Variables remain active expressions;
                    # malformed constant literals still fail closed above.
                    if local_name(variable) == 'constant_variable':
                        raise
            value = self.function(child)
            payload = {'value': value}
            if operation == 'glob_to_regex' and 'glob_noescape' in element.attrib:
                raw = element.get('glob_noescape')
                ensure(raw.lower() in ('true', 'false'), 'glob_noescape must be boolean')
                payload['glob_noescape'] = raw.lower() == 'true'
            return {operation: payload}
        if operation == 'literal_component':
            attributes(element, {'datatype'})
            ensure(not len(element), 'literal_component has children')
            source_datatype = element.get('datatype') or getattr(self, '_variable_source_datatype', 'string')
            return {'literal': {'datatype': native_datatype(source_datatype),
                                'value': self.literal(source_datatype, element.text or '')}}
        if operation == 'variable_component':
            attributes(element, {'var_ref'})
            ensure(not len(element), 'variable_component has children')
            value = self.reference(element.get('var_ref'), 'variable')
            ensure(not isinstance(value,dict) or 'input' not in value,
                   'Assessment Input function composition requires a supported typed expression')
            if isinstance(value, list):
                variable = self.source.node(self.component_id, element.get('var_ref'), 'variable')
                # A complete one-value constant is a scalar function operand;
                # no dynamic status or multi-value product boundary is erased.
                if variable.get('datatype') == 'string' and len(value) == 1:
                    return {'literal': {'datatype': 'string', 'value': value[0]}}
                return {'variable': self.named_variable(element.get('var_ref'))}
            ensure(not len(element) and isinstance(value, dict), 'constant array function needs Cartesian proof')
            return value
        if operation == 'object_component':
            attributes(element, {'object_ref', 'item_field', 'record_field'})
            ensure(not len(element), 'object_component has children')
            identifier = element.get('object_ref')
            mapping = self.capability(self.source.node(self.component_id, identifier, 'object'), 'object')
            if mapping['native'].get('test_source', {}).get('kind') == 'variable':
                ensure(element.get('item_field') == 'value', 'Variable source has only a value projection')
                return {'variable': self.reference(identifier, 'object')['variable']}
            ensure(mapping['native'].get('test_source', {}).get('kind') != 'none',
                   'singleton system source has no approved Variable Object acquisition')
            ensure(element.get('item_field') in mapping['native']['state_field_map'], 'unknown object_component field')
            values = {'object': self.reference(identifier, 'object'),
                      'field': mapping['native']['state_field_map'][element.get('item_field')]}
            if element.get('record_field') is not None:
                values['record_field'] = element.get('record_field')
            return {'values': values}
        if operation == 'count' and not self.native_recovery:
            # Canonical 0.4.1 admits count as one nested expression. OVAL
            # permits multiple components, but that population cannot be
            # represented by the single canonical count operand without
            # changing cardinality; retain the explicit fail-closed boundary.
            attributes(element, set())
            ensure(len(element) >= 1, 'count requires at least one component')
            self.conversion_warnings.append({
                'code': 'oval_count_lowered',
                'source_function': 'count',
                'source_arity': len(element),
                'semantic_basis': 'canonical count totals values across one or more ordered nested expressions',
                'independent_static_proof': 'UNPROVED',
                'scanner_evaluated': False,
            })
            values = [self.function(child) for child in element]
            return {'count': values[0] if len(values) == 1 else values}
        if operation == 'time_difference':
            # OVAL 5.12.3 time_difference is a first-class active native
            # expression.  It is deliberately not lowered through the
            # inactive generic function envelope: the active schema and RI
            # evaluator own its typed UTC/format semantics.  Unlike the
            # still-held migration envelope below, time_difference is an
            # approved production 0.4.1 operation and must not depend on
            # native-recovery mode.
            attributes(element, {'format_1', 'format_2'})
            ensure(1 <= len(element) <= 2, 'time_difference requires one or two components')
            formats = {key: element.get(key) for key in ('format_1', 'format_2') if key in element.attrib}
            allowed = {'year_month_day', 'month_day_year', 'day_month_year',
                       'seconds_since_epoch', 'win_filetime', 'cim_datetime'}
            ensure(all(value in allowed for value in formats.values()),
                   'unsupported time_difference format')
            values = [self.function(child) for child in element]
            return {'time_difference': {'values': values, **formats}}
        # The approved migration envelope is opt-in.  It is never emitted by
        # the historical/default path, which remains byte-compatible.  Options
        # are copied from OVAL only after exact lexical/range/arity checks; no
        # value evaluation or implicit cast is performed here.
        if self.native_recovery and operation in ('arithmetic', 'split', 'substring', 'count', 'begin', 'end'):
            required = ({'arithmetic_operation'} if operation == 'arithmetic' else
                        {'delimiter'} if operation == 'split' else
                        {'substring_start', 'substring_length'} if operation == 'substring' else
                        {'character'} if operation in ('begin', 'end') else set())
            attributes(element, required)
            ensure(set(element.attrib) == required, 'function options must be explicit')
            # OVAL count aggregates every component (not just one), while the
            # remaining recovered unary functions accept exactly one and
            # arithmetic accepts two or more. Preserve that distinction in
            # the canonical call envelope; never drop extra components.
            minimum = 2 if operation == 'arithmetic' else 1
            maximum = 1 if operation in ('split', 'substring', 'begin', 'end') else None
            ensure(len(element) >= minimum and (maximum is None or len(element) <= maximum),
                   'function arity mismatch')
            options = dict(element.attrib)
            if operation == 'arithmetic':
                ensure(options['arithmetic_operation'] in ('add', 'multiply'),
                       'unsupported arithmetic operation')
            elif operation == 'substring':
                for key, value in options.items():
                    ensure(re.fullmatch(r'[+-]?[0-9]+', value.strip()) is not None,
                           'substring option must be xsd:int')
                    number = int(value)
                    ensure(-2147483648 <= number <= 2147483647,
                           'substring option outside xsd:int')
                    options[key] = number
            from v04_variable_function_migration import canonical_expression
            # The migration envelope is recursive: nested OVAL functions must
            # not leave a legacy operator beside the canonical outer call.
            arguments = [canonical_expression(self.function(child), allow_existing=True) for child in element]
            expression = {'function': {'name': operation, 'arguments': arguments,
                                       'options': options}}
            self.conversion_warnings.append({'code': 'native_function_contract_v1',
                'source_function': operation, 'source_options': dict(element.attrib),
                'independent_static_proof': 'UNPROVED', 'scanner_evaluated': False})
            return expression
        ensure(operation in ('concat', 'regex_capture', 'merge', 'unique'), f'unsupported function: {operation}')
        attributes(element, {'pattern'} if operation == 'regex_capture' else
                   {'delimiter', 'sort', 'order'} if operation == 'merge' else set())
        ensure(len(element) and (operation != 'regex_capture' or (len(element) == 1 and 'pattern' in element.attrib)), 'function arity/pattern')
        values = [self.function(child) for child in element]
        if operation in ('merge', 'unique'):
            # OVAL aggregation consumes every component in document order.
            # The canonical 0.4 grammar represents that population directly
            # as a non-empty expression list; never hide it in a generic
            # function envelope, take the first component, or lower it to a
            # Set UNION. Each child remains an independent expression so
            # nested concat/Variable references retain their source graph.
            if operation == 'unique':
                # OVAL 5.12.3 defines unique over lexical strings, regardless
                # of the source component datatype.  Make that conversion
                # explicit for every source operand, not just collected Item
                # values.  The empty prefix is one-to-one and preserves
                # population, multiplicity, document order, and collection
                # status; record operands still fail in native concat typing.
                values = [{'concat': [{'literal': ''}, value]} for value in values]
                return {'unique': values if len(values) > 1 else values[0]}
            ensure(element.get('sort', 'document') in ('document', 'lexical', 'numeric', 'natural')
                   and element.get('order', 'ascending') in ('ascending', 'descending'), 'unsupported merge sort/order')
            return {'merge': {'delimiter': element.get('delimiter', ''), 'sort': element.get('sort', 'document'),
                              'order': element.get('order', 'ascending'),
                              'values': values if len(values) > 1 else values[0]}}
        ensure(operation != 'concat' or len(values) >= 2, 'concat requires at least two components')
        return {'concat': values} if operation == 'concat' else {'regex_capture': {'pattern': element.get('pattern'), 'value': values[0]}}

    def literal(self, source_type, text):
        return literal(source_type, text)

    def operand(self, element, *, enum_aliases=None):
        if element.get('var_ref'):
            variable = self.source.node(self.component_id, element.get('var_ref'), 'variable')
            # Cross-datatype OVAL casts can produce error/unknown results; do
            # not silently infer a target type from a literal array's values.
            ensure(variable.get('datatype') == element.get('datatype', 'string'), 'Variable cast outside bounded proof')
            if self.renamed_enum_projection(element.get('var_ref')):
                ensure(enum_aliases is not None, 'renamed enum projection requires a matching enum consumer')
                self.enum_variable(element.get('var_ref'), enum_aliases)
            value = self.reference(element.get('var_ref'), 'variable')
            if (isinstance(value, list) and
                    getattr(self.source, 'standalone_oval', False) and
                    self.preserve_source_variables and
                    not self.renamed_enum_projection(element.get('var_ref'))):
                # Preserve the original Variable identity in standalone source
                # parity. Inline arrays would retain values but silently drop
                # the Variable graph (notably Set operands and Filter States).
                return {'variable': self.named_variable(element.get('var_ref'))}
            return value
        return self.literal(element.get('datatype', 'string'), element.text or '')

    def parameter(self, element, *, operations=('equals',), datatype='string'):
        attributes(element, {'datatype', 'operation', 'var_ref', 'var_check'})
        ensure(not len(element) and element.get('datatype', datatype) == datatype and
               element.get('operation', 'equals') in operations, 'unsupported acquisition parameter comparison/type')
        value = self.operand(element)
        if isinstance(value, list):
            # One immutable value is a single invocation input. Multiple values
            # need a source-backed acquisition rule, not an implicit fan-out.
            ensure(len(value) == 1 and element.get('var_check', 'all') in ('all', 'at least one', 'only one'),
                   'multivalue/complement acquisition parameter requires an approved expansion rule')
            return value[0]
        ensure('var_check' not in element.attrib or (element.get('var_ref') and
               element.get('var_check') == 'all'), 'acquisition parameter var_check outside bounded proof')
        ensure(isinstance(value, (str, int, float, dict)), 'array acquisition parameter unsupported')
        return value

    def renamed_enum_projection(self, identifier, active=None):
        """Detect a renamed value domain before a generic string consumer.

        Field-name projection also changes enum values. It is safe inside a
        proved enum comparison, but not inside arbitrary string concatenation,
        command parameters or direct Variable Tests without an inverse adapter.
        Cache source facts only; consumer approval is checked on every use.
        """
        if identifier in self.enum_projection_cache:
            return self.enum_projection_cache[identifier]
        active = set() if active is None else active
        ensure(identifier not in active, f'cyclic variable dependency: {identifier}')
        active.add(identifier)
        variable = self.source.node(self.component_id, identifier, 'variable')
        renamed = False
        for node in variable.iter():
            if node.tag == f'{{{OVAL}}}variable_component':
                renamed |= self.renamed_enum_projection(node.get('var_ref'), active)
            elif node.tag == f'{{{OVAL}}}object_component':
                obj = self.source.node(self.component_id, node.get('object_ref'), 'object')
                mapping = self.capability(obj, 'object')
                field = node.get('item_field')
                crosswalk = mapping['native'].get('state_value_crosswalk', {}).get(field)
                renamed |= bool(crosswalk)
        active.remove(identifier)
        self.enum_projection_cache[identifier] = renamed
        return renamed

    def enum_variable(self, identifier, aliases, active=None):
        """Return a typed reference in this consumer's approved enum domain.

        Closed literal/reference/unique graphs get separate translated copies,
        preserving their original generic string uses. Renamed Item fields
        already project native values, so matching-domain runtime projections
        need no rewriting. Arbitrary runtime strings and other functions still
        require a source-preserving adapter; never invent an input convention.
        """
        if not self.renamed_enum_projection(identifier):
            from v04_direct_enum_variables import closed_enum_variable
            return closed_enum_variable(self, identifier, aliases)
        active = set() if active is None else active
        ensure(aliases and len(set(aliases.values())) == len(aliases),
               'runtime enum Variable requires a bijective alias-domain projection')
        ensure(identifier not in active, 'cyclic enum Variable')
        active.add(identifier)
        variable = self.source.node(self.component_id, identifier, 'variable')
        ensure(local_name(variable) == 'local_variable' and variable.get('datatype') == 'string'
               and len(variable) == 1, 'runtime enum Variable requires an approved alias-domain projection')

        def expression(node):
            name = local_name(node)
            if name == 'variable_component':
                return self.enum_variable(node.get('var_ref'), aliases, active)
            if name == 'unique' and len(node) == 1:
                return expression(node[0])
            ensure(name == 'object_component',
                   'runtime enum Variable requires an approved alias-domain projection')
            obj = self.source.node(self.component_id, node.get('object_ref'), 'object')
            mapping = self.capability(obj, 'object')
            source_field = node.get('item_field')
            crosswalk = mapping['native'].get('state_value_crosswalk', {}).get(source_field)
            field = mapping['native']['state_field_map'].get(source_field)
            domain = mapping['native'].get('state_value_enums', {}).get(field, [])
            declared = mapping.get('migration_crosswalk', {}).get(crosswalk, {})
            ensure(domain and {k: v for k, v in declared.items() if v in domain} == aliases,
                   'runtime enum Variable requires an approved alias-domain projection')
        expression(variable[0])
        active.remove(identifier)
        return {'variable': self.native_name(variable, 'variable')}

    def record_predicate(self, element, mapping):
        """Preserve a complete record before combining its named field results."""
        attributes(element, {'datatype', 'operation', 'mask', 'entity_check', 'check_existence'})
        ensure(element.get('operation', 'equals') == 'equals', 'unsupported record comparator')
        ensure(element.get('mask', 'false') in ('true', 'false'), 'unsupported record mask lexical value')
        found = element.get('check_existence', 'at_least_one_exists')
        matching = element.get('entity_check', 'all')
        ensure(found in FIELD_EXISTENCE and matching in MATCHING,
               'record absence/quantifier outside bounded source proof')
        ensure(len(element) and not (element.text or '').strip(), 'record requires named fields')
        if found == 'none_exist':
            # OVAL existence is resolved before member comparisons. The
            # canonical record predicate represents the confirmed empty
            # population without inventing field results; retain the authored
            # child shape in provenance as an explicit ignored-control note.
            self.conversion_warnings.append({
                'code': 'oval_record_absence_fields_ignored',
                'source_element': local_name(element),
                'source_attributes': dict(element.attrib),
                'source_sha256': digest(xml_identity(element)),
                'ignored_field_count': len(element),
                'semantic_basis': 'OVAL record check_existence none_exist takes precedence',
                'independent_static_proof': 'OVAL_5_12_3_EXISTENCE_PRECEDENCE',
            })
            return {'record': {'records_found': 'none'}}
        fields, source_names = {}, set()
        for child in element:
            name = child.get('name')
            ensure(child.tag == f'{{{OVAL}}}field' and name and name not in source_names
                   and not any('A' <= c <= 'Z' for c in name), 'invalid/duplicate original record field')
            source_names.add(name)
            if mapping['capability'] == 'independent.yamlfilecontent':
                from v04_direct_yaml_records import yaml_record_key
                name = yaml_record_key(name)
                ensure(name not in fields, 'duplicate decoded YAML record key')
            fields[name] = self.predicate(child, mapping, record_field=True)
        # Member lookup is inside this record: missing required members remain
        # errors. Field-value cardinality does not turn lookup failure into an
        # empty successful record, or borrow a value from another record.
        record = {'records_found': FIELD_EXISTENCE[found], 'records_matching': MATCHING[matching],
                  'fields': fields}
        if element.get('mask', 'false') == 'true':
            # OVAL mask is a report-only directive; it does not alter the
            # comparison or collected population. The canonical record
            # predicate uses the equivalent explicit redaction marker.
            record['redact_result'] = True
        return {'record': record}

    def predicate(self, element, mapping, selector=False, *, record_field=False):
        nil = '{http://www.w3.org/2001/XMLSchema-instance}nil'
        if (not selector and mapping.get('capability') == 'variable.value' and
                local_name(element) == 'value' and getattr(self, '_variable_result_datatype', '')):
            # time_difference has an integer native result even when the
            # original OVAL local_variable declared datatype=string. Copy the
            # State entity for conversion; source XML remains untouched and
            # source identity/provenance continue to use its original bytes.
            element = deepcopy(element)
            element.set('datatype', self._variable_result_datatype)
        if selector and nil in element.attrib:
            # OVAL unix.sshd nil filepath means the platform default
            # configuration file. The active native Object requires an
            # explicit selector, so materialize the documented Linux default
            # while retaining the original nil XML in source provenance.
            if mapping['capability'] == 'unix.sshd' and local_name(element) == 'filepath':
                attributes(element, {nil, 'datatype'})
                ensure(element.get(nil) in ('true', '1') and not len(element) and not (element.text or '').strip(),
                       'unsupported nil selector')
                self.conversion_warnings.append({
                    'code': 'oval_sshd_nil_filepath_materialized',
                    'source_element': local_name(element),
                    'source_sha256': digest(xml_identity(element)),
                    'native_default': '/etc/ssh/sshd_config',
                    'semantic_basis': 'OVAL unix.sshd nil filepath selects the platform default configuration path',
                    'independent_static_proof': 'OVAL_5_12_3_UNIX_SSHD_DEFAULT_PATH',
                })
                return {'equals': '/etc/ssh/sshd_config'}
            allowed = {nil, 'datatype'}
            # OVAL nil filename selects directory Items. Explicit default
            # equality preserves that selection; other operations stay strict.
            if mapping['capability'] == 'unix.file' and local_name(element) == 'filename':
                allowed.add('operation')
                ensure(element.get('operation', 'equals') == 'equals', 'unsupported nil filename comparator')
            attributes(element, allowed)
            field = mapping['native'].get('selector_map', {}).get(local_name(element))
            ensure(field in mapping['native'].get('nullable_selectors', ('name',)) and
                   element.get(nil) in ('true', '1') and not len(element) and not (element.text or '').strip(),
                   'unsupported nil selector')
            datatype = 'int' if mapping['native']['field_datatypes'][field] == ['integer'] else 'string'
            # Original EntityObjectIntType requires explicit datatype=int;
            # EntityObjectStringType alone permits its omitted fixed string type.
            ensure(element.get('datatype', 'string' if datatype == 'string' else None) == datatype,
                   'nil selector datatype mismatch')
            return None
        if element.get('datatype') == 'record':
            ensure(not selector and not record_field, 'nested/selector record outside source grammar')
            return self.record_predicate(element, mapping)
        attributes(element, {'datatype', 'operation', 'mask', 'var_ref', 'var_check'} |
                   ({'name', 'entity_check'} if record_field else set() if selector else {'entity_check', 'check_existence'}))
        ensure(not len(element), 'record/nested entity unsupported')
        existence = element.get('check_existence', 'at_least_one_exists')
        if existence == 'none_exist':
            ensure(not selector and not len(element),
                   'record/selector absence shape unsupported')
            ignored = set(element.attrib) - {'check_existence'}
            if ignored:
                # OVAL Test/State existence is evaluated before any entity
                # comparator. With no matching entity, the comparator cannot
                # change the result. Preserve the source shape in provenance,
                # but do not fabricate a native comparator on an absent field.
                self.conversion_warnings.append({
                    'code': 'oval_absence_comparator_ignored',
                    'source_element': local_name(element),
                    'source_attributes': dict(element.attrib),
                    'source_sha256': digest(xml_identity(element)),
                    'ignored_attributes': sorted(ignored),
                    'semantic_basis': 'OVAL check_existence none_exist takes precedence',
                    'independent_static_proof': 'OVAL_5_12_3_EXISTENCE_PRECEDENCE',
                })
            return {'values_found': 'none'}
        operation = element.get('operation', 'equals')
        ensure(existence in FIELD_EXISTENCE and operation in COMPARISONS, 'unsupported entity existence/comparator')
        if operation == 'case insensitive not equal':
            ensure(element.get('datatype', 'string') == 'string', 'case-insensitive inequality requires string datatype')
        datatype = element.get('datatype', 'string')
        if datatype == 'float':
            # The source contract is explicit about expected-value rounding;
            # retain the lexical entity and contract binding in provenance. The
            # converter does not claim scanner/runtime equivalence here.
            self.conversion_warnings.append({
                'code': 'native_float_binary32_contract',
                'source_element': local_name(element),
                'source_attributes': dict(element.attrib),
                'source_sha256': digest(xml_identity(element)),
                'contract': 'scap-ng-0.4.1-binary32-comparisons/1',
                'contract_sha256': '676dfd1bbe1e83e781e68c9c66fd4e53ed6f9da4278affbd0a877edf49ab03dd',
                'source_lexical': element.text,
                'rounding': 'direct_decimal_to_ieee754_binary32_nearest_even',
                'independent_static_proof': 'CONTRACT_AND_EXACT_LEXICAL_CONVERSION',
                'scanner_evaluated': False,
            })
        if operation in ('greater than', 'greater than or equal', 'less than or equal') and datatype not in SPECIAL_TYPES:
            ensure(datatype == 'int', 'ordered comparison expansion requires integer source datatype')
        crosswalk = mapping['native'].get('selector_value_crosswalk' if selector else 'state_value_crosswalk', {}).get(local_name(element))
        field = mapping['native']['state_field_map'].get(local_name(element))
        domain = mapping['native'].get('state_value_enums', {}).get(field, [])
        aliases = dict(mapping['migration_crosswalk'][crosswalk]) if crosswalk else {}
        if (not selector and mapping['capability'] == 'windows.ntuser' and field == 'type'
                and '' in domain and mapping['migration_crosswalk'].get('source_defect_corrections', {}).get(
                    'legacy_empty_registry_type_state')):
            # The approved State domain explicitly preserves this lexical value.
            # It is not a new collected Item type or an absence predicate.
            aliases[''] = ''
        enum_aliases = ({k: v for k, v in aliases.items() if v in domain}
                        if crosswalk and operation in ('equals', 'not equal') else None)
        value = self.operand(element, enum_aliases=enum_aliases)
        if isinstance(value,dict) and 'input' in value:
            ensure(not selector and not crosswalk,'Assessment Input acquisition/enum projection outside supported expected-value binding')
        native_enum_variable = False
        if crosswalk:
            if operation == 'not equal' and not selector:
                # Equality and inequality are invariant under a bijection of
                # the complete enum domain. Lexical/regex operations are not.
                renamed_domain = {k: v for k, v in aliases.items() if v in domain}
                ensure(renamed_domain and len(set(renamed_domain.values())) == len(renamed_domain),
                       'unsupported enum comparison/value')
            elif operation != 'equals':
                # Original Object/Item hives are a closed, case-distinct domain.
                # The independent XSD relation proof covers every pair (including
                # the empty error placeholder). Only nonempty literal acquisition
                # selectors are admitted; States and dynamic operands stay strict.
                enumeration = mapping['native'].get('selector_value_enums', {}).get(local_name(element), [])
                domain = {k: v for k, v in aliases.items() if v in enumeration}
                ensure(selector and mapping['capability'] == 'windows.registry' and local_name(element) == 'hive'
                       and operation == 'case insensitive equals' and element.get('datatype', 'string') == 'string'
                       and not element.get('var_ref') and isinstance(value, str) and value in domain
                       and len({k.casefold() for k in domain}) == len(domain)
                       and len(set(domain.values())) == len(domain), 'unsupported enum comparison/value')
                operation = 'equals'
            # Static Variables retain their ordered values (including duplicates)
            # and the consumer's independent var_check. A crosswalk renames each
            # value; it must not turn the collection into OR or collapse it.
            if isinstance(value, dict):
                field = mapping['native']['state_field_map'].get(local_name(element))
                domain = mapping['native'].get('state_value_enums', {}).get(field, [])
                value = self.enum_variable(element.get('var_ref'), {k: v for k, v in aliases.items() if v in domain})
                native_enum_variable = True
            else:
                expected = value if isinstance(value, list) else [value]
                ensure(all(isinstance(v, str) and v in aliases for v in expected),
                       'unsupported enum comparison/value')
                renamed = [aliases[v] for v in expected]
                value = renamed if isinstance(value, list) else renamed[0]
        if selector:
            field = mapping['native'].get('selector_map', {}).get(local_name(element))
            enumeration = mapping['native'].get('selector_value_enums', {}).get(field)
            if enumeration:
                ensure(operation == 'equals', 'unsupported enum selector comparator')
                if isinstance(value, dict) and not native_enum_variable and not crosswalk:
                    from v04_direct_enum_variables import validate_identity_enum_variable
                    ensure(set(value) == {'variable'}, 'unsupported enum selector operand')
                    validate_identity_enum_variable(self, value['variable'], enumeration)
                    native_enum_variable = True
                expected = value if isinstance(value, list) else [value]
                ensure(native_enum_variable or all(isinstance(v, str) and v in enumeration for v in expected),
                       'enum selector requires known supported values')
        if not selector:
            native_field = mapping['native']['state_field_map'].get(local_name(element))
            enumeration = mapping['native'].get('state_value_enums', {}).get(native_field)
            if enumeration and operation != 'pattern match':
                expected = value if isinstance(value, list) else [value]
                ensure(native_enum_variable or all(isinstance(v, str) and v in enumeration for v in expected),
                       'unsupported enum comparison/value')
            elif enumeration:
                # Regex expected values need not be enum members. This path
                # has no value crosswalk: alias-domain patterns remain blocked
                # above, rather than being applied to renamed native values.
                ensure(element.get('datatype', 'string') == 'string', 'enum regex requires string datatype')
        result = {comparison(element.get('datatype', 'string'), operation, COMPARISONS[operation]): value}
        # YAML values, typed operation names and declared Variables/Inputs
        # express the complete source domain. Do not emit a second field tag.
        if element.get('var_ref'):
            ensure(element.get('var_check', 'all') in MATCHING, 'unsupported var_check')
            result['value_match'] = MATCHING[element.get('var_check', 'all')]
            # Keep the source consumer's requested datatype visible when the
            # expected value is a Variable. This is not a declaration-level
            # Variable type and does not cast collected evidence; it gives the
            # operation-directed evaluator its source comparison request.
            result['datatype'] = native_datatype(element.get('datatype', 'string'))
        if not selector:
            ensure(element.get('entity_check', 'all') in MATCHING, 'unsupported entity_check')
            result.update(values_found=FIELD_EXISTENCE[existence], values_matching=MATCHING[element.get('entity_check', 'all')])
        ensure(element.get('mask', 'false') in ('true', 'false'), 'unsupported mask lexical value')
        if element.get('mask', 'false') == 'true':
            # OVAL masking is presentation-only. Keep the typed comparison
            # intact and mark only the reported evidence for redaction.
            result['redact_result'] = True
        return result


def dependency_blockers(source, node, mappings, *, native_recovery=False):
    """Probe independent obligations even when an earlier sibling failed.

    Uses the same conversion primitives, never a second acceptance grammar.
    Unsupported capability internals remain unidentified, not guessed support.
    """
    from v04_direct_inventory import issue
    problems = []
    component, identifier, kind = node['component'], node['id'], node['kind']
    element = source.node(component, identifier, kind)

    def probe(label, method, *args):
        try:
            method(*args)
        except (UnsupportedSource, ValueError) as error:
            problem = issue(blocker_category(str(error)), str(error), identifier, component)
            problem['source_path'] = label
            problems.append(problem)

    visitor = AssessmentConverter(source, component, mappings, native_recovery=native_recovery)
    probe('closure', visitor.reference, identifier, kind)
    # Quantifier support is independent of which capability failed first.
    if kind == 'test':
        found = element.get('check_existence', 'at_least_one_exists')
        probe('@check_existence', (native_items_found if native_recovery else
              lambda value: ensure(value in EXISTENCE, f'unsupported Test existence: {value}')), found)
    if kind in ('state', 'object'):
        try:
            mapping = visitor.capability(element, kind)
        except UnsupportedSource:
            return problems
        for number, child in enumerate(element):
            label, name = f'{child.tag}[{number}]', local_name(child)
            if kind == 'state':
                probe(label, visitor.predicate, child, mapping)
            elif name in mapping['native'].get('selector_map', {}):
                probe(label, visitor.predicate, child, mapping, True)
            elif name in mapping['native'].get('collection_parameter_source_map', {}):
                probe(label, visitor.parameter, child)
            if child.tag == '{' + OVAL + '}filter':
                probe(label, visitor.filter, child, mapping)
            if child.tag == '{' + OVAL + '}set':
                for nested in child.iter():
                    if nested.tag == '{' + OVAL + '}set':
                        probe(label, visitor.set_expression, nested, mapping)
                    elif nested.tag == '{' + OVAL + '}filter':
                        probe(label, visitor.filter, nested, mapping)
    if kind == 'variable' and local_name(element) == 'local_variable':
        for child in element.iter():
            if child is not element:
                probe(child.tag, visitor.function, child)
    return problems


def convert_manual_only_rule(source, source_id):
    """Convert an OCIL-only Rule to a manual Assessment without automation."""
    from scap_ng_tools.converter.manual04 import manual_rule
    ensure(source_id in source.rules, f'source Rule not found: {source_id}')
    rule = source.rules[source_id]
    title = rule.findtext(f'{{{XCCDF}}}title', '')
    control = re.search(r'SV-\d+', source_id)
    local_title = title + (' ' + control.group() if control else '')
    rule_id = native_identifier(rule, 'rule', local_title)
    assessment_id = native_identifier(rule, 'assessment', local_title + ' manual')
    documents, binding = manual_rule(source, rule, title=title, rule_id=rule_id,
                                      assessment_id=assessment_id)
    binding['source_selection_policy'] = 'ocil_only_manual_assessment'
    binding['source_checks'] = [{'system': check.get('system'), 'selector': check.get('selector', ''),
                                 'sha256': digest(xml_identity(check)), 'source': xml_identity(check),
                                 'default': check.get('selector', '') == ''}
                                for check in rule.findall(f'{{{XCCDF}}}check')]
    return documents, binding


def native_applicability(level):
    """Lower one source level without merging it with ancestors."""
    if not level or not level.get('conditions'):
        return None
    return {'any_of': [{'condition': condition['id']} for condition in level['conditions']]}


def native_group(source, group, rule_links):
    """Project nested XCCDF Group structure and local platforms only.

    Canonical 0.4.1 currently defines ``requires``/``conflicts`` on Rules,
    not Groups.  Do not silently drop authored Group relationships: retain
    source identity in the diagnostic and fail closed until the coordinated
    canonical mapping is approved.
    """
    from v04_source_metadata import source_relationships, validate_relationship_targets
    relationships = source_relationships(group)
    source_identity = digest(xml_identity(group))
    ensure(not relationships['requires'] and not relationships['conflicts'],
           'XCCDF Group relationships require a canonical non-flattening mapping: '
           + (group.get('id') or '<missing-id>') + ' source-identity=' + source_identity)
    level = source.applicability_level(group)
    source_group_id = group.get('id')
    ensure(source_group_id, 'XCCDF Group has no source id')
    # Group titles are presentation metadata and are not unique in authentic
    # DISA benchmarks.  Derive the native identity from the authored source ID
    # so sibling/nested Groups cannot alias while keeping the exact source
    # identity remains deterministically traceable against the pinned source
    # package through the source-derived stem and digest.
    value = {'id': source_native_identifier(source_group_id, 'group-'),
             'groups': [native_group(source, child, rule_links)
                        for child in group.findall(f'{{{XCCDF}}}Group')],
             'rules': [rule_links[r.get('id')] for r in group.findall(f'{{{XCCDF}}}Rule')
                       if r.get('id') in rule_links]}
    title = group.findtext(f'{{{XCCDF}}}title')
    if title is not None: value['title'] = title
    expression = native_applicability(level)
    if expression is not None: value['applicability'] = expression
    return value


def convert_rule(source, source_id, mappings, *, human_compact=True, native_recovery=False):
    """Convert one entire automated closure; failures leave no emitted artifacts."""
    documents = {}
    ensure(source_id in source.rules, f'source Rule not found: {source_id}')
    rule = source.rules[source_id]
    component, definition, omitted_checks = source.automated_check(rule)
    converter = AssessmentConverter(source, component, mappings,
                                     canonical_variable_functions=False,
                                     human_compact=human_compact, native_recovery=native_recovery)
    if getattr(source,'draft_compatibility',False) or getattr(source, 'native_recovery', False):
        from v04_draft_inputs import check_exports
        converter.bound_exports=check_exports(source,rule)
    expression = converter.reference(definition, 'definition')
    title = rule.findtext(f'{{{XCCDF}}}title', '')
    # Local Assessments retain a human-recognizable source control discriminator.
    # These are not promoted/global shared-library names (Decision 11/12).
    control = re.search(r'SV-\d+', source_id)
    local_title = title + (' ' + control.group() if control else '')
    rule_id = native_identifier(rule, 'rule', local_title)
    assessment_id = native_identifier(rule, 'assessment', local_title)
    assessment = {'id': assessment_id, 'version': 1, 'assessment_title': title,
        'mode': 'automated', 'class': source.node(component, definition, 'definition').get('class'),
        'specification': {'id': 'scap-ng.pre-alpha.assessment', 'version': '0.4.1'}}
    for section in ('shared_objects', 'variables'):
        if getattr(converter, section):
            assessment[section] = getattr(converter, section)
    if converter.inputs:
        assessment['inputs']=converter.inputs
    assessment.update(tests=converter.tests, evaluate=expression)
    documents[f"authoring/direct-slice/assessments/{artifact_filename(assessment_id, 'assessment')}"] = {'assessment': assessment}
    # This is a compilation fixture, not a full Rule-policy renderer.
    from v04_source_metadata import (source_description_text, source_identifiers,
                                     source_relationships, source_remediation,
                                     source_references, source_standard_metadata,
                                     validate_relationship_targets)
    relationships = source_relationships(rule)
    validate_relationship_targets(relationships, source.nodes[source.benchmark_component])
    source_metadata = source_standard_metadata(rule)
    native_rule = {'id': rule_id, 'version': rule.findtext(f'{{{XCCDF}}}version', ''), 'title': title,
        'severity': rule.get('severity', 'unknown'), 'role': effective_xccdf_role(rule), 'weight': float(rule.get('weight', '1')),
        'discussion': source_description_text(rule), 'rationale': None,
        'extensions': {}, 'warnings': [], 'identifiers': source_identifiers(rule),
        'references': source_references(rule),
        'requires': relationships['requires'], 'conflicts': relationships['conflicts'],
        'parameters': {}, 'remediation': source_remediation(rule), 'organizational_input_requirements': {},
        'assessment_choices': {'automated': {'assessment': assessment_id}}, 'default_assessment_choice': 'automated'}
    local_applicability = native_applicability(source.applicability_level(rule))
    if local_applicability is not None:
        native_rule['applicability'] = local_applicability
    optional_metadata = ('discussion', 'rationale', 'extensions', 'warnings', 'identifiers', 'references', 'remediation')
    omitted_metadata = [key for key in optional_metadata if native_rule[key] in (None, '', [], {})]
    for key in omitted_metadata:
        native_rule.pop(key)
    documents[f"authoring/direct-slice/rules/{artifact_filename(rule_id, 'rule')}"] = {'rule': native_rule}
    # OCIL is an optional manual alternative.  It is never selected as the
    # default when an OVAL check exists, and its source graph is not executed.
    manual_alternatives = []
    for number, check in enumerate(source.manual_checks(rule)):
        from scap_ng_tools.converter.manual04 import _choice_assessment
        manual_id = native_identifier(rule, 'assessment', local_title + f' manual {number}')
        manual_document, manual_provenance = _choice_assessment(
            source, rule, check, assessment_id=manual_id, title=title)
        manual_path = f"authoring/direct-slice/assessments/{artifact_filename(manual_id, 'assessment')}"
        ensure(manual_path not in documents, 'duplicate OCIL manual Assessment identity')
        documents[manual_path] = manual_document
        native_rule['assessment_choices']['manual'] = {'assessment': manual_id}
        manual_alternatives.append({'assessment': manual_id, **manual_provenance})
    from scap_ng_tools.converter._v04_semantic.v04_input_presence import presence_contract
    from scap_ng_tools.authoring.input_discovery import validate_choice_map
    if converter.input_bindings:
        native_rule['assessment_choices']['automated']['inputs'] = converter.input_bindings
    # Validate all native Input consumers before emitting a Rule. The direct
    # converter has no author-supplied discovery map, so the packaged map is
    # always the exact compiler derivation (including the empty case).
    if converter.inputs or converter.input_bindings:
        presence_contract(assessment)
        parameters = {p['id']: p for p in converter.policy_parameters.values()}
        rows = validate_choice_map(assessment, converter.input_bindings, parameters)
        native_rule['organizational_input_requirements'] = {'automated': rows} if rows else {}
    binding = {'source_rule': source_id, 'source_rule_sha256': digest(xml_identity(rule)),
        'component': component, 'definition': definition, 'native_rule': rule_id, 'assessment': assessment_id,
        'dependencies': converter.used, 'omitted_checks': omitted_checks,
        'source_checks': [{'system': check.get('system'), 'selector': check.get('selector', ''),
                           'sha256': digest(xml_identity(check)), 'source': xml_identity(check),
                           'default': check.get('selector', '') == ''}
                          for check in rule.findall(f'{{{XCCDF}}}check')],
        'source_selection_policy': 'oval_preferred_manual_ocil_alternative',
        'source_applicability': source.applicability_context(rule)}
    if manual_alternatives:
        binding['manual_alternatives'] = manual_alternatives
    if source_metadata:
        # Keep standard XCCDF metadata source-linked until canonical generic
        # Rule metadata/remediation semantics are approved; never flatten or
        # silently drop authored order, attributes, duplicates or text.
        binding['source_standard_metadata'] = source_metadata
    source_test_controls = []
    for identifier, used in sorted(converter.used.items()):
        if used.get('kind') != 'test':
            continue
        test_source = source.node(component, identifier, 'test')
        if test_source.get('check_existence') == 'all_exist':
            source_test_controls.append({
                'source_test': identifier,
                'source_test_sha256': digest(xml_identity(test_source)),
                'source_test_attributes': dict(test_source.attrib),
                'native_items_found': 'one_or_more',
                'semantic_basis': 'SCAP-NG 0.4.1 item_requirement one_or_more; no synthetic nonexistent Items',
                'proof_status': 'native_representability_only',
                'runtime_equivalence': 'not_proved',
            })
    if source_test_controls:
        binding['source_test_controls'] = source_test_controls
    binding['authoring_contract_migration'] = {'owner_decision_date': '2026-10-31',
        'decisions': [1, 3, 6, 10, 13, 14], 'requires_fresh_proof': True,
        'omitted_empty_optional_metadata': omitted_metadata,
        'native_identity_sources': [{'kind': kind, 'native_id': ident, 'source_id': original}
                                    for (kind, ident), original in sorted(converter.native_names.items())
                                    if ident not in {item['native_id'] for item in converter.synthetic_variables}],
        'native_synthetic_variables': converter.synthetic_variables,
        'native_inlined_variables': sorted(converter.inlined_variables)}
    if converter.selector_equivalences:
        binding['selector_equivalences'] = converter.selector_equivalences
    if converter.enum_variable_equivalences:
        binding['enum_variable_equivalences'] = converter.enum_variable_equivalences
    if converter.human_compaction:
        # Explicitly separate presentation candidates from accepted source proofs.
        binding['human_authoring_compaction_review'] = converter.human_compaction
        binding['independent_static_proof_eligible'] = False
        binding['conversion_status'] = 'CONVERTED_UNVERIFIED'
    warnings = list(converter.conversion_warnings)
    for check in rule.findall(f'{{{XCCDF}}}check'):
        if check.get('system') != OVAL:
            continue
        for reference in check.findall(f'{{{XCCDF}}}check-content-ref'):
            warning = getattr(source, 'catalog_warnings', {}).get(reference.get('href'))
            if warning:
                warnings.append({**warning, 'definition': definition,
                    'definition_sha256': digest(xml_identity(source.node(component, definition, 'definition')))})
    if warnings:
        binding['conversion_warnings'] = list({digest(w): w for w in warnings}.values())
        binding['source_variable_context'] = {k: v for k, v in converter.used.items() if v['kind'] == 'variable'}
        binding['independent_static_proof_eligible'] = False
        binding['conversion_status'] = 'CONVERTED_UNVERIFIED'
    if converter.policy_parameters:
        binding['policy_parameters']=converter.policy_parameters
    return documents, binding


def convert(source: SourceModel, rule_ids: list[str], *, human_compact=True, native_recovery=False):
    """Strict focused API; any unsupported selection fails the entire request."""
    ensure(rule_ids and len(set(rule_ids)) == len(rule_ids), 'distinct source Rules required')
    mappings = load_mappings()
    documents, bindings = {}, []
    for source_id in rule_ids:
        rule = source.rules[source_id]
        if not any(check.get('system') == OVAL
                   for check in rule.findall(f'{{{XCCDF}}}check')):
            native, binding = convert_manual_only_rule(source, source_id)
        else:
            native, binding = convert_rule(source, source_id, mappings,
                                            human_compact=human_compact,
                                            native_recovery=native_recovery)
        ensure(not set(native) & set(documents), 'native Rule/Assessment name collision in selected source Rules')
        documents.update(native)
        bindings.append(binding)
    return assemble_subset(source, documents, bindings, mappings, native_recovery=native_recovery)


def render_profiles(source, rule_ids, rule_links):
    """Flatten source XCCDF Profile inheritance into independent native Profiles."""
    profiles, profile_trace, native_ids = [], [], set()
    for profile in source.benchmark.findall(f'{{{XCCDF}}}Profile'):
        lineage = source.profile_lineage(profile)
        overrides = source.profile_overrides(profile)
        selection = {identifier: source.rule_selected(source.rules[identifier], profile,
                                                     resolved_overrides=overrides)
                     for identifier in rule_ids}
        identifier = native_identifier(profile, 'profile')
        ensure(identifier not in native_ids, f'generated native Profile ID collision: {identifier}')
        native_ids.add(identifier)
        profiles.append({'id': identifier, 'title': profile.findtext(f'{{{XCCDF}}}title'),
                         'disabled_rules': [rule_links[rule] for rule, enabled in selection.items()
                                            if not enabled]})
        profile_trace.append({
            'source_id': profile.get('id'),
            'source_sha256': digest(xml_identity(profile)),
            'native_id': identifier,
            'source_profile_chain': [
                {'source_id': layer.get('id'), 'source_sha256': digest(xml_identity(layer))}
                for layer in lineage],
            'selected': selection,
            'disabled_original_rule_ids': [rule for rule, enabled in selection.items() if not enabled],
        })
    return profiles, profile_trace


def assemble_subset(source, documents, rule_trace, mappings, *, native_recovery=False):
    """Project selection only over emitted Rules; an empty subset has no package."""
    from v04_source_metadata import source_description_text
    rule_ids = [row['source_rule'] for row in rule_trace]
    rule_links = {row['source_rule']: row['native_rule'] for row in rule_trace}
    benchmark = source.benchmark
    source_benchmark_id = benchmark.get('id')
    ensure(source_benchmark_id, 'source Benchmark has no id')
    benchmark_title = benchmark.findtext(f'{{{XCCDF}}}title', '')
    benchmark_native_id = benchmark_native_identifier(benchmark_title, source.source_filename)
    platform_native_id = source_native_identifier(source_benchmark_id + '\x00platform', 'platform-')
    applicability_native_id = source_native_identifier(source_benchmark_id, 'applicability-')
    ensure(all(source.rule_selected(source.rules[identifier]) for identifier in rule_ids), 'disabled source defaults unsupported')
    profiles, profile_trace = render_profiles(source, rule_ids, rule_links)
    wrapper = {'id': benchmark_native_id, 'ng_schema_version': '0.4.1', 'use_case': 'compliance',
        'version': {'value': benchmark.findtext(f'{{{XCCDF}}}version', '')},
        'assessment_specifications': [{'id': 'scap-ng.pre-alpha.assessment', 'version': '0.4.1'}],
        'title': [{'text': benchmark.findtext(f'{{{XCCDF}}}title', ''), 'language': 'en'}],
        'description': [{'text': source_description_text(benchmark), 'language': 'en'}],
        'language': benchmark.get('{http://www.w3.org/XML/1998/namespace}lang'),
        'status': [{'value': child.text, **child.attrib} for child in benchmark.findall(f'{{{XCCDF}}}status')],
        'metadata': {'partial_conversion': True, 'conversion_scope': 'automated_assessment_selection_subset',
                     'omitted_rule_count': len(source.rules) - len(rule_ids),
                     'source_benchmark_id': source_benchmark_id},
        'notices': [], 'front_matter': [], 'rear_matter': [], 'references': [], 'text_blocks': [],
        'platform': {'id': platform_native_id, 'title': 'Source Benchmark platform restriction'},
        'applicability_catalog': applicability_native_id, 'scoring': [], 'parameters': [], 'default_selection': True,
        'groups': [native_group(source, group, rule_links) for group in benchmark.findall(f'{{{XCCDF}}}Group')], 'profiles': profiles, 'rules': list(rule_links.values())}
    benchmark_applicability = native_applicability(source.applicability_level(benchmark))
    if benchmark_applicability is not None:
        wrapper['platform']['applicability'] = benchmark_applicability
    parameters={}
    for binding in rule_trace:
        for key,value in binding.get('policy_parameters',{}).items():
            ensure(key not in parameters or parameters[key]==value,'conflicting publisher Parameter binding')
            parameters[key]=value
    if parameters:
        wrapper['parameters']=[parameters[key] for key in sorted(parameters)]
    if rule_ids:
        documents['authoring/direct-slice/benchmark.json'] = {'benchmark': wrapper}
        documents['authoring/direct-slice/applicability.json'] = {'applicability': {'id': applicability_native_id, 'conditions': source.applicability_catalog()}}
    unsupported = ['other Rules', 'manual execution', 'CPE/platform execution', 'full Rule metadata/remediation/scoring',
                   'other Object behaviors/traversal',
                   'record-level Variables and nested records',
                   'other capabilities/functions']
    trace = {'format': 'direct-converter-spike/1', 'source_zip_sha256': source.zip_sha256, 'source_xml_sha256': source.xml_sha256,
        'source_member': source.member, 'source_benchmark_component': source.benchmark_component,
        'source_benchmark_id': source_benchmark_id, 'native_benchmark_id': benchmark_native_id,
        'native_platform_id': platform_native_id, 'native_applicability_catalog_id': applicability_native_id,
        'component_hashes': source.component_hashes, 'rules': rule_trace, 'profiles': profile_trace,
        'source_benchmark_metadata': [xml_identity(child) for child in benchmark if local_name(child) not in ('Group', 'Rule', 'Profile', 'Value')],
        'omitted_rules': sorted(set(source.rules) - set(rule_ids)), 'xml_parse_calls': source.parse_count,
        'component_index_passes': len(source.components), 'mapping_sha256': {m['capability']: digest(m) for m in mappings},
        'scope': 'Automated Assessment/selection subset, not full Rule-policy or Benchmark conversion',
        'unsupported': unsupported,
        'coverage_promoted': False, 'scanner_evaluated': False}
    return documents, trace


def blocker_category(message):
    if 'unresolved' in message or 'cyclic' in message or 'wrong reference kind' in message:
        return 'source-invalid'
    if 'capability' in message:
        return 'unsupported-capability'
    if any(word in message for word in ('check selector', 'OVAL check', 'Profile', 'source default', 'non-OVAL', 'complex-check')):
        return 'unsupported-selection'
    return 'unsupported-construct'


def convert_benchmark(source, *, inventory_only=False, timings=None, mappings=None,
                      human_compact=True, validate_document=None, native_recovery=False):
    """Inventory all Rules; isolate expected per-Rule failures and validate admission.

    Native output is atomic per Rule. Diagnostic probes of blocked closures are
    cached per source node; they never produce content or change admission.
    Unexpected programming exceptions and global integrity faults propagate.
    """
    from v04_direct_inventory import SourceInventory, issue, summarize
    started = time.perf_counter()
    mappings = load_mappings() if mappings is None else mappings
    inventory = SourceInventory(source, mappings=mappings)
    rows = inventory.rules()
    inventory_counts = inventory.counts(rows)
    measured = {'inventory': time.perf_counter() - started, 'conversion': 0.0,
                'validation': 0.0, 'diagnostics': 0.0}
    documents, bindings, probes, accepted_parameters = {}, [], {}, {}
    if not inventory_only:
        if validate_document is None:
            from validate_native_json_schemas import build_validators, document_errors
            validators = build_validators(ROOT / 'schema')
            validate_document = lambda kind, doc: document_errors(validators[kind + '.schema.json'], doc)
        for row in rows:
            blockers = list(row['inventory_problems'])
            native, binding = {}, None
            started = time.perf_counter()
            try:
                rule = source.rules[row['source_rule']]
                ensure(source.rule_selected(rule), 'disabled source defaults unsupported')
                if not any(check.get('system') == OVAL
                           for check in rule.findall(f'{{{XCCDF}}}check')):
                    native, binding = convert_manual_only_rule(source, row['source_rule'])
                    row.update(status='manual_only', proof_level='none', artifacts=sorted(native),
                               conversion_status='MANUAL_ONLY_PRESERVED')
                else:
                    native, binding = convert_rule(source, row['source_rule'], mappings,
                                                   human_compact=human_compact,
                                                   native_recovery=native_recovery)
                for key, parameter in binding.get('policy_parameters', {}).items():
                    ensure(key not in accepted_parameters or accepted_parameters[key] == parameter,
                           'conflicting Benchmark Parameter binding: '+key)
            except (UnsupportedSource, ValueError) as error:
                blockers.append(issue(blocker_category(str(error)), str(error), row['source_rule']))
            measured['conversion'] += time.perf_counter() - started
            started = time.perf_counter()
            if binding is not None:
                if set(native) & set(documents):
                    blockers.append(issue('native-identity',
                        'native Rule/Assessment name collision in selected source Rules', row['source_rule']))
                # Multi-component unique/merge is represented by the native
                # ordered population forms. Keep source warning provenance
                # without reclassifying a schema-valid candidate as blocked.
                for path, document in native.items():
                    kind, = document
                    for error in validate_document(kind, document):
                        blockers.append(issue('schema-semantic', f'{path}: {error.message}', row['source_rule']))
            measured['validation'] += time.perf_counter() - started
            started = time.perf_counter()
            if blockers:
                # Probe every dependency, including those beyond the first failed
                # branch. Retain exact node IDs; never swallow unexpected errors.
                for node in row['dependencies']:
                    key = node['component'], node['id']
                    if key not in probes:
                        probes[key] = dependency_blockers(source, node, mappings,
                                                           native_recovery=native_recovery)
                    blockers.extend(probes[key])
                # Distinct source contexts are kept even when diagnostics repeat.
                row['blockers'] = list({digest(b): b for b in blockers}.values())
                row['primary_blocker'] = row['blockers'][0]
                row['status'] = 'blocked'
            else:
                documents.update(native)
                accepted_parameters.update(binding.get('policy_parameters', {}))
                bindings.append(binding)
                if row.get('status') != 'manual_only':
                    row.update(status='converted', proof_level='authoring_validated', artifacts=sorted(native),
                               conversion_status='CONVERTED_UNVERIFIED')
                if binding.get('conversion_warnings'):
                    row['conversion_warnings'] = binding['conversion_warnings']
                    row['independent_static_proof_eligible'] = False
            measured['diagnostics'] += time.perf_counter() - started
    started = time.perf_counter()
    documents, trace = assemble_subset(source, documents, bindings, mappings,
                                      native_recovery=native_recovery)
    manifest = {'format': 'direct-benchmark-coverage/1', 'source_zip_sha256': source.zip_sha256,
        'source_xml_sha256': source.xml_sha256, 'source_member': source.member,
        'source_benchmark_component': source.benchmark_component,
        'component_hashes': source.component_hashes, 'mode': 'inventory' if inventory_only else 'automatic',
        'scope': 'Automated subset only; not complete Benchmark, manual, applicability or policy equivalence',
        'proof_contract': 'Conversion emits authoring_validated only. Compilation and independent source proof are separate gates.',
        'blocker_contract': 'All reference/selection inventory problems, conversion/schema diagnostics, dependency-node failures and independent supported entity/function/filter/quantifier obligations. Unsupported capability internals are not interpreted; further blockers may become discoverable only after implementation.',
        'inventory': inventory_counts, 'summary': summarize(rows), 'rules': rows,
        'coverage_promoted': False, 'scanner_evaluated': False}
    measured['assembly'] = time.perf_counter() - started
    if timings is not None:
        timings.update(measured)
    return documents, trace, manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('--sha256', required=True)
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument('--rule', action='append', help='strict focused selection; repeatable')
    selection.add_argument('--all-rules', action='store_true', help='inventory all, convert supported closures automatically')
    selection.add_argument('--inventory-only', action='store_true', help='discover every Rule without conversion')
    parser.add_argument('--verify', action='store_true',
                        help='validate original closures, prove source terms and compile only the proved primary subset')
    parser.add_argument('--draft', action='store_true',
                        help='allow warning-admitted catalog/all_exist drafts; never independent verification')
    parser.add_argument('--human-compact', action=argparse.BooleanOptionalAction, default=True,
                        help='source-aware scalar State compaction with inverse ledger; --verify still requires independent proof')
    parser.add_argument('--recover-native', action='store_true',
                        help='opt into owner-review native 0.4 recovery candidates; changes baseline admission')
    parser.add_argument('--compile', action='store_true',
                        help='compile generated authoring and independently check package structure/operands; no semantic-proof claim')
    parser.add_argument('--output', type=Path, required=True)
    arguments = parser.parse_args()
    ensure(not arguments.output.exists(), 'output exists; refusing overwrite')
    ensure(not (arguments.verify and arguments.inventory_only), '--verify requires --rule or --all-rules')
    ensure(not (arguments.verify and arguments.draft), '--draft and --verify are separate admission modes')
    ensure(not (arguments.compile and arguments.inventory_only), '--compile requires conversion')
    started = time.perf_counter()
    if arguments.verify:
        from verify_v04_direct_scope import accept_source
        report = accept_source(arguments.source, arguments.sha256, arguments.output, rule_ids=arguments.rule)
        metrics = {'verified_upgrade_seconds': time.perf_counter() - started, 'outcomes': report['outcomes']}
        (arguments.output / 'metrics.json').write_text(json.dumps(metrics, indent=2) + '\n')
        print(json.dumps(metrics))
        return
    source = SourceModel(arguments.source, arguments.sha256, inventory_broken_references=not bool(arguments.rule),
                         draft_compatibility=arguments.draft)
    indexed = time.perf_counter()
    manifest = None
    stages = {}
    if arguments.rule:
        documents, trace = convert(source, arguments.rule, human_compact=arguments.human_compact,
                                  native_recovery=arguments.recover_native)
    else:
        documents, trace, manifest = convert_benchmark(source, inventory_only=arguments.inventory_only,
                                                       timings=stages, human_compact=arguments.human_compact,
                                                       native_recovery=arguments.recover_native)
    converted = time.perf_counter()
    from v04_direct_yaml import authoring_yaml
    arguments.output.mkdir(parents=True)
    for relative, document in documents.items():
        target = arguments.output / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(document, indent=2) + '\n')
        target.with_suffix('.yaml').write_text(authoring_yaml(document))
    (arguments.output / 'source-trace.json').write_text(json.dumps(trace, indent=2) + '\n')
    if manifest is not None:
        from v04_direct_inventory import coverage_markdown
        (arguments.output / 'coverage.json').write_text(json.dumps(manifest, indent=2) + '\n')
        (arguments.output / 'coverage.md').write_text(coverage_markdown(manifest))
    if arguments.compile and documents:
        from v04_native_bundle_compiler import build_bundle
        from verify_v04_package_consumer import verify
        raw, _ = build_bundle(documents)
        package = arguments.output / 'CONVERTED_UNVERIFIED.scapng'
        package.write_bytes(raw)
        external = {(kind, doc[kind]['id']): (path, doc)
                    for path, doc in documents.items() for kind in doc}
        checked = verify(package, source=external)
        checked.update(independent_static_proof='NOT_ESTABLISHED_BY_COMPILATION', conversion_status='CONVERTED_UNVERIFIED')
        (arguments.output / 'package-verification.json').write_text(json.dumps(checked, indent=2)+'\n')
    metrics = {'parse_index': indexed - started, 'conversion': converted - indexed}
    if stages:
        metrics['stages'] = stages
    try:
        import resource
        metrics['process_peak_rss_kib_linux'] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    except ImportError:
        metrics['process_peak_rss_kib_linux'] = None
    (arguments.output / 'metrics.json').write_text(json.dumps(metrics, indent=2) + '\n')
    print(json.dumps(metrics))


if __name__ == '__main__':
    try:
        main()
    except (UnsupportedSource, zipfile.BadZipFile, OSError) as error:
        raise SystemExit(str(error))
