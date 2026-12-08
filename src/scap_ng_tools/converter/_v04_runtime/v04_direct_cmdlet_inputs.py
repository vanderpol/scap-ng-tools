"""Reviewed cmdlet inputs: nullable module constraints and named input records.

Collector records use selection_match, not Test field existence/matching. Scalar
comparisons delegate to the common visitor so value_match remains independent.
"""
from copy import deepcopy

from v04_direct_scap_source import OVAL, attributes, ensure, local_name

NIL = '{http://www.w3.org/2001/XMLSchema-instance}nil'
SELECTION = {'all': 'every', 'at least one': 'one_or_more',
             'none satisfy': 'none', 'only one': 'exactly_one'}


def cmdlet_input(element, contract, compare_field, scalar_parameter, *, native_recovery=False):
    """One original input + its approved contract -> native parameter value."""
    if NIL in element.attrib:
        attributes(element, {NIL, 'datatype'})
        ensure(element.get(NIL) in ('true', '1') and contract.get('nullable') and
               not len(element) and not (element.text or '').strip(), 'unsupported cmdlet nil input')
        expected = 'record' if contract.get('schema_ref') == 'object_record' else (
            'version' if local_name(element) == 'module_version' else 'string')
        if expected == 'record':
            # xsi:nil carries no lexical value. OVAL commonly omits datatype
            # on record-valued cmdlet inputs; the capability position already
            # supplies the approved type and native null preserves that
            # absence. An explicit conflicting datatype remains invalid.
            ensure(element.get('datatype', 'record') == 'record',
                   'invalid nil input datatype')
        else:
            ensure(element.get('datatype', 'string' if expected == 'string' else None) == expected,
                   'invalid nil input datatype')
        return None
    if contract.get('schema_ref') != 'object_record':
        value = scalar_parameter(element)
        if 'enum' in contract:
            # A source Variable is a valid deferred enum input; its value is
            # checked by the native request/evaluator boundary. Computed
            # expressions and arbitrary objects are not valid cmdlet enum
            # arguments and remain fail-closed.
            if isinstance(value, dict) and set(value) == {'variable'}:
                ensure(contract.get('allow_variable'), 'unknown/computed cmdlet enum input')
            else:
                ensure(isinstance(value, str) and value in contract['enum'],
                       'unknown/computed cmdlet enum input')
        return value
    attributes(element, {'datatype', 'operation'})
    ensure(element.get('datatype') == 'record' and element.get('operation', 'equals') == 'equals' and
           not (element.text or '').strip(), 'unsupported collector record type/comparator')
    fields = {}
    for child in element:
        attributes(child, {'name', 'datatype', 'operation', 'var_ref', 'var_check', 'entity_check'})
        name = child.get('name')
        ensure(child.tag == '{' + OVAL + '}field' and name and name not in fields and
               not any('A' <= c <= 'Z' for c in name), 'invalid/duplicate original collector field')
        selection = child.get('entity_check', 'all')
        ensure(selection in SELECTION, 'unsupported collector field entity_check')
        scalar = deepcopy(child)
        scalar.attrib.pop('name'); scalar.attrib.pop('entity_check', None)
        field = compare_field(scalar)
        if local_name(element) == 'select' and name.lower() == 'unique':
            # OVAL 5.12.3 represents Select-Object inputs as named record
            # fields.  The affected Windows source uses ``unique`` for the
            # positional comma-separated property list, but PowerShell's
            # -Unique parameter is a Boolean switch.  Lower that source form
            # to the equivalent typed -Property list plus -Unique:$true.
            # This adaptation is limited to the reviewed Select-Object
            # boundary; commas remain ordinary data for cmdlet parameters.
            raw = field.get('equals')
            ensure(isinstance(raw, (str, bool)),
                   'Select-Object unique source value must be scalar')
            if isinstance(raw, bool) or raw.strip().lower() in ('true', 'false', '1', '0'):
                fields[name] = {**field, 'equals': raw if isinstance(raw, bool)
                                else raw.strip().lower() in ('true', '1'),
                                'selection_match': SELECTION[selection]}
            else:
                ensure('property' not in fields,
                       'Select-Object property and unique source fields conflict')
                properties = [part.strip() for part in raw.split(',')]
                ensure(properties and all(properties) and '*' not in properties,
                       'Select-Object property list contains an empty or wildcard property')
                fields['property'] = {'equals': properties, 'value_match': 'every',
                                      'selection_match': SELECTION[selection]}
                fields[name] = {'equals': True, 'selection_match': SELECTION[selection]}
            continue
        if local_name(element) == 'select' and name.lower() == 'property':
            # OVAL models Select-Object's property list as one field whose
            # lexical value is comma-delimited in the source XML.  The native
            # object_record contract and PowerShell invocation boundary model
            # this as a typed list; preserving the scalar would pass one
            # literal property name containing commas.  This is source
            # semantics, not a generic comma split for arbitrary parameters.
            properties = field.get('equals')
            ensure(isinstance(properties, str),
                   'Select-Object property list must be a literal string')
            properties = [part.strip() for part in properties.split(',')]
            ensure(properties and all(properties),
                   'Select-Object property list contains an empty property')
            field['equals'] = properties
            # Canonical object-record arrays require an explicit cardinality
            # for the array members. Select-Object receives one ordered list
            # argument, and every requested property participates in the
            # selection; do not leave this implicit or let schema admission
            # reject every converted property list.
            field['value_match'] = 'every'
        fields[name] = {**field, 'selection_match': SELECTION[selection]}
        if local_name(element) == 'select':
            selected = fields[name].get('equals')
            ensure(selected != '*' and not (isinstance(selected, list) and '*' in selected),
                   'wildcard output selection outside approved contract')
    return {'fields': fields}
