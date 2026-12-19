"""Closed native expression/type validation, never value execution.

Function calls are checked as typed collection transformations.  This module
does not execute values: cardinality, Cartesian products, ordering and status
propagation are runtime contracts covered by the independent OVAL oracle.
"""
from functools import lru_cache
import re
import json
from pathlib import Path

from .v04_comparison_types import TEXT_TYPES, scalar_type, contract, DYNAMIC_COLLECTED
from . import capability_contract
from . import snapshot


@lru_cache(maxsize=1)
def declaration_validator():
    from jsonschema import Draft202012Validator
    from referencing import Registry
    from .v04_object_contract import resources
    directory = snapshot().schema_root
    schema = json.loads((directory / 'variable-expression.schema.json').read_text())
    return Draft202012Validator(schema, registry=Registry().with_resources(resources(str(directory)).items()))


def assessment_variable_expressions(assessment):
    """Validate every declaration, including unused nodes, without mutating ASTs."""
    variables = assessment.get('variables', {})
    if not isinstance(variables, dict):
        raise ValueError('variables must be a mapping')
    validator = declaration_validator()
    for name, declaration in variables.items():
        error = next(validator.iter_errors(declaration), None)
        if error:
            route = '/'.join(map(str, error.path))
            raise ValueError(f'Variable {name}/{route}: {error.message}')
    active, completed = set(), {}

    def compatible(actual, expected, where):
        # Explicit numeric widening matches existing typed comparisons; strings
        # never become numbers merely because a consumer asks for a number.
        if expected not in actual and not (expected == 'float' and 'integer' in actual):
            raise ValueError(f'{where}: declared/derived datatype conflict ({sorted(actual)} vs {expected})')

    def text_operand(actual, where):
        # OVAL FunctionGroup permits an attempted cast to string for textual
        # functions.  Preserve that explicit lexical boundary: records and
        # unknown/empty domains are not silently flattened, while scalar
        # integer/float/boolean values are stringified by the runtime contract.
        scalar_domains = TEXT_TYPES | {'integer', 'float', 'boolean'}
        if actual == {DYNAMIC_COLLECTED}:
            return actual
        if not actual or 'record' in actual or not actual <= scalar_domains:
            raise ValueError(f'{where} requires a scalar text operand')
        return actual

    def literal(value, expected=None):
        if isinstance(value, dict):
            domain = value['datatype']
            payload = value['value']
            if domain == 'record':
                return {'record'}  # Opaque data, never recursively interpreted as code.
            types = literal(payload, domain)
            compatible(types, domain, 'typed literal')
            return {domain}
        values = value if isinstance(value, list) else [value]
        if not values:
            # Empty collections carry no scalar datatype.  Consumers such as
            # count may still operate on them; typed string consumers pass an
            # expected domain and therefore remain explicit.
            return set() if expected is None else {expected}
        types = {scalar_type(v) for v in values}
        if expected in TEXT_TYPES and types == {'string'}:
            return {expected}
        if expected == 'float' and types <= {'integer', 'float'}:
            return {'float'}
        if len(types) != 1:
            raise ValueError('mixed literal array datatypes')
        return types

    def expression(node, declared=None):
        op, value = next(iter(node.items()))
        if op == 'input':
            if not isinstance(value, str):
                raise ValueError('Input expression requires a named Input')
            declaration = assessment.get('inputs', {}).get(value)
            if not isinstance(declaration, dict):
                raise ValueError('unresolved Input reference: ' + value)
            datatype = declaration.get('datatype')
            if datatype not in {'string', 'integer', 'boolean', 'float', 'binary',
                                'version', 'ipv4', 'ipv6', 'rpm_evr', 'debian_evr',
                                'fileset_revision', 'ios_version', 'record'}:
                raise ValueError('Input expression has unsupported datatype: ' + str(datatype))
            if declaration.get('cardinality') not in {'exactly_one', 'zero_or_one',
                                                       'one_or_more', 'zero_or_more'}:
                raise ValueError('Input expression has invalid cardinality')
            if declaration.get('required') is not True:
                raise ValueError('Input expression requires an explicit required Input')
            return {datatype}
        if op == 'literal':
            return literal(value, declared)
        if op == 'variable':
            return {variable(value)}
        if op == 'to_integer':
            if not isinstance(value, dict) or len(value) != 1:
                raise ValueError('to_integer requires one expression operand')
            domain = expression(value)
            # Canonical 0.4.1 defines an explicit elementwise decimal parse,
            # not a consumer-directed cast. A polymorphic collected Item field
            # is admitted only as a runtime-qualified string boundary: the RI
            # must bind complete evidence and reject every non-string datum
            # before parsing. Numeric operands and records remain held here.
            if domain not in ({'string'}, {DYNAMIC_COLLECTED}):
                raise ValueError('to_integer requires a string operand')
            operand, operand_value = next(iter(value.items()))
            if operand == 'literal':
                payload = operand_value
                datatype = payload.get('datatype') if isinstance(payload, dict) else 'string'
                raw = payload.get('value') if isinstance(payload, dict) else payload
                if datatype == 'string':
                    values = raw if isinstance(raw, list) else [raw]
                    if any(not isinstance(item, str) or
                           re.fullmatch(r'[+-]?[0-9]+', item) is None
                           for item in values):
                        raise ValueError('to_integer literal must contain signed decimal digits')
            return {'integer'}
        if op == 'time_difference':
            if not isinstance(value, dict) or set(value) - {'values', 'format_1', 'format_2'} or 'values' not in value:
                raise ValueError('time_difference requires values and known options')
            operands = value['values']
            if not isinstance(operands, list) or not 1 <= len(operands) <= 2:
                raise ValueError('time_difference requires one or two operands')
            # OVAL's unary form has an implicit current UTC first
            # operand. format_1 selects that current-value lexical format;
            # format_2 selects the explicit component. Both are therefore
            # valid on one-operand expressions.
            formats = {'year_month_day', 'month_day_year', 'day_month_year', 'seconds_since_epoch', 'win_filetime', 'cim_datetime'}
            if any(value.get(key) not in formats for key in ('format_1', 'format_2') if key in value):
                raise ValueError('time_difference has unsupported format')
            operand_domains = [expression(operand) for operand in operands]
            # OVAL 5.12.3 (oval-definitions-schema.xsd,
            # TimeDifferenceFunctionType, lines 894-900) restricts every
            # explicit component to source datatype string or int.  Keep the
            # derived domain rather than accepting the nested expression and
            # discarding its type: a boolean, float, record, empty, mixed, or
            # dynamically collected population cannot be proven to satisfy
            # that source contract.  This is a validation boundary, not a
            # cast; the time_difference result remains integer.
            if any(domain not in ({'string'}, {'integer'})
                   for domain in operand_domains):
                raise ValueError(
                    'time_difference operands require exactly string or integer domains')
            return {'integer'}
        if op == 'values':
            obj = value['object']
            if isinstance(obj, str):
                obj = assessment.get('shared_objects', {}).get(obj)
            if not isinstance(obj, dict) or not isinstance(obj.get('capability'), str):
                raise ValueError('values requires a resolved Object with explicit capability')
            from .v04_object_contract import object_validator
            error = next(object_validator(obj['capability'], str(snapshot().schema_root)).iter_errors(obj), None)
            if error:
                raise ValueError('invalid values Object: ' + error.message)
            fields, records, _, _ = contract(obj['capability'])
            field = value['field']
            if field not in fields:
                raise ValueError('unknown collected-field projection: ' + field)
            record_field = value.get('record_field')
            if record_field is not None and (not isinstance(record_field, str) or not record_field):
                raise ValueError('record_field must be a nonempty string')
            if field in records:
                if record_field is None:
                    return {'record'}
                # Record-member datatype is source/evidence dependent; retain a
                # dynamic scalar boundary until the native collector contract
                # supplies the member type. Never flatten a record implicitly.
                return {DYNAMIC_COLLECTED}
            if record_field is not None:
                raise ValueError('record_field requires a record-valued collected field')
            # A values projection reads a collected Item, not a State
            # comparator.  OVAL 5.12.3 permits AnySimple comparison
            # datatypes on some State fields (notably shellcommand
            # stdout_line), while the Item has a narrower, reviewed source
            # datatype.  Use the mapping's explicit Item field contract here;
            # never inherit a broader State domain or guess the Variable
            # declaration's source datatype.
            mapping, _ = capability_contract(obj['capability'])
            item_types = mapping.get('native', {}).get('field_datatypes', {}).get(field)
            if not isinstance(item_types, list) or not item_types:
                raise ValueError('collected-field lacks an explicit Item datatype: ' + field)
            # Preserve the raw Item domain. A multi-datatype collected field
            # is not a cast or a guessed Variable type; its consumer supplies
            # the requested comparison interpretation later.
            return set(item_types) if len(item_types) == 1 else {DYNAMIC_COLLECTED}
        if op == 'count':
            components = value if isinstance(value, list) else [value]
            if not components:
                raise ValueError('count requires one or more components')
            for component in components:
                expression(component)  # Any resolved typed collection, including empty.
            return {'integer'}
        if op in ('split', 'substring', 'begin', 'end', 'escape_regex', 'glob_to_regex'):
            payload = value
            if not isinstance(payload, dict) or 'value' not in payload:
                raise ValueError(op + ' requires a value expression')
            domain = expression(payload['value'])
            if domain != {'string'}:
                raise ValueError(op + ' requires string input; no implicit cast')
            return {'string'}
        if op == 'arithmetic':
            domains = [expression(arg) for arg in value['values']]
            if any(not domain or not domain <= {'integer', 'float'} for domain in domains):
                raise ValueError('arithmetic requires typed numeric operands')
            return {'float'} if any('float' in domain for domain in domains) else {'integer'}
        if op == 'unique':
            # Unique preserves the type of its input (and first occurrence
            # order) under the new expression-derived type contract.
            components = value if isinstance(value, list) else [value]
            if not components:
                raise ValueError('unique requires one or more components')
            domains = [expression(component) for component in components]
            result = set().union(*domains) if domains else set()
            if len(result) > 1 or 'record' in result:
                raise ValueError('unique requires one scalar datatype')
            return result
        if op == 'concat':
            for arg in value:
                text_operand(expression(arg), 'concat')
            return {'string'}
        if op == 'merge':
            components = value['values'] if isinstance(value['values'], list) else [value['values']]
            if not components:
                raise ValueError('merge requires one or more ordered populations')
            for component in components:
                domain = expression(component)
                if not domain or 'record' in domain:
                    raise ValueError('merge requires typed scalar values')
            return {'string'}
        if op == 'regex_capture':
            text_operand(expression(value['value']), 'regex_capture')
            return {'string'}
        raise ValueError('unsupported native Variable expression: ' + op)

    def variable(name):
        if name in active:
            raise ValueError('cyclic Variable reference: ' + name)
        if name in completed:
            return completed[name]
        if name not in variables:
            raise ValueError('unresolved Variable reference: ' + name)
        active.add(name)
        # The sole active grammar derives types from the native expression.
        # A source OVAL declaration is preserved in provenance, not cast here.
        derived = expression(variables[name]['expression'])
        if len(derived) != 1:
            raise ValueError('Variable ' + name +
                             ': ambiguous/empty result datatype; use a typed literal or a uniquely typed collected field')
        datatype = next(iter(derived))
        active.remove(name)
        completed[name] = datatype
        return datatype

    for name in variables:
        variable(name)
    return completed


def variable_expression_errors(document):
    from jsonschema import ValidationError
    assessment = document.get('assessment')
    if not isinstance(assessment, dict):
        return
    try:
        assessment_variable_expressions(assessment)
    except (ValueError, KeyError, TypeError, ValidationError) as error:
        yield ValidationError('Native Variable expression: ' + str(error), validator='native_variable_expression')
