"""Adapt original converter function envelopes to the sole active 0.4.1 grammar.

This layer runs *after* the provenance-pinned OVAL visitor and *before* native
semantic validation. No source XML or visitor is changed. It never evaluates
values, discards components, or claims scanner equivalence.
"""
from copy import deepcopy


LEAVES = {"literal", "variable", "values", "input"}
UNARY = {"split", "substring", "begin", "end"}
FUNCTION_NAMES = {"count", "arithmetic", *UNARY, "unique", "concat", "merge", "regex_capture", "escape_regex", "glob_to_regex"}


def _required(condition, diagnostic):
    if not condition:
        raise ValueError(diagnostic)


def _source_text_projection(operand):
    """Project a collected Item population to text for unary source functions."""
    if isinstance(operand, dict) and "values" in operand:
        return {"concat": [{"literal": ""}, operand]}
    return operand


def _source_unique_text_projection(operand):
    """Make OVAL ``unique``'s lexical conversion explicit for every operand.

    Unlike the unary string functions, OVAL unique converts typed literals and
    Variable references as well as collected values. The empty prefix is
    one-to-one and preserves population, multiplicity and order.
    """
    if isinstance(operand, dict) and "concat" in operand:
        # The source visitor may already have emitted this exact adapter for
        # a nested unique. Avoid stacking identity projections while lowering
        # an enclosing canonical function envelope.
        return operand
    return {"concat": [{"literal": ""}, operand]}


def lower_expression(node):
    """Return a new 0.4.1 expression, or reject an unrepresentable source."""
    _required(isinstance(node, dict) and len(node) == 1,
              "Variable expression must have exactly one operator")
    operation, value = next(iter(node.items()))
    if operation in LEAVES:
        return deepcopy(node)
    if operation == "to_integer":
        _required(isinstance(value, dict) and len(value) == 1,
                  "to_integer requires one expression operand")
        return {"to_integer": lower_expression(value)}
    if operation == "function":
        _required(isinstance(value, dict) and set(value) == {"name", "arguments", "options"},
                  "legacy function envelope has unexpected members")
        name, args, options = value["name"], value["arguments"], value["options"]
        _required(name in FUNCTION_NAMES and isinstance(args, list) and
                  isinstance(options, dict), "unsupported native function envelope")
        children = [lower_expression(child) for child in args]
        if name == "count":
            _required(not options, "count has unsupported source options")
            _required(len(children) >= 1,
                      "count requires at least one component")
            return {"count": children[0] if len(children) == 1 else children}
        if name == "arithmetic":
            _required(len(children) >= 2 and set(options) == {"arithmetic_operation"} and
                      options["arithmetic_operation"] in {"add", "multiply"},
                      "unsupported arithmetic arity or operation")
            return {"arithmetic": {
                "arithmetic_operation": options["arithmetic_operation"], "values": children}}
        if name in UNARY:
            required = ({"delimiter"} if name == "split" else
                        {"substring_start", "substring_length"} if name == "substring" else
                        {"character"})
            _required(len(children) == 1 and set(options) == required,
                      name + " requires exactly one operand and explicit options")
            operand = children[0]
            if name in UNARY:
                operand = _source_text_projection(operand)
            return {name: {**deepcopy(options), "value": operand}}
        if name == "unique":
            _required(len(children) >= 1 and not options, "unique source arity/options invalid")
            # The source OVAL unique function returns lexical strings, while
            # native unique intentionally preserves the datatype of its input.
            # Expose OVAL's lexical conversion for every source operand rather
            # than silently preserving a native numeric or Variable domain.
            # Record operands remain fail-closed in native concat typing.
            source_children = [_source_unique_text_projection(child) for child in children]
            return {"unique": source_children if len(source_children) > 1 else source_children[0]}
        if name == "concat":
            _required(len(children) >= 2 and not options, "concat source arity/options invalid")
            return {"concat": children}
        if name == "merge":
            _required(len(children) >= 1 and set(options) == {"delimiter", "sort", "order"},
                      "merge source arity/options invalid")
            return {"merge": {**deepcopy(options),
                              "values": children if len(children) > 1 else children[0]}}
        if name == "regex_capture":
            _required(len(children) == 1 and set(options) == {"pattern"},
                      "regex_capture source arity/options invalid")
            return {"regex_capture": {"pattern": options["pattern"], "value": children[0]}}
        if name in {"escape_regex", "glob_to_regex"}:
            required = set() if name == "escape_regex" else set(options) - {"glob_noescape"}
            _required(len(children) == 1 and not required and
                      (not options or set(options) == {"glob_noescape"}) and
                      (name != "glob_to_regex" or options.get("glob_noescape", False) in {True, False}),
                      name + " source arity/options invalid")
            payload = {"value": children[0]}
            if name == "glob_to_regex" and "glob_noescape" in options:
                payload["glob_noescape"] = options["glob_noescape"]
            return {name: payload}
        raise ValueError("unhandled source function: " + name)

    if operation == "time_difference":
        _required(isinstance(value, dict) and set(value).issubset({"values", "format_1", "format_2"}) and "values" in value,
                  "time_difference requires values and known options")
        operands = value["values"]
        _required(isinstance(operands, list) and 1 <= len(operands) <= 2,
                  "time_difference requires one or two operands")
        # OVAL permits both format attributes on the one-operand form.
        # format_2 parses the explicit operand and format_1 parses the
        # implicit current-UTC operand; when omitted, each defaults to the
        # canonical year_month_day format at evaluation time.
        allowed = {"year_month_day", "month_day_year", "day_month_year",
                   "seconds_since_epoch", "win_filetime", "cim_datetime"}
        _required(all(value.get(key) in allowed for key in ("format_1", "format_2") if key in value),
                  "time_difference has unsupported format")
        options = {key: deepcopy(value[key]) for key in ("format_1", "format_2") if key in value}
        return {"time_difference": {**options, "values": [lower_expression(v) for v in operands]}}
    if operation == "count":
        return {"count": lower_expression(value)}
    if operation == "unique":
        return {"unique": ([lower_expression(v) for v in value] if isinstance(value, list)
                           else lower_expression(value))}
    if operation == "concat":
        _required(isinstance(value, list) and len(value) >= 2, "concat requires ordered operands")
        return {"concat": [lower_expression(v) for v in value]}
    if operation in UNARY | {"regex_capture", "escape_regex", "glob_to_regex"}:
        _required(isinstance(value, dict) and "value" in value, operation + " needs value")
        operand = lower_expression(value["value"])
        if operation in UNARY:
            operand = _source_text_projection(operand)
        return {operation: {**deepcopy(value), "value": operand}}
    if operation in {"merge", "arithmetic"}:
        _required(isinstance(value, dict) and "values" in value, operation + " needs values")
        operands = value["values"]
        if operation == "arithmetic":
            _required(isinstance(operands, list) and len(operands) >= 2,
                      "arithmetic requires multiple operands")
        return {operation: {**deepcopy(value), "values": (
            [lower_expression(v) for v in operands] if isinstance(operands, list)
            else lower_expression(operands))}}
    raise ValueError("unsupported native Variable expression: " + str(operation))




def _lower_dpkg_evr_predicates(node):
    """Use the native Debian EVR domain for linux.dpkginfo State predicates.

    OVAL's generic ``evr_string`` source token is not evidence that a Debian
    package should be compared with RPM ordering. The active capability
    mapping emits ``debian_evr`` Items, so this narrow post-visitor adapter
    changes only the comparison operator in that capability's expected
    predicate. The immutable source visitor and source trace remain untouched.
    """
    if isinstance(node, list):
        for value in node:
            _lower_dpkg_evr_predicates(value)
        return
    if not isinstance(node, dict):
        return
    for key in list(node):
        value = node.pop(key)
        replacement = key
        if key.startswith("rpm_evr_"):
            replacement = "debian_evr_" + key[len("rpm_evr_"):]
        if replacement in node and replacement != key:
            raise ValueError("linux.dpkginfo EVR predicate collision")
        node[replacement] = value
        _lower_dpkg_evr_predicates(value)

def lower_assessment_inplace(document):
    """Atomically migrate Variable expression ASTs in one generated Assessment.

    The original OVAL identity/provenance is retained by the caller. A failed
    expression leaves this Assessment unmodified, so it may be reported blocked.
    """
    assessment = document.get("assessment") if isinstance(document, dict) else None
    if not isinstance(assessment, dict):
        return False
    variables = assessment.get("variables", {})
    if not isinstance(variables, dict):
        return False  # The canonical schema reports this structural error.
    replacements = {}
    for name, declaration in variables.items():
        if isinstance(declaration, dict) and isinstance(declaration.get("expression"), dict):
            replacements[name] = lower_expression(declaration["expression"])
    changed = False
    for name, expression in replacements.items():
        old = variables[name]["expression"]
        if old != expression:
            variables[name]["expression"] = expression
            changed = True
    # The original visitor intentionally retains the generic OVAL EVR token.
    # Apply this capability-specific native datatype adapter only after the
    # visitor has finished, alongside the other active-grammar recoveries.
    for test in (assessment.get("tests") or {}).values():
        if isinstance(test, dict) and test.get("capability") == "linux.dpkginfo":
            before = deepcopy(test)
            _lower_dpkg_evr_predicates(test.get("require"))
            _lower_dpkg_evr_predicates(test.get("object"))
            changed = changed or test != before
    return changed
