"""Optional source-faithful XCCDF 1.2 export metadata (not execution evidence)."""

from hashlib import sha256
import json
from xml.etree import ElementTree as ET

X = "{http://checklists.nist.gov/xccdf/1.2}"
FORMAT = "scap-ng-xccdf-1.2-compatibility/1"


def _digest(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"),
                     ensure_ascii=False, allow_nan=False).encode("utf-8")
    return sha256(raw).hexdigest()


def _xml(element):
    # Parsed source XML, not a byte-identical copy or an executable check.
    return ET.tostring(element, encoding="unicode")


def _check_metadata(element):
    """Preserve identity, composition and bindings, not executable check bodies."""
    return {
        "kind": element.tag.removeprefix(X),
        "attributes": dict(element.attrib),
        "references": [dict(child.attrib) for child in element.findall(X + "check-content-ref")],
        "exports": [dict(child.attrib) for child in element.findall(X + "check-export")],
        "imports": [dict(child.attrib) for child in element.findall(X + "check-import")],
        "embedded_content_present": element.find(X + "check-content") is not None,
        "children": [_check_metadata(child) for child in element
                     if child.tag in (X + "check", X + "complex-check")],
    }


def _index(rows, key):
    result = {}
    for row in rows:
        identifier = row.get(key)
        if not identifier or identifier in result:
            raise ValueError(f"missing or duplicate XCCDF mapping {key}: {identifier}")
        result[identifier] = row
    return result


def _element_index(elements):
    result = {}
    for element in elements:
        identifier = element.get("id")
        if not identifier or identifier in result:
            raise ValueError(f"missing or duplicate XCCDF source id: {identifier}")
        result[identifier] = element
    return result


def build_xccdf_compatibility(source, documents, trace, coverage=None):
    """Build an optional export sidecar from already admitted converter output.

    Source fragments preserve selectors/refinements/attributes as authored.
    They are not interpreted as effective XCCDF policy here. The exporter
    must qualify policy resolution, scoring and result mapping separately.
    """
    benchmark = source.benchmark
    if benchmark.tag != X + "Benchmark" or not benchmark.get("id"):
        raise ValueError("compatibility requires an identified XCCDF 1.2 Benchmark")
    source_rules = _element_index(benchmark.iter(X + "Rule"))
    source_groups = _element_index(benchmark.iter(X + "Group"))
    source_profiles = _element_index(benchmark.findall(X + "Profile"))
    source_values = _element_index(benchmark.iter(X + "Value"))
    bindings = _index(trace.get("rules", []), "source_rule")
    profiles = _index(trace.get("profiles", []), "source_id")
    dispositions = _index(coverage["rules"], "source_rule") if coverage is not None else {}
    if not bindings.keys() <= source_rules.keys() or not profiles.keys() <= source_profiles.keys():
        raise ValueError("XCCDF mapping references absent source identity")
    if coverage is not None and dispositions.keys() != source_rules.keys():
        raise ValueError("XCCDF coverage does not account for all source Rules")
    native_rules = _index((doc["rule"] for doc in documents.values() if "rule" in doc), "id")
    native_benchmarks = [doc["benchmark"] for doc in documents.values() if "benchmark" in doc]
    if len(native_benchmarks) > 1:
        raise ValueError("expected at most one native Benchmark")
    native_benchmark = native_benchmarks[0] if native_benchmarks else {}
    native_ids = _index(bindings.values(), "native_rule")
    if native_ids.keys() != native_rules.keys():
        raise ValueError("XCCDF Rule map does not match emitted native Rules")
    if native_benchmark and native_benchmark["id"] != trace.get("native_benchmark_id"):
        raise ValueError("XCCDF trace Benchmark identity mismatch")
    if bool(native_rules) != bool(native_benchmark):
        raise ValueError("XCCDF mapping lacks native Benchmark closure")
    if trace.get("source_benchmark_id") != benchmark.get("id"):
        raise ValueError("XCCDF trace source Benchmark identity mismatch")
    if (trace.get("source_zip_sha256") != source.zip_sha256 or
            trace.get("source_xml_sha256") != source.xml_sha256 or
            trace.get("source_benchmark_component") != source.benchmark_component or
            trace.get("source_member") != source.member):
        raise ValueError("XCCDF trace source pin mismatch")

    def ancestors(element):
        result = []
        while element is not benchmark:
            element = source.parents[element]
            if element.tag == X + "Group":
                result.append(element.get("id"))
        return list(reversed(result))

    rows = []
    parameter_links = set()
    for source_id, rule in source_rules.items():
        binding = bindings.get(source_id)
        disposition = dispositions.get(source_id)
        status = disposition["status"] if disposition is not None else (
            "converted_subset" if binding else "outside_focused_selection")
        if disposition is not None and ((status in ("converted", "manual_only")) != bool(binding)):
            raise ValueError(f"XCCDF coverage/map disagreement for {source_id}")
        # Authored role/default only; inherited/profile-refined effective role is not resolved here.
        row = {
            "source_id": source_id,
            "native_id": binding["native_rule"] if binding else None,
            "conversion_status": status,
            "group_path": ancestors(rule),
            "attributes": dict(rule.attrib),
            "source_role_or_default": rule.get("role", "full"),
            "version_xml": [_xml(e) for e in rule.findall(X + "version")],
            "checks": [_check_metadata(e) for e in rule if e.tag in (X + "check", X + "complex-check")],
        }
        if binding:
            row["source_rule_sha256"] = binding.get("source_rule_sha256")
            row["native_assessment_id"] = binding.get("assessment")
            row["manual_alternatives"] = binding.get("manual_alternatives", [])
            row["source_selection_policy"] = binding.get("source_selection_policy")
            for warning in binding.get("conversion_warnings", []):
                value, parameter = warning.get("source_value"), warning.get("parameter")
                if value and parameter:
                    if value not in source_values:
                        raise ValueError(f"unknown source XCCDF Value: {value}")
                    parameter_links.add((value, parameter))
        rows.append(row)
    # Retain authored policy fragments, including unsupported/unmapped Values
    # and Profile refinements. No guessed effective values or scoring.
    return {
        "format": FORMAT,
        "source": {
            "xccdf_version": "1.2",
            "archive_sha256": source.zip_sha256,
            "datastream_sha256": source.xml_sha256,
            "member": source.member,
            "component_id": source.benchmark_component,
            "checklist_reference_attributes": dict(source.checklist.attrib),
            "component_identity_sha256": source.component_hashes[source.benchmark_component],
        },
        "benchmark": {
            "source_id": benchmark.get("id"),
            "native_id": native_benchmark.get("id"),
            "attributes": dict(benchmark.attrib),
            "version_xml": [_xml(e) for e in benchmark.findall(X + "version")],
            "scoring_models_xml": [_xml(e) for e in benchmark.findall(X + "model")],
        },
        "groups": [{"source_id": identifier, "group_path": ancestors(group),
                    "attributes": dict(group.attrib)}
                   for identifier, group in source_groups.items()],
        "profiles": [{"source_id": identifier,
                      "native_id": profiles.get(identifier, {}).get("native_id"),
                      "source_xml": _xml(profile)}
                     for identifier, profile in source_profiles.items()],
        "values": [{"source_id": identifier, "group_path": ancestors(value),
                    "source_xml": _xml(value)}
                   for identifier, value in source_values.items()],
        "parameter_links": [{"source_value_id": value, "native_parameter_id": parameter}
                            for value, parameter in sorted(parameter_links)],
        "rules": rows,
        "native_content_binding": {
            "algorithm": "sha256-python-json-sort-keys-utf8-v1",
            "document_digests": {path: _digest(doc) for path, doc in sorted(documents.items())},
        },
        "qualification": {
            "source_metadata_only": True,
            "effective_xccdf_policy_resolved": False,
            "runtime_equivalence_proved": False,
            "package_digest_bound": False,
        },
    }
