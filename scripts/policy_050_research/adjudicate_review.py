#!/usr/bin/env python3
"""Independent, source-backed adjudication of the 0.5.0 review fixture.

This intentionally does not import or rerun the normalization matcher.  It
compares the pinned XCCDF/OVAL/OCIL material directly and emits provisional
Codex-assisted research opinions.  They are not DISA or human gold labels.
"""
from __future__ import annotations

import argparse
import collections
import copy
import hashlib
import html
import json
import pathlib
import re
import zipfile
import xml.etree.ElementTree as ET
from difflib import SequenceMatcher
from typing import Any

import yaml


XCCDF = "http://checklists.nist.gov/xccdf/1.2"
REF_ATTRS = {
    "definition_ref", "test_ref", "object_ref", "state_ref", "variable_ref",
    "var_ref", "set_ref", "object_reference", "state_reference",
    "variable_reference", "component_ref", "id_ref",
}
DROP_TAGS = {
    "metadata", "title", "description", "affected", "platform", "product",
    "reference", "publisher", "producer", "schema_version", "timestamp",
    "oval_definitions", "generator", "advisory", "version",
}
DROP_ATTRS = {
    "id", "version", "source", "href", "name", "ref_id", "ref_url",
    "definition_ref", "test_ref", "object_ref", "state_ref", "variable_ref",
    "var_ref", "set_ref", "object_reference", "state_reference",
    "variable_reference", "component_ref", "id_ref",
}


def local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def text(element: ET.Element | None) -> str:
    return "".join(element.itertext()).strip() if element is not None else ""


def normalize(value: str | None) -> str:
    return re.sub(r"\s+", " ", html.unescape(value or "")).strip().lower()


def similarity(left: str, right: str) -> float:
    return SequenceMatcher(None, left, right).ratio()


def token_similarity(left: str, right: str) -> float:
    a, b = set(re.findall(r"[a-z0-9]+", left)), set(re.findall(r"[a-z0-9]+", right))
    return len(a & b) / len(a | b) if a or b else 1.0


def strip_platform_words(value: str) -> str:
    value = normalize(value)
    value = re.sub(
        r"\b(?:windows(?: server)?|ubuntu|rhel|red hat enterprise linux|oracle linux|sles|solaris|macos|apple macos|toss|amazon linux)\s*(?:lts\s*)?(?:\d+(?:\.\d+)?(?:\s*/\s*\d+)?)?\b",
        " ", value,
    )
    value = re.sub(r"\b(?:version|release|revision|stig|rule|the|operating system)\b", " ", value)
    return re.sub(r"\s+", " ", re.sub(r"[^a-z0-9]+", " ", value)).strip()


def archive_group(name: str) -> str:
    n = name.lower()
    if "rhel" in n:
        return "RHEL"
    if "ubuntu" in n:
        return "Ubuntu"
    if "cisco" in n:
        return "Cisco"
    if re.search(r"windows_(?:10|11)", n):
        return "Windows Desktop"
    if any(token in n for token in ("windows_server", "windows_2012", "defender_firewall", "windows_server_dns")):
        return "Windows Server"
    if any(token in n for token in ("oracle_linux", "sles", "amazon_linux", "toss_")):
        return "Combined Linux"
    if any(token in n for token in (
        "apache", "acrobat", "chrome", "dotnet", "edge", "exchange", "firefox",
        "iis", "kubernetes", "defender_antivirus", "office", "onedrive", "sql_server",
        "nginx", "f5_", "ie11",
    )):
        return "Applications"
    if "linux" in n:
        return "Combined Linux"
    return "Other"


def load_source(root: pathlib.Path) -> tuple[dict[tuple[str, str], dict[str, Any]], dict[str, str]]:
    rules: dict[tuple[str, str], dict[str, Any]] = {}
    archive_hashes: dict[str, str] = {}
    for archive in sorted(root.glob("*.zip")):
        if archive.name.startswith("Consolidated_"):
            continue
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        archive_hashes[archive.name] = digest
        with zipfile.ZipFile(archive) as bundle:
            xml_names = [name for name in bundle.namelist() if name.lower().endswith(".xml")]
            if len(xml_names) != 1:
                raise ValueError(f"{archive.name}: expected one XML datastream")
            root_xml = ET.fromstring(bundle.read(xml_names[0]))
        id_map = {element.attrib["id"]: element for element in root_xml.iter() if element.attrib.get("id")}
        definitions = {element.attrib["id"]: element for element in root_xml.iter()
                       if local(element.tag) == "definition" and element.attrib.get("id")}
        for rule in root_xml.iter():
            if local(rule.tag) != "Rule" or not rule.attrib.get("id"):
                continue
            rid = rule.attrib["id"]
            checks = []
            for check in list(rule):
                if local(check.tag) != "check":
                    continue
                refs = [element.attrib.get("name") for element in check.iter()
                        if local(element.tag) == "check-content-ref" and element.attrib.get("name")]
                checks.append({
                    "system": check.attrib.get("system"),
                    "selector": check.attrib.get("selector", ""),
                    "refs": refs,
                    "content": normalize(text(check)),
                })
            oval_refs = [ref for check in checks if "oval" in (check["system"] or "").lower()
                         for ref in check["refs"] if ref in definitions]
            manual = [check for check in checks if check["selector"] == "manual"]
            def child_text(name: str) -> str:
                child = next((candidate for candidate in rule if local(candidate.tag) == name), None)
                return text(child) if child is not None else ""

            rules[(archive.name, rid)] = {
                "archive": archive.name,
                "archive_sha256": digest,
                "group": archive_group(archive.name),
                "rule_id": rid,
                "title": normalize(child_text("title")),
                "description": normalize(child_text("description")),
                "fix": normalize(child_text("fixtext")),
                "severity": rule.attrib.get("severity"),
                "role": rule.attrib.get("role"),
                "idents": sorted(normalize(text(child)) for child in rule if local(child.tag) == "ident"),
                "checks": checks,
                "has_automated": any(check["selector"] == "automated" or "oval" in (check["system"] or "").lower() for check in checks),
                "has_manual": bool(manual),
                "oval_core": sorted(_core_signature(definitions[ref], id_map, set()) for ref in oval_refs),
                "manual_signature": sorted((check["content"] for check in manual)),
            }
    return rules, archive_hashes


def _core_signature(element: ET.Element, id_map: dict[str, ET.Element], seen: set[str]) -> str:
    """Inline referenced OVAL nodes while dropping identity/provenance noise."""
    identifier = element.attrib.get("id")
    if identifier and identifier in seen:
        return f"<cycle:{local(element.tag)}>"
    next_seen = set(seen)
    if identifier:
        next_seen.add(identifier)
    tag = local(element.tag)
    if tag in DROP_TAGS:
        return ""
    attrs = []
    for key, value in sorted(element.attrib.items(), key=lambda item: local(item[0])):
        name = local(key)
        if name in DROP_ATTRS or name.endswith("_ref"):
            continue
        attrs.append((name, normalize(value)))
    children = []
    for child in list(element):
        if local(child.tag) in DROP_TAGS:
            continue
        rendered = _core_signature(child, id_map, next_seen)
        if rendered:
            children.append(rendered)
        for attr, target in child.attrib.items():
            if local(attr) in REF_ATTRS and target in id_map:
                referenced = _core_signature(id_map[target], id_map, next_seen)
                if referenced:
                    children.append(f"<ref:{local(child.tag)}>{referenced}</ref:{local(child.tag)}>")
    own_text = normalize(element.text)
    if list(element):
        body = "".join(children)
    else:
        body = own_text
    return f"<{tag} {attrs!r}>{body}</{tag}>"


def rule_for(rules: dict[tuple[str, str], dict[str, Any]], side: dict[str, Any]) -> dict[str, Any]:
    key = (side["source_stig"], side["source_rule"])
    if key not in rules:
        raise KeyError(f"source Rule not found: {key}")
    return rules[key]


def compare(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    title_equal = left["title"] == right["title"]
    description_similarity = similarity(left["description"], right["description"])
    fix_similarity = similarity(left["fix"], right["fix"])
    title_similarity = similarity(left["title"], right["title"])
    normalized_title_equal = strip_platform_words(left["title"]) == strip_platform_words(right["title"])
    core_equal = bool(left["oval_core"] and left["oval_core"] == right["oval_core"])
    manual_equal = left["manual_signature"] == right["manual_signature"]
    mode_equal = (left["has_automated"], left["has_manual"]) == (right["has_automated"], right["has_manual"])
    parameter_signal = normalized_title_equal and (left["title"] != right["title"] or
                                                     left["fix"] != right["fix"] or
                                                     left["description"] != right["description"])
    return {
        "title_equal": title_equal,
        "title_similarity": round(title_similarity, 4),
        "normalized_title_equal": normalized_title_equal,
        "description_similarity": round(description_similarity, 4),
        "fix_similarity": round(fix_similarity, 4),
        "oval_core_equal": core_equal,
        "manual_procedure_equal": manual_equal,
        "mode_equal": mode_equal,
        "left_mode": "automated+manual" if left["has_automated"] and left["has_manual"] else ("automated" if left["has_automated"] else "manual"),
        "right_mode": "automated+manual" if right["has_automated"] and right["has_manual"] else ("automated" if right["has_automated"] else "manual"),
        "parameter_signal": parameter_signal,
    }


def adjudicate(left: dict[str, Any], right: dict[str, Any], candidate_type: str) -> tuple[str, str, str]:
    c = compare(left, right)
    strong_text = c["title_equal"] and c["description_similarity"] >= 0.88
    same_implementation = strong_text and c["mode_equal"] and c["oval_core_equal"] and c["manual_procedure_equal"]
    if same_implementation:
        return "identical_requirement_and_implementation", "high", "The XCCDF title and discussion match; mode and normalized OVAL/OCIL evidence are identical."
    if strong_text and (c["oval_core_equal"] or c["manual_procedure_equal"] or c["fix_similarity"] >= 0.9):
        if c["parameter_signal"]:
            return "equivalent_requirement_with_different_parameters", "high", "The requirement and discussion match while platform/version or authored fix parameters differ."
        return "equivalent_requirement_with_different_implementation", "high", "The requirement and discussion match, but the source check mode, implementation, or procedure differs."
    if c["normalized_title_equal"] and c["description_similarity"] >= 0.72 and c["fix_similarity"] >= 0.55:
        return "equivalent_requirement_with_different_parameters", "medium", "Platform-neutralized titles and implementation text support the same requirement, but source parameters differ."
    if c["title_similarity"] >= 0.82 and c["description_similarity"] >= 0.55:
        return "related_but_independently_maintained", "medium", "The controls discuss a related subject, but source evidence is not strong enough for consolidation."
    if candidate_type == "negative-near-title-match" and c["title_equal"]:
        return "insufficient_information", "low", "Title identity alone is insufficient and the source evidence does not establish equivalent implementation."
    if candidate_type == "independent_nist_same_rule_id":
        return "insufficient_information", "low", "A shared NIST identifier is corroboration only; source check semantics require adjudication."
    return "incorrect_match", "medium", "The independent source comparison found materially different requirement text and implementation evidence."


def source_ref(rule: dict[str, Any]) -> dict[str, str]:
    return {"archive": rule["archive"], "archive_sha256": rule["archive_sha256"], "rule_id": rule["rule_id"]}


def adjudicate_rows(review_path: pathlib.Path, rules: dict[tuple[str, str], dict[str, Any]]) -> list[dict[str, Any]]:
    rows = yaml.safe_load(review_path.read_text(encoding="utf-8"))["review"]["rows"]
    output = []
    for row in rows:
        left, right = rule_for(rules, row["left"]), rule_for(rules, row["right"])
        evidence = compare(left, right)
        decision, confidence, justification = adjudicate(left, right, row["candidate_type"])
        output.append({
            "review_id": row["review_id"],
            "candidate_type": row["candidate_type"],
            "decision": decision,
            "confidence": confidence,
            "justification": justification,
            "source_references": {"left": source_ref(left), "right": source_ref(right)},
            "evidence": evidence,
            "original_match_basis_preserved": row.get("match_basis", {}),
        })
    return output


def group_members(rules: dict[tuple[str, str], dict[str, Any]], group: str) -> list[tuple[str, str]]:
    if group == "Combined Linux":
        allowed = {"RHEL", "Ubuntu", "Combined Linux"}
    elif group == "Combined Windows":
        allowed = {"Windows Server", "Windows Desktop"}
    else:
        allowed = {group}
    return [key for key, rule in rules.items() if rule["group"] in allowed]


def challenge_components(rules: dict[tuple[str, str], dict[str, Any]], members: list[tuple[str, str]]) -> int:
    parent = {key: key for key in members}
    def find(key):
        while parent[key] != key:
            parent[key] = parent[parent[key]]
            key = parent[key]
        return key
    def union(a, b):
        a, b = find(a), find(b)
        if a != b: parent[b] = a
    buckets: dict[tuple[str, str], list[tuple[str, str]]] = collections.defaultdict(list)
    for key in members:
        rule = rules[key]
        title_key = strip_platform_words(rule["title"])
        if title_key:
            buckets[("title", title_key)].append(key)
        source_rule_key = re.sub(r"r\d+_rule$", "_rule", rule["rule_id"])
        buckets[("source_rule_id", source_rule_key)].append(key)
        # Only an explicit DISA/NIST SV identifier is a NIST Rule signal;
        # CCI references are shared control mappings, not Rule identity.
        sv_id = re.search(r"\bSV-\d+\b", rule["rule_id"], re.IGNORECASE)
        if sv_id:
            buckets[("nist_rule_id", sv_id.group(0).upper())].append(key)
    for bucket in buckets.values():
        archives = {key[0] for key in bucket}
        if len(archives) < 2:
            continue
        for key in bucket[1:]:
            union(bucket[0], key)
    return len({find(key) for key in members})


def scenario_summary(rules: dict[tuple[str, str], dict[str, Any]]) -> list[dict[str, Any]]:
    groups = ["RHEL", "Ubuntu", "Combined Linux", "Windows Server", "Windows Desktop", "Combined Windows", "Cisco", "Applications"]
    result = []
    for group in groups:
        members = group_members(rules, group)
        components = challenge_components(rules, members)
        result.append({
            "family": group,
            "source_rules": len(members),
            "challenge_candidate_components": components,
            "candidate_reduction": len(members) - components,
            "candidate_reduction_pct": round((len(members) - components) / len(members) * 100, 2) if members else 0,
            "qualification": "mechanical challenge scenario; not semantic approval",
        })
    return result


def version_scenario(rules: dict[tuple[str, str], dict[str, Any]], old_token: str, new_token: str) -> dict[str, Any]:
    old = [r for r in rules.values() if old_token.lower() in r["archive"].lower()]
    new = [r for r in rules.values() if new_token.lower() in r["archive"].lower()]
    unmatched_new = set(id(r) for r in new)
    inherited = parameterized = 0
    pairs = []
    for o in old:
        candidates = [n for n in new if id(n) in unmatched_new]
        # Avoid an O(n^2) full-description SequenceMatcher pass.  Use cheap
        # title/identifier keys to shortlist the likely counterpart, then run
        # the detailed comparison on that one candidate only.
        candidates.sort(
            key=lambda n: (
                n["title"] == o["title"],
                strip_platform_words(n["title"]) == strip_platform_words(o["title"]),
                bool(re.search(r"\bSV-\d+\b", n["rule_id"], re.IGNORECASE) and
                     re.search(r"\bSV-\d+\b", o["rule_id"], re.IGNORECASE) and
                     re.search(r"\bSV-\d+\b", n["rule_id"], re.IGNORECASE).group(0).upper() ==
                     re.search(r"\bSV-\d+\b", o["rule_id"], re.IGNORECASE).group(0).upper()),
                token_similarity(n["title"], o["title"]),
            ),
            reverse=True,
        )
        if not candidates:
            continue
        n = candidates[0]
        c = compare(o, n)
        if c["title_equal"] and c["description_similarity"] >= 0.92 and c["oval_core_equal"] and c["mode_equal"]:
            inherited += 1; unmatched_new.remove(id(n)); pairs.append((o, n, "inherited_unchanged"))
        elif (c["normalized_title_equal"] and c["description_similarity"] >= 0.72) or c["title_similarity"] >= 0.9:
            parameterized += 1; unmatched_new.remove(id(n)); pairs.append((o, n, "parameter_change_or_implementation_change"))
    return {
        "simulated_old_release": old_token,
        "simulated_new_release": new_token,
        "old_source_rules": len(old),
        "new_source_rules": len(new),
        "inherited_unchanged": inherited,
        "parameter_or_implementation_changes": parameterized,
        "genuinely_new_or_unmatched_new_rules": len(unmatched_new),
        "legacy_rules_without_match": len(old) - len(pairs),
        "legacy_unmatched_disposition": "not proven inapplicable; requires source-owner disposition",
        "qualification": "mechanical source comparison; not a release-impact or semantic approval",
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-root", type=pathlib.Path, required=True)
    parser.add_argument("--review", type=pathlib.Path, required=True)
    parser.add_argument("--manifest", type=pathlib.Path)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    args = parser.parse_args()
    rules, hashes = load_source(args.source_root)
    adjudications = adjudicate_rows(args.review, rules)
    manifest_result: dict[str, Any] = {"checked": False}
    if args.manifest:
        expected_data = json.loads(args.manifest.read_text(encoding="utf-8"))
        expected = {entry["source"]: entry["sha256"] for entry in expected_data.get("results", [])}
        manifest_result = {
            "checked": True,
            "manifest_sha256": hashlib.sha256(args.manifest.read_bytes()).hexdigest(),
            "expected_count": len(expected),
            "local_count": len(hashes),
            "mismatches": sorted(name for name, digest in expected.items() if hashes.get(name) != digest),
            "missing": sorted(name for name in expected if name not in hashes),
            "unexpected": sorted(name for name in hashes if name not in expected),
        }
    receipt = {
        "format": "scap-ng-0.5-policy-research/independent-adjudication/1",
        "method": "Codex-assisted independent source comparison of pinned XCCDF Rule, OVAL definition graph, and OCIL procedure evidence; original matcher not executed",
        "status": "provisional research opinion; not human or DISA gold labels",
        "source": {"archive_count": len(hashes), "rule_count": len(rules), "archive_sha256": hashes},
        "source_manifest": manifest_result,
        "review_fixture": {"rows": len(adjudications), "decision_counts": dict(sorted(collections.Counter(a["decision"] for a in adjudications).items())), "confidence_counts": dict(sorted(collections.Counter(a["confidence"] for a in adjudications).items()))},
        "family_scenarios": scenario_summary(rules),
        "version_scenarios": [version_scenario(rules, "RHEL_9", "RHEL_10"), version_scenario(rules, "CAN_Ubuntu_22-04", "CAN_Ubuntu_24-04"), version_scenario(rules, "Windows_10", "Windows_11")],
        "adjudications": adjudications,
        "limitations": [
            "This is an additional Codex-assisted opinion, not human/DISA adjudication.",
            "Source comparison cannot prove that two requirements should share one normative identifier or publication policy.",
            "Family component counts use a mechanical title/NIST challenge graph and are not approved maintained-requirement counts.",
            "Unmatched legacy Rules are not silently classified as inapplicable.",
            "The original pending fixture is preserved unchanged; this output is additive.",
        ],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"source_archives": len(hashes), "source_rules": len(rules), "review_rows": len(adjudications), "decision_counts": receipt["review_fixture"]["decision_counts"], "output": str(args.output)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
