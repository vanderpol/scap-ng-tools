#!/usr/bin/env python3
"""Emit the separated SCAP-NG 0.5.0 research normalization.

This is intentionally a research-format generator. It does not alter the
canonical SCAP-NG 0.4.1 language or claim semantic approval of fuzzy groups.
The v3 layer adds reusable Rules above the existing Policy Elements while
retaining every v2 ID, source occurrence and Assessment reference.
"""
from __future__ import annotations

import argparse
import collections
import copy
import hashlib
import json
import pathlib
import re
import shutil
from typing import Any

import yaml


def read_yaml(path: pathlib.Path) -> Any:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def write_yaml(path: pathlib.Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(value, sort_keys=False, allow_unicode=True), encoding="utf-8")


def text_key(value: str) -> str:
    return re.sub(r"\s+", " ", value.strip().lower())


def rule_id(key: str) -> str:
    return "rule-" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]


def unique(values: list[Any]) -> list[Any]:
    result: list[Any] = []
    seen: set[str] = set()
    for value in values:
        marker = json.dumps(value, sort_keys=True, ensure_ascii=False)
        if marker not in seen:
            seen.add(marker)
            result.append(value)
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("v2_root", type=pathlib.Path)
    parser.add_argument("output", type=pathlib.Path)
    args = parser.parse_args()
    source = args.v2_root
    destination = args.output
    shutil.copytree(source, destination, dirs_exist_ok=True)
    rules_dir = destination / "shared" / "rules"
    rules_dir.mkdir(parents=True, exist_ok=True)

    elements: list[dict[str, Any]] = []
    element_paths = sorted((destination / "policy-elements").glob("*.yaml"))
    for path in element_paths:
        elements.append(read_yaml(path)["policy_element"])

    groups: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for element in elements:
        groups[text_key(str(element["policy_text"]))].append(element)

    element_rule_ids: dict[int, str] = {}
    source_to_rule_ids: dict[tuple[str, str], set[str]] = collections.defaultdict(set)
    rule_records: list[dict[str, Any]] = []
    for key in sorted(groups):
        members = groups[key]
        rid = rule_id(key)
        element_ids = sorted({e["policy_element_id"] for e in members})
        assessment_ids = sorted({aid for e in members for aid in e.get("strict_assessment_implementations", [])})
        policies = sorted({p for e in members for p in e.get("policy_slugs", [])})
        occurrences = []
        statuses = set()
        for element in members:
            element_rule_ids[element["policy_element_id"]] = rid
            for occurrence in element.get("source_occurrences", []):
                statuses.add(occurrence.get("status"))
                occurrence_copy = copy.deepcopy(occurrence)
                occurrence_copy["policy_element_id"] = element["policy_element_id"]
                occurrences.append(occurrence_copy)
                source_to_rule_ids[(occurrence.get("source_stig", ""), occurrence.get("source_rule", ""))].add(rid)
        record = {
            "rule": {
                "id": rid,
                "version": 1,
                "statement": members[0]["policy_text"],
                "identity_basis": "exact normalized Policy Element policy_text",
                "policy_element_refs": element_ids,
                "assessment_refs": assessment_ids,
                "policy_refs": policies,
                "source_occurrence_count": len(occurrences),
                "source_statuses": sorted(statuses),
                "source_occurrences": occurrences,
                "semantic_status": "candidate_review_required" if any(e.get("match_status") != "exact" for e in members) else "exact_text_seed",
            }
        }
        rule_records.append(record)
        write_yaml(rules_dir / f"{rid}.yaml", record)

    # Preserve all existing Policy Element IDs, adding explicit Rule and
    # Assessment edges rather than replacing the v2 record.
    for path in element_paths:
        document = read_yaml(path)
        element = document["policy_element"]
        rid = element_rule_ids[element["policy_element_id"]]
        element["rule_refs"] = [rid]
        element["assessment_refs"] = sorted(set(element.get("strict_assessment_implementations", [])))
        element["normalization_layer"] = "v3-separated-rule-layer"
        write_yaml(path, document)

    # Add Rule membership to Policies without removing Policy Element membership.
    for path in sorted((destination / "policies").glob("*.yaml")):
        document = read_yaml(path)
        policy = document["policy"]
        ids = [item["policy_element_id"] for item in policy.get("policy_elements", [])]
        policy["rule_ids"] = sorted({element_rule_ids[i] for i in ids if i in element_rule_ids})
        policy["rule_count"] = len(policy["rule_ids"])
        policy["normalization_layer"] = "v3-separated-rule-layer"
        write_yaml(path, document)

    # Add reusable Rule references to every reconstructed Benchmark source row.
    for path in sorted((destination / "benchmarks").glob("*.yaml")):
        document = read_yaml(path)
        benchmark = document["benchmark"]
        for source_rule in benchmark.get("rules", []):
            refs = set(source_rule.get("rule_ids", []))
            for element_id in source_rule.get("policy_element_ids", []):
                if element_id in element_rule_ids:
                    refs.add(element_rule_ids[element_id])
            source_rule["rule_ids"] = sorted(refs)
        benchmark["normalization_layer"] = "v3-separated-rule-layer"
        write_yaml(path, document)

    source_receipt = read_yaml(destination / "receipt.json")
    receipt = {
        "format": "scap-ng-0.5-policy-research/separated-rule-layer/1",
        "source_v2_receipt": source_receipt,
        "policy_element_count": len(elements),
        "shared_rule_count": len(rule_records),
        "shared_rule_candidate_savings": len(elements) - len(rule_records),
        "shared_assessment_count": len(list((destination / "shared" / "assessments").glob("*.yaml"))),
        "benchmark_count": len(list((destination / "benchmarks").glob("*.yaml"))),
        "source_mapping_pair_count": len(source_to_rule_ids),
        "holds": [
            "Rule grouping is exact normalized policy text, not semantic approval.",
            "Structural and parameterized Assessment candidates remain review-only.",
            "This research format is not SCAP-NG 0.4.1 schema content.",
        ],
    }
    write_yaml(destination / "receipt-v3.yaml", receipt)
    (destination / "README-v3.md").write_text(
        "# SCAP-NG 0.5.0 separated Rule-layer research output\n\n"
        "This output preserves v2 Policy Element and Assessment IDs while adding "
        "a distinct `shared/rules/` layer. Rules are grouped only by exact "
        "normalized Policy Element policy text; fuzzy and parameterized evidence "
        "remains provisional. This is not SCAP-NG 0.4.1 content.\n",
        encoding="utf-8",
    )
    print(json.dumps({
        "output": str(destination),
        "policy_elements": len(elements),
        "shared_rules": len(rule_records),
        "shared_rule_candidate_savings": len(elements) - len(rule_records),
        "shared_assessments": receipt["shared_assessment_count"],
        "benchmarks": receipt["benchmark_count"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
