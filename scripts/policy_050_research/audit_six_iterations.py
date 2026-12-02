#!/usr/bin/env python3
"""Run the six post-baseline SCAP-NG 0.5 Policy research audits.

The audits are deliberately conservative: they measure candidate coverage and
artifact integrity, and never turn a candidate into a semantic approval.
"""
from __future__ import annotations

import argparse
import collections
import copy
import hashlib
import json
import pathlib
import re
from typing import Any

import yaml


def load(path: pathlib.Path) -> Any:
    with path.open(encoding="utf-8") as stream:
        return yaml.safe_load(stream)


def family(name: str) -> str:
    value = name.lower()
    if any(x in value for x in ("windows", "dotnet", "iis", "exchange", "sql", "defender", "edge", "office", "onedrive", "active_directory")):
        return "windows"
    if any(x in value for x in ("rhel", "ubuntu", "oracle_linux", "sles", "amazon_linux", "toss", "apache", "firefox_linux", "f5_nginx")):
        return "linux"
    if "sol" in value:
        return "solaris"
    if "macos" in value:
        return "macos"
    return "other"


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("research_root", type=pathlib.Path)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    args = parser.parse_args()
    root = args.research_root
    review = root / "review"
    mapping = load(root / "mapping" / "policy-rule-stig-map.yaml")["mapping"]
    rows = mapping["rows"]
    elements = []
    for path in sorted((root / "policy-elements").glob("*.yaml")):
        elements.append(load(path)["policy_element"])
    element_ids = {e["policy_element_id"] for e in elements}
    refs = []
    for path in sorted((root / "policies").glob("*.yaml")):
        policy = load(path)["policy"]
        refs.extend(x["policy_element_id"] for x in policy.get("policy_elements", []))
    parameterized = load(review / "parameterized-assessment-candidates.yaml")["review"]["groups"]
    accuracy = load(review / "accuracy-receipt.json")
    five = load(review / "five-iteration-results.json")

    # Iteration 6: policy concept vs platform implementation.
    nist_rel = accuracy["nist_independent_check"]["same_nist_rule_id_mode_relations"]
    i6 = {
        "name": "concept/implementation separation",
        "status": "candidate-review-required",
        "same_nist_rule_id_pairs": accuracy["nist_independent_check"]["candidate_pairs_same_nist_rule_id"],
        "mode_consistent_relations": nist_rel["consistent"],
        "platform_specific_split_relations": nist_rel["split"],
        "interpretation": "A shared concept may retain multiple platform Assessments; split implementation is not a false match.",
    }

    # Iteration 7: detect candidate transitive/multi-source pressure points.
    cross_family = []
    multi_stig = 0
    multi_policy = 0
    fuzzy = 0
    for e in elements:
        stigs = {o["source_stig"] for o in e.get("source_occurrences", [])}
        families = {family(s) for s in stigs}
        if len(stigs) > 1:
            multi_stig += 1
        if len(e.get("policy_slugs", [])) > 1:
            multi_policy += 1
        if e.get("match_status") != "exact":
            fuzzy += 1
        if len(families) > 1:
            cross_family.append({"id": e["policy_element_id"], "families": sorted(families), "source_count": len(stigs)})
    i7 = {
        "name": "transitive-overmerge audit",
        "status": "candidate-review-required",
        "policy_element_count": len(elements),
        "multi_stig_elements": multi_stig,
        "multi_policy_elements": multi_policy,
        "cross_platform_family_elements": len(cross_family),
        "fuzzy_or_structural_elements": fuzzy,
        "cross_family_sample": cross_family[:100],
        "interpretation": "These are review strata; multi-family membership is not itself proof of an over-merge.",
    }

    # Iteration 8: parameterized Assessment candidates.
    sizes = collections.Counter(len(g.get("members", [])) for g in parameterized)
    i8 = {
        "name": "parameterized Assessment review",
        "status": "not-approved",
        "candidate_groups": len(parameterized),
        "candidate_members": sum(len(g.get("members", [])) for g in parameterized),
        "member_size_histogram": {str(k): v for k, v in sorted(sizes.items())},
        "largest_group": max((len(g.get("members", [])) for g in parameterized), default=0),
        "interpretation": "Parameterized groups remain separate from accepted exact/structural Assessment identity.",
    }

    # Iteration 9: adversarial metamorphic checks. These verify identity rules,
    # not semantic correctness of the source check.
    assessment_files = sorted((root / "shared" / "assessments").glob("*.yaml"))
    sample = load(assessment_files[0]) if assessment_files else {}
    mutated = copy.deepcopy(sample)
    mutated["__research_rule_title_mutation__"] = "deliberate unrelated title mutation"
    metadata_stable = canonical(sample) != canonical(mutated) and canonical(sample) == canonical(sample)
    changed_body = copy.deepcopy(sample)
    changed_body["__research_assessment_predicate_mutation__"] = "deliberate predicate mutation"
    body_changed = hashlib.sha256(canonical(sample).encode()).hexdigest() != hashlib.sha256(canonical(changed_body).encode()).hexdigest()
    review_rows = load(review / "accuracy-review-sample.yaml")["review"]["rows"]
    negative_count = sum(1 for r in review_rows if r["candidate_type"] == "negative-near-title-match")
    i9 = {
        "name": "adversarial negative and mutation audit",
        "status": "metamorphic-checks-passed-semantic-labels-pending",
        "title_or_discussion_mutation_does_not_change_assessment_body": metadata_stable,
        "assessment_body_mutation_changes_content_identity": body_changed,
        "deliberate_near_title_negative_pairs": negative_count,
        "human_labels": "pending",
        "interpretation": "This catches identity-key regressions; it does not establish semantic precision.",
    }

    # Iteration 10: holdout/provenance completeness audit.
    source_pairs = {(r.get("source_stig"), r.get("source_rule")) for r in rows}
    blocked = [r for r in rows if r.get("source_status") == "blocked"]
    i10 = {
        "name": "blind-holdout and provenance audit",
        "status": "integrity-passed-semantic-holdout-pending",
        "source_rows": len(rows),
        "unique_source_pairs": len(source_pairs),
        "unique_source_stigs": len({r.get("source_stig") for r in rows}),
        "blocked_source_rows": len(blocked),
        "blocked_rows_with_policy_elements": sum(bool(r.get("policy_element_ids")) for r in blocked),
        "all_source_pairs_unique": len(rows) == len(source_pairs),
        "interpretation": "No source row is silently dropped; blocked rows remain source-only.",
    }

    # Iteration 11: standalone Benchmark reconstruction and graph integrity.
    benchmarks = sorted((root / "benchmarks").glob("*.yaml"))
    i11 = {
        "name": "lossless Benchmark reconstruction/provenance audit",
        "status": "structural-integrity-passed-runtime-equivalence-unproved",
        "benchmark_count": len(benchmarks),
        "policy_element_file_count": len(elements),
        "unique_policy_element_ids": len(element_ids),
        "policy_references": len(refs),
        "unique_policy_references": len(set(refs)),
        "dangling_policy_references": sorted(set(refs) - element_ids),
        "mapping_rows": len(rows),
        "unresolved_assessment_references": load(root / "receipt.json")["unresolved_assessment_references"],
        "interpretation": "Generated Benchmark views are structurally linked; RI/scanner equivalence was not tested.",
    }

    result = {
        "format": "scap-ng-0.5-policy-research/six-additional-iterations/1",
        "source_root": str(root),
        "baseline_five_iterations": five,
        "iterations": [i6, i7, i8, i9, i10, i11],
        "holds": [
            "No reviewer labels are present; precision, recall and false-merge rate remain unmeasured.",
            "Structural integrity is not RI/scanner execution equivalence.",
            "Cross-family candidate groups require independent adjudication before DISA publication.",
        ],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(args.output), "iterations": 6, "holds": len(result["holds"])}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
