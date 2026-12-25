#!/usr/bin/env python3
"""Independently reconcile the 0.5.0 normalization research counts.

This tool does not rerun the candidate matcher. It independently re-counts the
pinned source corpus and aggregates the retained v3 source occurrences using
fresh union-find logic. Candidate groups remain research evidence, never
semantic approval.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import pathlib
import re
import zipfile
import xml.etree.ElementTree as ET
from typing import Any, Iterable

import yaml


def load(path: pathlib.Path) -> Any:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def source_rule_key(source_stig: str, source_rule: str) -> tuple[str, str]:
    return (source_stig if source_stig.endswith(".zip") else f"{source_stig}.zip", source_rule)


class UnionFind:
    def __init__(self, values: Iterable[tuple[str, str]]) -> None:
        self.parent = {value: value for value in values}

    def find(self, value: tuple[str, str]) -> tuple[str, str]:
        parent = self.parent[value]
        while parent != self.parent[parent]:
            self.parent[parent] = self.parent[self.parent[parent]]
            parent = self.parent[parent]
        self.parent[value] = parent
        return parent

    def union(self, left: tuple[str, str], right: tuple[str, str]) -> None:
        left_root, right_root = self.find(left), self.find(right)
        if left_root != right_root:
            self.parent[right_root] = left_root

    def count(self) -> int:
        return len({self.find(value) for value in self.parent})

    def sizes(self) -> list[int]:
        groups: dict[tuple[str, str], int] = collections.Counter(self.find(value) for value in self.parent)
        return sorted(groups.values(), reverse=True)


def xccdf_rule_count(archive: pathlib.Path) -> int:
    with zipfile.ZipFile(archive) as bundle:
        xml_names = [name for name in bundle.namelist() if name.lower().endswith(".xml")]
        if len(xml_names) != 1:
            raise ValueError(f"{archive.name}: expected one XML document, found {len(xml_names)}")
        root = ET.fromstring(bundle.read(xml_names[0]))
    return sum(element.tag.rsplit("}", 1)[-1] == "Rule" for element in root.iter())


def family(name: str) -> str:
    value = name.lower()
    if any(token in value for token in ("windows", "dotnet", "iis", "exchange", "sql", "defender", "edge", "office", "onedrive", "active_directory")):
        return "windows"
    if any(token in value for token in ("linux", "ubuntu", "rhel", "oracle", "sles", "amazon", "toss", "apache", "firefox", "nginx")):
        return "linux"
    if "solaris" in value or "sol" in value:
        return "solaris"
    if "macos" in value or "apple" in value:
        return "macos"
    return "other"


def archive_families(source_root: pathlib.Path) -> dict[str, Any]:
    archives = sorted(path for path in source_root.glob("*.zip") if not path.name.startswith("Consolidated_"))
    if not archives:
        raise ValueError(f"No individual source archives found under {source_root}")
    counts: dict[str, int] = collections.Counter()
    family_rules: dict[str, int] = collections.Counter()
    archive_hashes: dict[str, str] = {}
    total = 0
    for archive in archives:
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        count = xccdf_rule_count(archive)
        archive_hashes[archive.name] = digest
        counts[family(archive.name)] += 1
        family_rules[family(archive.name)] += count
        total += count
    return {
        "archive_count": len(archives),
        "rule_count": total,
        "archive_count_by_filename_family": dict(sorted(counts.items())),
        "rule_count_by_filename_family": dict(sorted(family_rules.items())),
        "archive_sha256": archive_hashes,
    }


def source_manifest_check(manifest: pathlib.Path | None, hashes: dict[str, str]) -> dict[str, Any]:
    if manifest is None:
        return {"checked": False, "mismatches": [], "missing": []}
    data = json.loads(manifest.read_text(encoding="utf-8"))
    expected = {result["source"]: result["sha256"] for result in data.get("results", [])}
    return {
        "checked": True,
        "manifest_source_count": len(expected),
        "local_source_count": len(hashes),
        "mismatches": sorted(name for name, digest in expected.items() if hashes.get(name) not in (None, digest)),
        "missing": sorted(name for name in expected if name not in hashes),
        "unexpected": sorted(name for name in hashes if name not in expected),
        "manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
    }


def bucket_components(source_keys: set[tuple[str, str]], occurrences: list[dict[str, Any]], field: str) -> dict[str, Any]:
    union = UnionFind(source_keys)
    buckets: dict[str, set[tuple[str, str]]] = collections.defaultdict(set)
    for occurrence in occurrences:
        identity = occurrence.get(field)
        if identity:
            buckets[str(identity)].add(source_rule_key(occurrence["source_stig"], occurrence["source_rule"]))
    for values in buckets.values():
        values = sorted(values)
        for value in values[1:]:
            union.union(values[0], value)
    sizes = union.sizes()
    return {
        "components": len(sizes),
        "candidate_savings": len(source_keys) - len(sizes),
        "multi_source_components": sum(size > 1 for size in sizes),
        "source_rules_in_multi_source_components": sum(size for size in sizes if size > 1),
        "largest_component": sizes[0] if sizes else 0,
        "bucket_count": len(buckets),
    }


def normalized_title(value: Any) -> str:
    text = str(value or "").lower()
    text = re.sub(r"\b(?:windows(?: server)?|ubuntu|rhel|red hat enterprise linux|oracle linux|sles|solaris|macos|apple macos|toss|amazon linux)\s*(?:lts\s*)?(?:\d+(?:\.\d+)?(?:\s*/\s*\d+)?)?\b", " ", text)
    text = re.sub(r"\b(?:version|release|revision|stig|rule|the|operating system)\b", " ", text)
    return re.sub(r"\s+", " ", re.sub(r"[^a-z0-9]+", " ", text)).strip()


def simple_candidate_reconstruction(rows: list[dict[str, Any]], source_keys: set[tuple[str, str]]) -> dict[str, Any]:
    """Challenge the retained summary with a deliberately simple fresh graph.

    This is not a replacement matcher: it uses only retained source title,
    source Rule identity, NIST ID, and Policy Element IDs. It intentionally
    excludes source descriptions, CCI, and hidden matcher state.
    """
    union = UnionFind(source_keys)
    edge_counts: collections.Counter[str] = collections.Counter()

    def connect(values: dict[tuple[str, str], str | None], label: str) -> None:
        buckets: dict[str, set[tuple[str, str]]] = collections.defaultdict(set)
        for key, value in values.items():
            if value:
                buckets[value].add(key)
        for bucket in buckets.values():
            if len({key[0] for key in bucket}) < 2:
                continue
            members = sorted(bucket)
            for member in members[1:]:
                union.union(members[0], member)
            edge_counts[label] += 1

    connect({source_rule_key(row["source_stig"], row["source_rule"]): re.sub(r"r\d+_rule$", "_rule", row["source_rule"]) for row in rows}, "source_rule_id")
    connect({source_rule_key(row["source_stig"], row["source_rule"]): normalized_title(row.get("source_title")) for row in rows}, "normalized_title")
    connect({source_rule_key(row["source_stig"], row["source_rule"]): (row.get("nist_cross_reference") or {}).get("nist_rule_id") for row in rows}, "nist_rule_id")
    element_buckets: dict[str, set[tuple[str, str]]] = collections.defaultdict(set)
    for row in rows:
        key = source_rule_key(row["source_stig"], row["source_rule"])
        for element_id in row.get("policy_element_ids", []):
            element_buckets[str(element_id)].add(key)
    for bucket in element_buckets.values():
        if len({key[0] for key in bucket}) < 2:
            continue
        members = sorted(bucket)
        for member in members[1:]:
            union.union(members[0], member)
        edge_counts["policy_element_id"] += 1
    components = union.count()
    return {
        "components": components,
        "candidate_savings": len(source_keys) - components,
        "candidate_reduction_pct": round((len(source_keys) - components) / len(source_keys) * 100, 2),
        "edge_bucket_counts": dict(sorted(edge_counts.items())),
        "status": "challenge-only; not the original matcher and not semantic approval",
    }


def read_v3(v3_root: pathlib.Path) -> dict[str, Any]:
    mapping = load(v3_root / "mapping" / "policy-rule-stig-map.yaml")["mapping"]
    rows = mapping["rows"]
    source_keys = {source_rule_key(row["source_stig"], row["source_rule"]) for row in rows}
    occurrences: list[dict[str, Any]] = []
    rule_files = 0
    for path in sorted((v3_root / "shared" / "rules").glob("*.yaml")):
        rule_files += 1
        rule = load(path)["rule"]
        occurrences.extend(rule.get("source_occurrences", []))
    occurrence_keys = {source_rule_key(row["source_stig"], row["source_rule"]) for row in occurrences}
    exact_text_plus_holds = rule_files + len(source_keys - occurrence_keys)
    status_counts = collections.Counter(row.get("source_status") for row in rows)
    strict = bucket_components(source_keys, occurrences, "strict_assessment_id")
    structural = bucket_components(source_keys, occurrences, "assessment_match_id")
    simple_graph = simple_candidate_reconstruction(rows, source_keys)
    return {
        "mapping_rows": len(rows),
        "mapping_unique_source_rules": len(source_keys),
        "shared_rule_files": rule_files,
        "shared_rule_occurrence_rows": len(occurrences),
        "shared_rule_unique_source_rules": len(occurrence_keys),
        "source_rules_without_shared_rule": len(source_keys - occurrence_keys),
        "source_status_counts": dict(sorted(status_counts.items(), key=lambda item: str(item[0]))),
        "strict_assessment_components": strict,
        "structural_assessment_components": structural,
        "exact_normalized_text_plus_held_source_rules": {
            "representatives": exact_text_plus_holds,
            "candidate_savings": len(source_keys) - exact_text_plus_holds,
        },
        "policy_element_count": len(list((v3_root / "policy-elements").glob("*.yaml"))),
        "shared_assessment_count": len(list((v3_root / "shared" / "assessments").glob("*.yaml"))),
        "benchmark_count": len(list((v3_root / "benchmarks").glob("*.yaml"))),
        "simple_candidate_reconstruction": simple_graph,
        "unique_strict_assessments_shared_across_source_rules": sum(
            1 for values in _buckets(occurrences, "strict_assessment_id").values() if len(values) > 1
        ),
    }


def _buckets(occurrences: list[dict[str, Any]], field: str) -> dict[str, set[tuple[str, str]]]:
    buckets: dict[str, set[tuple[str, str]]] = collections.defaultdict(set)
    for occurrence in occurrences:
        if occurrence.get(field):
            buckets[str(occurrence[field])].add(source_rule_key(occurrence["source_stig"], occurrence["source_rule"]))
    return buckets


def reported_arithmetic(v3_root: pathlib.Path) -> dict[str, Any]:
    path = v3_root / "review" / "five-iteration-results.json"
    if not path.exists():
        return {"available": False}
    data = json.loads(path.read_text(encoding="utf-8"))
    iterations = data.get("iterations", [])
    result: list[dict[str, Any]] = []
    for entry in iterations:
        metrics = entry.get("metrics", {})
        nodes = metrics.get("nodes")
        covered = metrics.get("cross_occurrences")
        if nodes and covered is not None:
            result.append({
                "name": entry.get("name"),
                "scope": entry.get("scope"),
                "reported_nodes": nodes,
                "reported_covered": covered,
                "reported_pct": metrics.get("cross_coverage_pct"),
                "recomputed_pct": round(covered / nodes * 100, 2),
                "arithmetic_matches": round(covered / nodes * 100, 2) == metrics.get("cross_coverage_pct"),
                "candidate_representatives": metrics.get("candidate_representatives"),
                "candidate_savings": metrics.get("cross_savings"),
            })
    return {"available": True, "entries": result, "interpretation": "Arithmetic is reconciled; candidate numerators/edges are not independently regenerated by this tool."}


def scenario_table(source_count: int, v3: dict[str, Any], reported: dict[str, Any]) -> list[dict[str, Any]]:
    strict = v3["strict_assessment_components"]["components"]
    exact_text = v3["exact_normalized_text_plus_held_source_rules"]["representatives"]
    structural = v3["structural_assessment_components"]["components"]
    rows = [
        ("No normalization", source_count, "baseline"),
        ("Exact shared Assessment identity graph", strict, "candidate; semantic review required"),
        ("Exact normalized text seed + held source Rules", exact_text, "candidate; source text identity only"),
        ("Structural Assessment candidate graph", structural, "candidate; high false-merge risk"),
    ]
    combined = next((entry for entry in reported.get("entries", []) if entry.get("name") == "combined evidence candidate concepts"), None)
    if combined:
        rows.append(("Reported combined evidence graph", combined["candidate_representatives"], "reported historical candidate; edges not independently reproduced"))
    return [
        {"scenario": name, "maintained_requirement_records": count, "candidate_reduction": source_count - count,
         "candidate_reduction_pct": round((source_count - count) / source_count * 100, 2), "status": status}
        for name, count, status in rows
    ]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-root", type=pathlib.Path, required=True)
    parser.add_argument("--v3-root", type=pathlib.Path, required=True)
    parser.add_argument("--manifest", type=pathlib.Path)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    args = parser.parse_args()
    source = archive_families(args.source_root)
    manifest = source_manifest_check(args.manifest, source["archive_sha256"])
    v3 = read_v3(args.v3_root)
    reported = reported_arithmetic(args.v3_root)
    source_count = source["rule_count"]
    review_sample = args.v3_root / "review" / "accuracy-review-sample.yaml"
    sample_rows = load(review_sample)["review"]["rows"] if review_sample.exists() else []
    receipt = {
        "format": "scap-ng-0.5-policy-research/independent-metrics/1",
        "method": "fresh XCCDF Rule counting, source hash reconciliation, independent union-find aggregation of emitted v3 source occurrences, and a separate challenge-only graph",
        "source": source,
        "source_manifest": manifest,
        "v3": v3,
        "reported_baseline_arithmetic": reported,
        "review_fixture": {
            "rows": len(sample_rows),
            "candidate_types": dict(sorted(collections.Counter(row.get("candidate_type") for row in sample_rows).items())),
            "pending_rows": sum(row.get("review_status") == "pending" for row in sample_rows),
            "deliberate_negative_near_title_rows": sum(row.get("candidate_type") == "negative-near-title-match" for row in sample_rows),
        },
        "scenarios": scenario_table(source_count, v3, reported),
        "limitations": [
            "This tool independently aggregates retained artifacts; it does not claim to regenerate the original fuzzy matcher edge set.",
            "Candidate groups are not semantic equivalence and must not be treated as approved consolidation.",
            "No human/DISA gold labels, precision, recall, false-merge rate, or reviewer agreement are established.",
            "A maintained Rule record is not the same as a Policy Element, Assessment implementation, or published Benchmark.",
            "The challenge-only graph uses retained normalized IDs, titles, NIST IDs, and Policy Element IDs; it excludes parameters, applicability, severity, manual procedures, and matcher state.",
        ],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"source_archives": source["archive_count"], "source_rules": source_count, "strict_components": v3["strict_assessment_components"]["components"], "structural_components": v3["structural_assessment_components"]["components"], "output": str(args.output)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
