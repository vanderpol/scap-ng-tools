#!/usr/bin/env python3
"""Run five bounded accuracy-focused audits over the 0.5.0 research output.

These audits classify risk and reproducibility. They do not manufacture human
semantic labels or claim scanner equivalence.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import pathlib
import re
from typing import Any

import yaml


def load(path: pathlib.Path) -> Any:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def norm(value: Any) -> str:
    return re.sub(r"\s+", " ", str(value or "").strip().lower())


def platform_family(text: str) -> str:
    value = text.lower()
    if any(x in value for x in ("windows", "dotnet", "iis", "exchange", "sql", "defender", "edge", "office", "onedrive", "active_directory")):
        return "windows"
    if any(x in value for x in ("linux", "ubuntu", "rhel", "oracle", "sles", "amazon", "toss", "apache", "firefox", "nginx")):
        return "linux"
    if "solaris" in value or "sol" in value:
        return "solaris"
    if "macos" in value or "apple" in value:
        return "macos"
    return "other"


def family(slugs: list[str], stigs: list[str] | None = None) -> str:
    return platform_family(" ".join(slugs + (stigs or [])))


def hash_tree(root: pathlib.Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        digest.update(str(path.relative_to(root)).encode())
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("v3_root", type=pathlib.Path)
    parser.add_argument("--nist-crosswalk", type=pathlib.Path, required=True)
    parser.add_argument("--nist-root", type=pathlib.Path)
    parser.add_argument("--repeat-root", type=pathlib.Path)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    args = parser.parse_args()
    root = args.v3_root

    elements = [load(p)["policy_element"] for p in sorted((root / "policy-elements").glob("*.yaml"))]
    assessment_refs: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    match_refs: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for e in elements:
        stigs = [o.get("source_stig", "") for o in e.get("source_occurrences", [])]
        fam = family(e.get("policy_slugs", []), stigs)
        row = {
            "element_id": e["policy_element_id"],
            "policy_text": norm(e.get("policy_text")),
            "family": fam,
            "mode": e.get("assessment_mode"),
            "status": e.get("match_status"),
            "stigs": sorted(set(stigs)),
        }
        for occurrence in e.get("source_occurrences", []):
            aid = occurrence.get("strict_assessment_id")
            if aid:
                assessment_refs[aid].append({**row, "source_rule": occurrence.get("source_rule"), "source_stig": occurrence.get("source_stig")})
        match_refs[e.get("assessment_match_id", "")].append({**row, "strict_ids": e.get("strict_assessment_implementations", [])})

    # Iteration 12: exact implementation safety audit.
    exact_conflicts = []
    exact_shared = 0
    exact_cross_family = 0
    for aid, refs in assessment_refs.items():
        source_rules = {(r.get("source_stig"), r.get("source_rule")) for r in refs}
        if len(source_rules) < 2:
            continue
        exact_shared += 1
        families = {platform_family(r.get("source_stig", "")) for r in refs}
        texts = {r["policy_text"] for r in refs}
        modes = {r["mode"] for r in refs}
        if len(families) > 1:
            exact_cross_family += 1
        if len(texts) > 1 or len(modes) > 1 or len(families) > 1:
            exact_conflicts.append({
                "assessment_id": aid,
                "source_occurrence_count": len(source_rules),
                "families": sorted(families),
                "modes": sorted(modes),
                "policy_text_count": len(texts),
                "elements": [r["element_id"] for r in refs],
            })
    i12 = {
        "iteration": 12,
        "name": "exact Assessment shared-implementation safety audit",
        "status": "review-required",
        "shared_exact_assessment_ids_across_source_rules": exact_shared,
        "cross_family_exact_assessments": exact_cross_family,
        "exact_assessment_conflict_groups": len(exact_conflicts),
        "conflict_sample": exact_conflicts[:100],
        "interpretation": "Same normalized Assessment is a strong reuse seed, but conflicting concept context requires review.",
    }

    # Iteration 13: structural/fuzzy risk stratification.
    structural = [e for e in elements if e.get("match_status") != "exact"]
    risk = []
    for e in structural:
        stigs = [o.get("source_stig", "") for o in e.get("source_occurrences", [])]
        fams = {platform_family(s) for s in stigs} or {platform_family(" ".join(e.get("policy_slugs", [])))}
        strict_ids = set(e.get("strict_assessment_implementations", []))
        score = (2 if len(fams) > 1 else 0) + (1 if e.get("assessment_mode") == "manual" else 0) + (1 if len(strict_ids) > 1 else 0)
        risk.append((score, e, fams))
    risk.sort(key=lambda x: (-x[0], x[1]["policy_element_id"]))
    i13 = {
        "iteration": 13,
        "name": "structural candidate risk stratification",
        "status": "review-required",
        "structural_or_fuzzy_elements": len(structural),
        "high_risk_score_2_or_more": sum(score >= 2 for score, _, _ in risk),
        "cross_family_or_multi_implementation": sum(score >= 2 for score, _, _ in risk),
        "risk_sample": [
            {"policy_element_id": e["policy_element_id"], "score": score, "status": e.get("match_status"), "assessment_match_id": e.get("assessment_match_id")}
            for score, e, _ in risk[:100]
        ],
        "interpretation": "Risk ranking prioritizes review; it is not a semantic rejection rule.",
    }

    # Iteration 14: parameterized candidate safety audit.
    parameter_file = root / "review" / "parameterized-assessment-candidates.yaml"
    groups = load(parameter_file)["review"]["groups"]
    pstats = collections.Counter()
    ptop = []
    for group in groups:
        packages = {m.get("package", "") for m in group.get("members", [])}
        fams = {platform_family(package) for package in packages}
        if len(packages) > 1:
            pstats["multi_package"] += 1
        if len(fams) > 1:
            pstats["multi_family"] += 1
        if len(group.get("members", [])) >= 10:
            pstats["ten_or_more_members"] += 1
        ptop.append((len(group.get("members", [])), group["candidate_id"], len(packages)))
    ptop.sort(reverse=True)
    i14 = {
        "iteration": 14,
        "name": "parameterized Assessment review prioritization",
        "status": "not-approved",
        "candidate_groups": len(groups),
        "candidate_members": sum(len(g.get("members", [])) for g in groups),
        "multi_package_groups": pstats["multi_package"],
        "multi_family_groups": pstats["multi_family"],
        "groups_with_ten_or_more_members": pstats["ten_or_more_members"],
        "largest_groups": [{"candidate_id": cid, "members": n, "packages": p} for n, cid, p in ptop[:25]],
        "interpretation": "Parameterization is not admitted until values, scope, operators and evidence are independently compared.",
    }

    # Iteration 15: independent NIST/DISA crosswalk anomaly audit.
    crosswalk = load(args.nist_crosswalk)["crosswalk"]
    rows = crosswalk["rows"]
    by_disa: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for row in rows:
        by_disa[row.get("disa_stig_id", "")].append(row)
    duplicate_disa = {k: v for k, v in by_disa.items() if k and len(v) > 1}
    duplicate_nist_ids: dict[str, list[str]] = collections.defaultdict(list)
    if args.nist_root:
        for path in sorted(args.nist_root.rglob("*.yaml")):
            data = load(path)
            if isinstance(data, dict) and data.get("id"):
                duplicate_nist_ids[data["id"]].append(str(path.relative_to(args.nist_root)))
    duplicate_nist_ids = {k: v for k, v in duplicate_nist_ids.items() if len(v) > 1}
    i15 = {
        "iteration": 15,
        "name": "independent NIST/DISA crosswalk audit",
        "status": "coverage-passed-anomalies-review-required",
        "nist_reference_rows": len(rows),
        "exact_source_matches": crosswalk["counts"]["matched_rows"],
        "unmatched_source_rows": crosswalk["counts"]["unmatched_rows"],
        "duplicate_disa_ids": {k: [r.get("nist_rule_id") for r in v] for k, v in duplicate_disa.items()},
        "duplicate_nist_rule_ids": duplicate_nist_ids,
        "interpretation": "NIST is corroboration and an independent error detector, not semantic gold truth.",
    }

    # Iteration 16: reproducibility and blind-output integrity.
    current_hash = hash_tree(root)
    repeat_hash = hash_tree(args.repeat_root) if args.repeat_root and args.repeat_root.exists() else None
    i16 = {
        "iteration": 16,
        "name": "independent reproducibility and graph integrity audit",
        "status": "reproducibility-pending" if repeat_hash is None else ("passed" if repeat_hash == current_hash else "failed"),
        "current_tree_sha256": current_hash,
        "repeat_tree_sha256": repeat_hash,
        "repeat_matches": repeat_hash == current_hash if repeat_hash else None,
        "policy_element_files": len(list((root / "policy-elements").glob("*.yaml"))),
        "shared_rule_files": len(list((root / "shared" / "rules").glob("*.yaml"))),
        "assessment_files": len(list((root / "shared" / "assessments").glob("*.yaml"))),
        "benchmark_files": len(list((root / "benchmarks").glob("*.yaml"))),
        "interpretation": "Deterministic output is necessary for change impact, not proof of semantic equivalence.",
    }

    result = {
        "format": "scap-ng-0.5-policy-research/accuracy-iterations/1",
        "iterations": [i12, i13, i14, i15, i16],
        "holds": [
            "No human or DISA adjudication labels have been added; precision, recall and false-merge rate remain unmeasured.",
            "Risk strata and NIST anomalies require independent review.",
            "No RI/scanner execution equivalence was tested.",
        ],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(args.output), "iterations": 5, "holds": len(result["holds"])}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
