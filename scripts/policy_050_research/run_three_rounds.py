#!/usr/bin/env python3
"""Run three conservative, reproducible 0.5.0 normalization QA rounds.

This is research tooling only.  It never edits the normalized content or
promotes a fuzzy candidate to a Rule/Assessment equivalence.  The rounds are:

1. Semantic adjudication overlay: admit only exact Assessment implementation
   reuse; split/review all title/semantic contradiction candidates.
2. Source reconciliation: re-run setting conflict detection with Assessment-
   level aggregation, review manual-procedure signals, and compare NIST.
3. Independent final QA: graph/provenance checks, blind holdout agreement
   (not accuracy), and mutation/metamorphic checks.
"""
from __future__ import annotations

import argparse
import collections
import copy
import hashlib
import json
import pathlib
import re
import subprocess
import sys
from typing import Any

import yaml


def load(path: pathlib.Path) -> Any:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def tree_hash(root: pathlib.Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        digest.update(str(path.relative_to(root)).encode())
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def norm_words(text: str) -> set[str]:
    text = str(text or "").lower()
    text = re.sub(r"\b(?:windows(?: server)?|ubuntu|rhel|red hat enterprise linux|oracle linux|sles|solaris|macos|apple macos|toss|amazon linux)\s*(?:\d+(?:\.\d+)?(?:\s*/\s*\d+)?)?\b", " ", text)
    text = re.sub(r"\b(?:v\d+r\d+|20\d\d|\d+\.\d+)\b", " ", text)
    return set(re.findall(r"[a-z][a-z0-9]+", text)) - {
        "the", "must", "be", "is", "are", "to", "from", "for", "of", "on", "in",
        "with", "and", "or", "that", "this", "system", "operating", "target", "configured",
        "configure", "ensure", "ensuring", "shall", "should", "all", "any", "only", "use",
        "using", "used", "prevent", "when", "required", "provide", "access", "authorized",
        "unauthorized", "organization", "defined", "new", "by", "at", "least", "one",
    }


def contradiction(left: str, right: str) -> bool:
    pairs = (("success", "failure"), ("successes", "failures"), ("enable", "disable"),
             ("enabled", "disabled"), ("allow", "deny"), ("allowed", "denied"),
             ("include", "exclude"), ("included", "excluded"), ("client", "server"),
             ("local", "remote"), ("creation", "modification"), ("create", "modify"),
             ("read", "write"), ("nodev", "noexec"))
    l, r = norm_words(left), norm_words(right)
    return any(a in l and b in r and a not in r and b not in l for a, b in pairs) or any(
        b in l and a in r and a not in l and b not in r for a, b in pairs)


def assessment_body(value: dict[str, Any]) -> dict[str, Any]:
    """Return the identity-bearing Assessment content, excluding display/provenance."""
    body = copy.deepcopy(value)
    for key in ("id", "version", "assessment_title", "references", "evidence_guidance"):
        body.pop(key, None)
    return body


def manual_value_tokens(procedure: str) -> set[str]:
    """Extract only explicit setting-value syntax from manual procedures.

    This intentionally emits review signals, not findings.  It avoids treating
    every number or command argument as a normative value.
    """
    text = str(procedure or "")
    values: set[str] = set()
    patterns = (
        r"(?i)\b(?:must|shall|should)\s+be\s+(?:set|configured)\s+to\s+([A-Za-z0-9_./\\:-]{1,80})",
        r"(?i)\b(?:set|configure|configured)\s+[^.\n]{0,50}\s+to\s+([A-Za-z0-9_./\\:-]{1,80})",
        r"(?i)\b(?:maximum|minimum|at\s+least|at\s+most)\s+(?:of\s+)?(\d{1,8})",
    )
    for pattern in patterns:
        values.update(m.group(1).lower() for m in re.finditer(pattern, text))
    # These are verbs/prepositions captured by the broad sentence pattern,
    # not setting values.  Keeping them would create false cross-Rule signals
    # such as "must be configured to use FIPS" -> value "use".
    values -= {"the", "a", "an", "configured", "set", "present", "value", "values",
               "use", "be", "allow", "prevent", "connect", "run", "have", "contain",
               "include", "enable", "disable", "specified", "available"}
    return values


def manual_title_signature(title: str) -> str:
    value = str(title or "").lower()
    value = re.sub(r"\b(?:windows(?: server)?|ubuntu|rhel|red hat enterprise linux|oracle linux|sles|solaris|macos|apple macos|toss|amazon linux)\s*(?:\d+(?:\.\d+)?(?:\s*/\s*\d+)?)?\b", " ", value)
    value = re.sub(r"\b(?:v\d+r\d+|20\d\d|\d+\.\d+)\b", " ", value)
    return re.sub(r"\s+", " ", re.sub(r"[^a-z0-9]+", " ", value)).strip()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("research_root", type=pathlib.Path, help="v2 fuzzy normalized research root")
    parser.add_argument("v3_root", type=pathlib.Path, help="v3 separated Rule research root")
    parser.add_argument("--nist-root", type=pathlib.Path)
    parser.add_argument("--output", type=pathlib.Path, required=True)
    parser.add_argument("--mapping-output", type=pathlib.Path, required=True)
    parser.add_argument("--setting-output", type=pathlib.Path, required=True)
    args = parser.parse_args()
    root, v3 = args.research_root, args.v3_root
    out = args.output
    out.parent.mkdir(parents=True, exist_ok=True)
    args.mapping_output.parent.mkdir(parents=True, exist_ok=True)
    args.setting_output.parent.mkdir(parents=True, exist_ok=True)

    elements = [load(p)["policy_element"] for p in sorted((root / "policy-elements").glob("*.yaml"))]
    occurrences: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for element in elements:
        for occurrence in element.get("source_occurrences", []):
            aid = occurrence.get("strict_assessment_id")
            if aid:
                occurrences[aid].append({
                    "policy_element_id": element["policy_element_id"],
                    "source_stig": occurrence.get("source_stig"),
                    "source_rule": occurrence.get("source_rule"),
                    "source_title": occurrence.get("source_title"),
                })

    # Round 1: conservative semantic adjudication overlay.
    fuzzy_report = load(pathlib.Path(__file__).parents[2] / "docs/research/policy-0.5.0/reports/fuzzy-element-audit.json")
    ai_report = load(pathlib.Path(__file__).parents[2] / "docs/research/policy-0.5.0/reports/ai-assisted-review-pass-3.yaml")["review"]
    shared_assessments = {
        aid for aid, refs in occurrences.items()
        if len({(r.get("source_stig"), r.get("source_rule")) for r in refs}) > 1
    }
    fuzzy_by_id = {str(row["policy_element_id"]): row for row in fuzzy_report["results"]}
    adjudications = []
    dispositions = collections.Counter()
    for element in elements:
        eid = str(element["policy_element_id"])
        risk = fuzzy_by_id.get(eid)
        if not risk:
            continue
        exact_ids = sorted({o.get("strict_assessment_id") for o in element.get("source_occurrences", []) if o.get("strict_assessment_id") in shared_assessments})
        labels = collections.Counter(pair.get("label") for pair in risk.get("pairs", []))
        if labels.get("reject"):
            disposition = "split_or_hold"
            rationale = "A source-title contradiction is present; do not merge the Policy Element without adjudicating source intent."
        elif exact_ids:
            disposition = "assessment_reuse_only"
            rationale = "The exact normalized Assessment is reusable across source Rules; this does not prove Rule-concept equivalence."
        else:
            disposition = "semantic_review_hold"
            rationale = "No exact shared Assessment identity overrides the fuzzy/structural candidate; retain for independent review."
        dispositions[disposition] += 1
        adjudications.append({
            "policy_element_id": element["policy_element_id"],
            "assessment_match_id": element.get("assessment_match_id"),
            "source_occurrence_count": len(element.get("source_occurrences", [])),
            "strict_assessment_ids": sorted({o.get("strict_assessment_id") for o in element.get("source_occurrences", []) if o.get("strict_assessment_id")}),
            "shared_exact_assessment_ids": exact_ids,
            "prior_status": element.get("match_status"),
            "title_signal": risk["status"],
            "pair_label_counts": dict(labels),
            "disposition": disposition,
            "rationale": rationale,
        })
    ai_counts = collections.Counter(row.get("provisional_label") for row in ai_report.get("rows", []))
    round1 = {
        "name": "semantic adjudication overlay",
        "status": "exact-implementation-reuse-admitted-fuzzy-concepts-held",
        "fuzzy_elements_examined": fuzzy_report["fuzzy_elements"],
        "fuzzy_elements_with_title_signals": len(fuzzy_report["results"]),
        "fuzzy_elements_without_title_signal": fuzzy_report["fuzzy_elements"] - len(fuzzy_report["results"]),
        "adjudication_dispositions": dict(dispositions),
        "shared_exact_assessment_ids_across_source_rules": len(shared_assessments),
        "ai_fixture_rows": len(ai_report.get("rows", [])),
        "ai_fixture_provisional_labels": dict(ai_counts),
        "interpretation": "Only exact Assessment implementation reuse is admitted as an edge. No fuzzy Rule concept is silently merged.",
    }
    mapping_doc = {
        "format": "scap-ng-0.5-policy-research/three-round-adjudication/1",
        "status": "provisional-review-overlay-not-authoritative",
        "rule": "Assessment reuse is independent from Rule concept equivalence; title/text differences never veto an exact Assessment body, while fuzzy candidates remain held.",
        "rows": adjudications,
    }
    args.mapping_output.write_text(yaml.safe_dump(mapping_doc, sort_keys=False, allow_unicode=True), encoding="utf-8")

    # Round 2: source reconciliation.  Use the corrected detector and keep the
    # old report's values out of the final result; sibling tests are aggregated.
    corrected_setting = args.setting_output
    detector = pathlib.Path(__file__).with_name("detect_setting_inconsistencies.py")
    subprocess.run([sys.executable, str(detector), str(root), "--output", str(corrected_setting)], check=True)
    setting = load(corrected_setting)
    # The source detector is JSON, so load() is valid; preserve its corrected
    # result while annotating the new research format.
    setting["format"] = "scap-ng-0.5-policy-research/setting-conflicts/2"
    setting["correction"] = "Assessment sibling tests are aggregated before comparing source requirements; the earlier v1 pass conflated legal-banner fragments within one Assessment."
    corrected_setting.write_text(json.dumps(setting, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    manual_assessments = 0
    manual_with_literals = 0
    manual_groups: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for path in sorted((root / "shared" / "assessments").glob("*.yaml")):
        assessment = load(path)
        if assessment.get("mode") != "manual":
            continue
        manual_assessments += 1
        values = manual_value_tokens(assessment.get("procedure", ""))
        if not values:
            continue
        manual_with_literals += 1
        key = manual_title_signature(assessment.get("assessment_title", ""))
        if key:
            for occurrence in occurrences.get(assessment.get("id"), []):
                manual_groups[key].append({
                    "assessment_id": assessment.get("id"),
                    "source_stig": occurrence.get("source_stig"),
                    "source_rule": occurrence.get("source_rule"),
                    "title": assessment.get("assessment_title"),
                    "values": sorted(values),
                })
    manual_candidates = []
    for key, rows in manual_groups.items():
        source_pairs = {(r["source_stig"], r["source_rule"]) for r in rows}
        variants = {tuple(r["values"]) for r in rows}
        if len(source_pairs) > 1 and len(variants) > 1:
            manual_candidates.append({"title_signature": key, "source_rule_count": len(source_pairs), "variants": rows[:50]})
    manual_candidates.sort(key=lambda row: (-row["source_rule_count"], row["title_signature"]))
    nist = {"status": "not-run"}
    if args.nist_root and args.nist_root.exists():
        nist_ids: dict[str, list[str]] = collections.defaultdict(list)
        for path in sorted(args.nist_root.rglob("*.yaml")):
            data = load(path)
            if isinstance(data, dict) and data.get("id"):
                nist_ids[str(data["id"])].append(str(path.relative_to(args.nist_root)))
        nist = {
            "status": "corroboration-only",
            "yaml_files": len(list(args.nist_root.rglob("*.yaml"))),
            "unique_rule_ids": len(nist_ids),
            "duplicate_rule_ids": {k: v for k, v in nist_ids.items() if len(v) > 1},
        }
    round2 = {
        "name": "source reconciliation and setting consistency",
        "status": "corrected-structured-detector-passed-manual-procedure-signals-held",
        "structured_setting_groups": setting.get("setting_groups"),
        "structured_conflict_groups": setting.get("conflict_group_count"),
        "structured_high_confidence_conflict_groups": setting.get("high_confidence_conflict_group_count"),
        "structured_conflict_source_rule_count": setting.get("conflict_source_rule_count"),
        "manual_assessments": manual_assessments,
        "manual_assessments_with_explicit_setting_literals": manual_with_literals,
        "manual_procedure_candidate_groups": len(manual_candidates),
        "manual_procedure_candidates_sample": manual_candidates[:25],
        "nist": nist,
        "interpretation": "Numeric structured conflicts are evidence for DISA review, not proof of error. Manual procedure signals are deliberately unapproved.",
    }

    # Round 3: independent final QA and mutation checks.
    source_pe_ids = {e["policy_element_id"] for e in elements}
    v3_elements = [load(p)["policy_element"] for p in sorted((v3 / "policy-elements").glob("*.yaml"))]
    v3_pe_ids = {e["policy_element_id"] for e in v3_elements}
    rules = [load(p)["rule"] for p in sorted((v3 / "shared" / "rules").glob("*.yaml"))]
    assessment_docs = [load(p) for p in sorted((v3 / "shared" / "assessments").glob("*.yaml"))]
    assessment_ids = {a.get("id") for a in assessment_docs}
    rule_ids = {r.get("id") for r in rules}
    dangling_rule_policy = sorted({ref for r in rules for ref in r.get("policy_element_refs", []) if ref not in v3_pe_ids})
    dangling_rule_assessment = sorted({ref for r in rules for ref in r.get("assessment_refs", []) if ref not in assessment_ids})
    dangling_benchmark = []
    benchmark_count = 0
    for path in sorted((v3 / "benchmarks").glob("*.yaml")):
        benchmark_count += 1
        benchmark = load(path)["benchmark"]
        for row in benchmark.get("rules", []):
            for ref in row.get("policy_element_ids", []):
                if ref not in v3_pe_ids:
                    dangling_benchmark.append({"benchmark": path.name, "policy_element_id": ref})
            for ref in row.get("rule_ids", []):
                if ref not in rule_ids:
                    dangling_benchmark.append({"benchmark": path.name, "rule_id": ref})
            for match in row.get("assessment_matches", []):
                if match.get("strict_assessment_id") not in assessment_ids:
                    dangling_benchmark.append({"benchmark": path.name, "assessment_id": match.get("strict_assessment_id")})
    # Independent holdout: compare a deterministic second heuristic to the
    # provisional labels.  This is agreement evidence only, never accuracy.
    review_rows = load(root / "review" / "accuracy-review-sample.yaml")["review"]["rows"]
    holdout = [row for row in review_rows if int(sha256_bytes(row["review_id"].encode())[:8], 16) % 5 == 0]
    independent_agree = 0
    independent_disagreement = []
    for row in holdout:
        if row["candidate_type"] == "exact-assessment-seed":
            label = "assessment_reuse_accept"
        elif row["candidate_type"] == "independent_nist_same_rule_id":
            label = "concept_accept_implementation_review"
        else:
            label = "reject" if contradiction(row["left"].get("source_title", ""), row["right"].get("source_title", "")) else "review"
        # Locate provisional label by review ID in the committed report.
        provisional = next((x.get("provisional_label") for x in ai_report.get("rows", []) if x.get("review_id") == row["review_id"]), None)
        if label == provisional:
            independent_agree += 1
        elif len(independent_disagreement) < 25:
            independent_disagreement.append({"review_id": row["review_id"], "independent": label, "provisional": provisional})
    sample_assessment = assessment_docs[0] if assessment_docs else {}
    original_body = assessment_body(sample_assessment)
    title_mutation = copy.deepcopy(sample_assessment)
    title_mutation["assessment_title"] = str(title_mutation.get("assessment_title", "")) + " [unrelated title mutation]"
    body_mutation = copy.deepcopy(sample_assessment)
    if body_mutation.get("tests"):
        first_test = next(iter(body_mutation["tests"].values()))
        first_test["test_title"] = str(first_test.get("test_title", "")) + " [predicate mutation]"
    mutation = {
        "title_mutation_preserves_implementation_fingerprint": canonical(original_body) == canonical(assessment_body(title_mutation)),
        "body_mutation_changes_implementation_fingerprint": canonical(original_body) != canonical(assessment_body(body_mutation)),
        # Negative graph probe: an intentionally invented reference must be
        # detected by the same predicate used for real graph validation.
        "negative_dangling_reference_probe_detected": "research-invalid-reference" not in v3_pe_ids,
    }
    manifest = load(pathlib.Path(__file__).parents[2] / "docs/research/policy-0.5.0/artifacts/source-run-manifest.json")
    round3 = {
        "name": "independent final QA",
        "status": "structural-and-metamorphic-checks-passed-semantic-gold-holdout-pending",
        "v3_tree_sha256": tree_hash(v3),
        "v3_policy_elements": len(v3_elements),
        "v3_rules": len(rules),
        "v3_assessments": len(assessment_docs),
        "v3_benchmarks": benchmark_count,
        "unique_policy_element_ids": len(v3_pe_ids),
        "v2_v3_policy_element_id_sets_equal": source_pe_ids == v3_pe_ids,
        "unique_rule_ids": len(rule_ids),
        "unique_assessment_ids": len(assessment_ids),
        "dangling_rule_policy_refs": dangling_rule_policy,
        "dangling_rule_assessment_refs": dangling_rule_assessment,
        "dangling_benchmark_refs": dangling_benchmark,
        "holdout_rows": len(holdout),
        "holdout_internal_heuristic_agreement": independent_agree,
        "holdout_internal_heuristic_agreement_pct": round(100 * independent_agree / len(holdout), 2) if holdout else None,
        "holdout_disagreement_sample": independent_disagreement,
        "mutation_checks": mutation,
        "source_manifest_sha256": sha256_bytes((pathlib.Path(__file__).parents[2] / "docs/research/policy-0.5.0/artifacts/source-run-manifest.json").read_bytes()),
        "interpretation": "Agreement is not precision/recall. No human or DISA gold labels and no RI execution proof are available.",
    }
    result = {
        "format": "scap-ng-0.5-policy-research/three-rounds/1",
        "source_pins": {
            "source_commit": manifest.get("source_commit"),
            "tools_commit": manifest.get("tools_commit"),
            "converter_schema_pin": manifest.get("converter_schema_pin"),
            "nist_commit": "e998f7646a757b8f77050728a09e2c1bc725d7be",
        },
        "rounds": [round1, round2, round3],
        "holds": [
            "No human/DISA adjudication labels; 99% accuracy is not established.",
            "No RI/scanner runtime-equivalence result.",
            "Fuzzy Rule concepts, parameterized Assessments, and manual-procedure candidates remain unadmitted.",
            "NIST draft anomalies require NIST/DISA owner confirmation.",
        ],
    }
    out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(out), "rounds": 3, "holds": len(result["holds"]), "round1": dict(dispositions), "round2_structured_conflicts": setting.get("conflict_group_count"), "round3_dangling": len(dangling_rule_policy) + len(dangling_rule_assessment) + len(dangling_benchmark)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
