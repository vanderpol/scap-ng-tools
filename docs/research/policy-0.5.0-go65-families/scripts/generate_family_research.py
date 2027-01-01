#!/usr/bin/env python3
"""Generate source-complete, research-only 0.5.0 family normalization YAML."""
from __future__ import annotations
import argparse, hashlib, json, re, zipfile
from collections import Counter, defaultdict
from pathlib import Path
import xml.etree.ElementTree as ET
import yaml

FAMILY_PATTERNS = {
    "sql-server": ["SQL_Server_2016_Database", "SQL_Server_2016_Instance", "SQL_Server_2022_Database", "SQL_Server_2022_Instance"],
    "windows-server": ["Windows_2012_and_2012_R2_DC", "Windows_2012_and_2012_R2_MS", "Windows_Server_2016_", "Windows_Server_2019_", "Windows_Server_2022_", "Windows_Server_2025_", "Windows_Server_DNS_"],
    "linux": ["Amazon_Linux_2023", "CAN_Ubuntu_18", "CAN_Ubuntu_22", "CAN_Ubuntu_24", "Canonical_Ubuntu_20", "Oracle_Linux_7", "Oracle_Linux_8", "Oracle_Linux_9", "RHEL_7_", "RHEL_8_", "RHEL_9_", "RHEL_10_", "SLES_12_", "SLES_15_", "TOSS_4_"],
}
FAMILY_LABELS = {"sql-server": "SQL Server", "windows-server": "Windows Server", "linux": "Linux"}
EXCLUSIONS = {
    "sql-server": [],
    "windows-server": [
        {"benchmark_id": "xccdf_navy.navwar.niwcatlantic.scc_benchmark_Active_Directory_Domain", "reason": "independent Active Directory Domain family"},
        {"benchmark_id": "xccdf_navy.navwar.niwcatlantic.scc_benchmark_Active_Directory_Forest", "reason": "independent Active Directory Forest family"},
        {"benchmark_id": "xccdf_mil.disa.stig_benchmark_Windows_Firewall_with_Advanced_Security", "reason": "role/product-specific firewall Benchmark"},
        {"benchmark_id": "xccdf_navy.navwar.niwcatlantic.scc_benchmark_Apache_Server_2-4_Windows_Server_STIG", "reason": "application Benchmark"},
        {"benchmark_id": "xccdf_navy.navwar.niwcatlantic.scc_benchmark_IIS_10-0_Server_STIG", "reason": "application Benchmark"},
        {"benchmark_id": "xccdf_navy.navwar.niwcatlantic.scc_benchmark_IIS_10-0_Site_STIG", "reason": "application Benchmark"},
        {"benchmark_id": "xccdf_navy.navwar.niwcatlantic.scc_benchmark_MS_Exchange_2019_Edge_Server_STIG", "reason": "application Benchmark"},
        {"benchmark_id": "xccdf_navy.navwar.niwcatlantic.scc_benchmark_MS_Exchange_2019_Mailbox_Server_STIG", "reason": "application Benchmark"}
    ],
    "linux": [
        {"benchmark_id": "xccdf_mil.disa.stig_benchmark_Solaris_11_SPARC_STIG", "reason": "separate UNIX/Solaris family"},
        {"benchmark_id": "xccdf_mil.disa.stig_benchmark_Solaris_11_X86_STIG", "reason": "separate UNIX/Solaris family"},
        {"benchmark_id": "xccdf_mil.disa.stig_benchmark_MOZ_Firefox_STIG_Linux", "reason": "application Benchmark"},
        {"benchmark_id": "xccdf_navy.navwar.niwcatlantic.scc_benchmark_Apache_Server_2-4_UNIX_Server_STIG", "reason": "application Benchmark"}
    ]
}

def local(tag: str) -> str: return tag.rsplit("}", 1)[-1]
def text(node) -> str: return "" if node is None else "".join(node.itertext()).strip()
def normalize_title(value: str) -> str:
    value = value.lower()
    value = re.sub(r"\\b(?:rhel|ol|ubuntu|amazon linux|windows server|windows 2012/2012 r2|toss|suse|the red hat enterprise linux operating system|the oracle linux operating system)\\b", "<platform>", value)
    value = re.sub(r"\\b(?:20(?:12|16|19|22|25)|[4789]\\.04|[4789])\\b", "<version>", value)
    value = re.sub(r"\\s+", " ", value).strip(" .")
    return value

def archive_sha(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""): h.update(block)
    return h.hexdigest()

def parse_archive(path: Path):
    with zipfile.ZipFile(path) as archive:
        names = [n for n in archive.namelist() if n.lower().endswith(".xml") and ("xccdf" in n.lower() or "benchmark" in n.lower())]
        for name in names:
            try: root = ET.fromstring(archive.read(name))
            except ET.ParseError: continue
            rules = []
            for item in root.findall(".//{*}Rule"):
                rid = item.get("id")
                if not rid: continue
                idents = [{"system": ident.get("system"), "value": text(ident)} for ident in item.findall("./{*}ident")]
                checks = []
                for check in item.findall("./{*}check"):
                    checks.append({"system": check.get("system"), "content_refs": [ref.get("name") for ref in check.findall("./{*}check-content-ref")]})
                rules.append({"id": rid, "title": text(item.find("./{*}title")), "severity": item.get("severity"), "idents": idents, "checks": checks})
            if rules:
                return {"source_xml": name, "benchmark_id": root.get("id"), "benchmark_title": text(root.find("./{*}title")), "version": root.get("version"), "rules": rules}
    raise ValueError(f"no XCCDF Benchmark XML in {path}")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ledger", type=Path, required=True)
    ap.add_argument("--source-dir", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--converter-commit", required=True)
    args = ap.parse_args()
    rows = [json.loads(line) for line in args.ledger.read_text().splitlines() if line.strip()]
    by_archive = defaultdict(list)
    for row in rows: by_archive[row["source_archive"]].append(row)
    archives = {path.name: path for path in args.source_dir.glob("*.zip")}
    parsed = {name: parse_archive(archives[name]) for name in by_archive}
    selected = {}
    for family, patterns in FAMILY_PATTERNS.items():
        selected[family] = sorted(name for name in by_archive if any(pattern in name for pattern in patterns))
        if not selected[family]: raise ValueError(f"no archives selected for {family}")

    args.out.mkdir(parents=True, exist_ok=True)
    metrics = {"format": "scap-ng.policy-normalization-metrics/0.5.0-research", "converter_commit": args.converter_commit, "schema_commit": "c97a477d4f12214e1f0bc290ed6a5573edde4913", "families": {}}
    for family, names in selected.items():
        family_rows = [row for name in names for row in by_archive[name]]
        by_id = {row["source_rule_id"]: row for row in family_rows}
        source_rules = {rule["id"]: rule for name in names for rule in parsed[name]["rules"]}
        exact_groups = defaultdict(list)
        parameter_groups = defaultdict(list)
        for row in family_rows:
            title = source_rules.get(row["source_rule_id"], {}).get("title", "")
            exact_groups[normalize_title(title)].append(row)
            parameter_groups[re.sub(r"\\d+", "<number>", normalize_title(title))].append(row)
        cross_groups = {key: members for key, members in exact_groups.items() if len({m["source_archive"] for m in members}) > 1}
        parameter_cross_groups = {key: members for key, members in parameter_groups.items() if len({m["source_archive"] for m in members}) > 1 and key not in cross_groups}
        group_id = lambda basis: "PR-CAND-" + hashlib.sha1((family + "|" + basis).encode()).hexdigest()[:12].upper()
        candidate_by_rule = {}
        candidates = []
        for basis, members in sorted({**cross_groups, **parameter_cross_groups}.items()):
            is_parameter = basis in parameter_cross_groups
            gid = group_id(basis)
            statuses = {m["go_conversion_status"] for m in members}
            test_sets = {tuple(sorted(m["oval_test_types"])) for m in members}
            if is_parameter: classification = "shared_requirement_different_parameters_candidate"
            elif len(test_sets) == 1: classification = "shared_requirement_same_implementation_candidate"
            else: classification = "shared_requirement_different_technical_implementation_candidate"
            candidates.append({"id": gid, "basis": "number-normalized title" if is_parameter else "exact normalized title", "classification": classification, "review_status": "pending_expert_adjudication", "source_rule_ids": [m["source_rule_id"] for m in members], "benchmark_count": len({m["source_benchmark_id"] for m in members}), "candidate_note": "Mechanical screening only; title and test-type agreement do not establish semantic equivalence."})
            for member in members: candidate_by_rule[member["source_rule_id"]] = (gid, classification)
        benchmark_docs = []
        for name in names:
            doc = parsed[name]
            members = []
            for row in by_archive[name]:
                source = source_rules.get(row["source_rule_id"], {})
                if row["source_rule_id"] not in source_rules: raise ValueError(f"missing source Rule {row['source_rule_id']}")
                if row["source_rule_id"] in candidate_by_rule:
                    cid, classification = candidate_by_rule[row["source_rule_id"]]
                elif row["go_conversion_status"] == "held":
                    cid, classification = None, "manual_or_automation_held"
                elif not row["oval_test_types"]:
                    cid, classification = None, "manual_or_source_only_signal"
                else:
                    cid, classification = None, "version_or_platform_specific_pending_review"
                members.append({
                    "source_rule_id": row["source_rule_id"], "title": source.get("title", ""), "severity": source.get("severity"), "identifiers": source.get("idents", []), "source_checks": source.get("checks", []),
                    "source_check_ids": row["source_check_ids"], "source_definition_ids": row["source_definition_ids"], "source_test_ids": row["source_test_ids"], "oval_test_types": row["oval_test_types"], "oval_expression_types": row["oval_expression_types"],
                    "go_conversion_status": row["go_conversion_status"], "generated_rule_present": row["generated_rule_present"], "generated_assessment_present": row["generated_assessment_present"], "schema_validation": row["schema_validation"], "generated_rule_id": row["generated_rule_id"], "generated_assessment_id": row["generated_assessment_id"], "go_hold_class": row["go_hold_class"] or None, "precise_blocker": row["precise_blocker"] or None,
                    "historical_712_fallback": row["historical_712_fallback"], "normalization_screen": {"candidate_policy_requirement_id": cid, "classification": classification, "review_status": "pending_expert_adjudication" if cid else "not_a_mechanical_consolidation_candidate"}
                })
            benchmark_docs.append({"benchmark_id": doc["benchmark_id"], "benchmark_title": doc["benchmark_title"], "publication_version": doc["version"], "source_archive": name, "source_archive_sha256": archive_sha(archives[name]), "source_xml": doc["source_xml"], "source_rule_count": len(members), "rule_membership": members})
        source_count = len(family_rows); maintained = source_count - sum(len(c["source_rule_ids"]) - 1 for c in candidates)
        hold_count = sum(row["go_conversion_status"] == "held" for row in family_rows)
        family_metrics = {"source_benchmarks": len(names), "source_rules": source_count, "generated_rule_assessment_pairs": source_count - hold_count, "explicit_holds": hold_count, "mechanical_candidate_groups": len(candidates), "mechanical_candidate_rows": sum(len(c["source_rule_ids"]) for c in candidates), "candidate_maintained_requirements": maintained, "mechanical_reuse_rate": round((source_count-maintained)/source_count, 6), "potential_maintenance_reduction_rows": source_count-maintained, "unresolved_adjudication_groups": len(candidates), "interpretation": "Screening metrics only; no count is approved semantic equivalence or measured labor savings."}
        examples = []
        for candidate in candidates[:8]:
            title = source_rules[candidate["source_rule_ids"][0]]["title"]
            examples.append({"policy_requirement_id": candidate["id"], "proposed_statement": title, "candidate_classification": candidate["classification"], "source_rule_ids": list(candidate["source_rule_ids"]), "parameter_ownership": "Policy Requirement binding remains explicit per Rule" if "parameters" in candidate["classification"] else "none inferred", "implementation_ownership": "Rule selects platform/version Assessment; no automatic reuse", "review_status": "pending_expert_adjudication"})
        doc = {"format": "scap-ng.policy-family/0.5.0-research", "status": "proposed_not_normative", "family": family, "family_title": FAMILY_LABELS[family], "provenance": {"converter_commit": args.converter_commit, "schema_commit": "c97a477d4f12214e1f0bc290ed6a5573edde4913", "source_directory": "scap-content-library-q4/Current", "source_scope": "Selected full-corpus family archives; every source Rule in these Benchmarks is retained below.", "qualification": "Mechanical title/type screening pending independent expert adjudication; generated presence and schema validation do not prove equivalence or runtime qualification."}, "metrics": family_metrics, "policy_requirement_candidates": examples, "mechanical_candidates": candidates, "benchmarks": benchmark_docs, "excluded_related_benchmarks": EXCLUSIONS[family]}
        (args.out / f"{family}.yaml").write_text(yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=140), encoding="utf-8")
        metrics["families"][family] = family_metrics
    (args.out.parent / "metrics.yaml").write_text(yaml.safe_dump(metrics, sort_keys=False, allow_unicode=True, width=140), encoding="utf-8")

if __name__ == "__main__": main()
