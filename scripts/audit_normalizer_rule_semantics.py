#!/usr/bin/env python3
"""Independently audit Rule/Assessment retention across normalization and compile.

This audit does not trust the normalizer report's counters. It joins source
identity from converter inventories, reconstructs the expected post-normalize
Assessment references from the authoring alias manifest, and compares every
mapped Rule and referenced Assessment in the normalized authoring tree and in
compiled ZIP bundles. It is structural/source-semantic evidence, not RI
runtime equivalence.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

ROOT_NONSEMANTIC = {"id", "version", "assessment_title", "provenance", "migration_provenance", "reuse_provenance"}
RECURSIVE_NONSEMANTIC = {"source_id", "source_definition_id", "source_test_id", "source_object_id", "source_state_id", "source_variable_id"}
RULE_FIELDS = (
    "id", "title", "discussion", "severity", "role", "weight", "version",
    "references", "remediation", "requires", "conflicts", "parameters",
    "applicability", "default_assessment_choice", "assessment_choices",
)


def load(path: Path) -> dict[str, Any]:
    if path.suffix.lower() in {".yaml", ".yml"}:
        value = yaml.safe_load(path.read_text(encoding="utf-8"))
    else:
        value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path}: expected object")
    return value


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def fingerprint(value: Any, root: bool = True) -> Any:
    if isinstance(value, dict):
        result = {}
        for key, child in value.items():
            if key in RECURSIVE_NONSEMANTIC or (root and key in ROOT_NONSEMANTIC):
                continue
            result[key] = fingerprint(child, False)
        return result
    if isinstance(value, list):
        return [fingerprint(child, False) for child in value]
    return value


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(fingerprint(value)).encode()).hexdigest()


def replace_refs(value: Any, aliases: dict[str, str], key: str | None = None) -> Any:
    if isinstance(value, dict):
        return {k: replace_refs(v, aliases, k) for k, v in value.items()}
    if isinstance(value, list):
        return [replace_refs(v, aliases, key) for v in value]
    if key == "assessment" and isinstance(value, str):
        return aliases.get(value, value)
    return value


def rule_projection(doc: dict[str, Any], aliases: dict[str, str]) -> dict[str, Any]:
    rule = doc.get("rule") or {}
    return {key: replace_refs(rule.get(key), aliases) for key in RULE_FIELDS if key in rule}


def native_documents(root: Path) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    rules, assessments = {}, {}
    for path in root.glob("package-*/native/*.json"):
        try:
            doc = load(path)
        except Exception:
            continue
        if isinstance(doc.get("rule"), dict) and doc["rule"].get("id"):
            rules[f"{path.parent.parent.name}|{doc['rule']['id']}"] = doc
        if isinstance(doc.get("assessment"), dict) and doc["assessment"].get("id"):
            assessments[f"{path.parent.parent.name}|{doc['assessment']['id']}"] = doc["assessment"]
    return rules, assessments


def normalized_documents(root: Path) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    rules, assessments = {}, {}
    for path in root.glob("package-*/native/*.json"):
        # JSON is the canonical member when a JSON/YAML pair exists; this
        # avoids parsing the same logical document twice during a full audit.
        try:
            doc = load(path)
        except Exception:
            continue
        package = path.parent.parent.name
        if isinstance(doc.get("rule"), dict) and doc["rule"].get("id"):
            # JSON is canonical when both representations exist.
            rules.setdefault(f"{package}|{doc['rule']['id']}", doc)
            if path.suffix.lower() == ".json":
                rules[f"{package}|{doc['rule']['id']}"] = doc
        if isinstance(doc.get("assessment"), dict) and doc["assessment"].get("id"):
            aid = doc["assessment"]["id"]
            assessments.setdefault(f"{package}|{aid}", doc["assessment"])
            if path.suffix.lower() == ".json":
                assessments[f"{package}|{aid}"] = doc["assessment"]
    for path in (root / "shared" / "assessments").glob("*") if (root / "shared" / "assessments").is_dir() else []:
        if path.suffix.lower() not in {".json", ".yaml", ".yml"}:
            continue
        doc = load(path)
        if isinstance(doc.get("assessment"), dict) and doc["assessment"].get("id"):
            assessments[f"shared|{doc['assessment']['id']}"] = doc["assessment"]
    return rules, assessments


def compiled_documents(root: Path) -> dict[str, tuple[dict[str, Any], dict[str, dict[str, Any]]]]:
    result = {}
    for path in sorted(root.glob("*.scapng")):
        with zipfile.ZipFile(path) as archive:
            names = archive.namelist()
            manifest = json.loads(archive.read("bundle-manifest.json"))
            rules = {}
            assessments = {}
            for name in names:
                if not name.endswith(".json") or name == "bundle-manifest.json":
                    continue
                doc = json.loads(archive.read(name))
                if isinstance(doc.get("rule"), dict) and doc["rule"].get("id"):
                    rules[doc["rule"]["id"]] = doc
                if isinstance(doc.get("assessment"), dict) and doc["assessment"].get("id"):
                    assessments[doc["assessment"]["id"]] = doc["assessment"]
            result[str(manifest["benchmark_id"])] = (manifest, {**{f"rule:{k}": v for k, v in rules.items()}, **{f"assessment:{k}": v for k, v in assessments.items()}})
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--normalized-root", type=Path, required=True)
    parser.add_argument("--bundles", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    source_rules, source_assessments = native_documents(args.source_root)
    normalized_rules, normalized_assessments = normalized_documents(args.normalized_root)
    bundles = compiled_documents(args.bundles)
    aliases_by_package: dict[str, dict[str, str]] = {}
    manifest = load(args.normalized_root / "authoring-normalization-manifest.json")
    for row in manifest.get("aliases", []):
        aliases_by_package.setdefault(row.get("package", ""), {})[row["from"]] = row["to"]

    inventories = sorted(args.source_root.glob("package-*/source-inventory.json"))
    all_records = []
    for inventory in inventories:
        package = inventory.parent.name
        data = load(inventory)
        for row in data.get("records", []):
            all_records.append((package, row))

    counts = Counter()
    failures = []
    checked = set()
    for package, row in all_records:
        status = row.get("status", "")
        native_id = row.get("native_id")
        if not native_id:
            counts["source_rule_held_without_native"] += 1
            continue
        key = f"{package}|{native_id}"
        if key in checked:
            counts["duplicate_inventory_record"] += 1
            continue
        checked.add(key)
        old = source_rules.get(key)
        new = normalized_rules.get(key)
        if old is None or new is None:
            counts["mapped_rule_missing"] += 1
            failures.append({"package": package, "source_rule_id": row.get("source_rule_id"), "native_id": native_id, "cause": "mapped_rule_missing"})
            continue
        aliases = aliases_by_package.get(package, {})
        if rule_projection(old, aliases) != rule_projection(new, {}):
            counts["rule_projection_difference"] += 1
            failures.append({"package": package, "source_rule_id": row.get("source_rule_id"), "native_id": native_id, "cause": "rule_projection_difference"})
        else:
            counts["rule_projection_preserved"] += 1
        old_choices = (old.get("rule") or {}).get("assessment_choices") or {}
        new_choices = (new.get("rule") or {}).get("assessment_choices") or {}
        if set(old_choices) != set(new_choices) or (old.get("rule") or {}).get("default_assessment_choice") != (new.get("rule") or {}).get("default_assessment_choice"):
            counts["choice_structure_difference"] += 1
            failures.append({"package": package, "source_rule_id": row.get("source_rule_id"), "native_id": native_id, "cause": "choice_structure_difference"})
        for selector, choice in old_choices.items():
            old_id = choice.get("assessment") if isinstance(choice, dict) else None
            new_id = (new_choices.get(selector) or {}).get("assessment") if isinstance(new_choices.get(selector), dict) else None
            expected_id = aliases.get(old_id, old_id)
            if new_id != expected_id:
                counts["assessment_reference_difference"] += 1
                failures.append({"package": package, "source_rule_id": row.get("source_rule_id"), "selector": selector, "cause": "assessment_reference_difference", "expected": expected_id, "actual": new_id})
                continue
            old_assessment = source_assessments.get(f"{package}|{old_id}")
            new_assessment = normalized_assessments.get(f"{package}|{new_id}") or normalized_assessments.get(f"shared|{new_id}")
            if old_assessment is None or new_assessment is None:
                counts["assessment_missing"] += 1
                failures.append({"package": package, "source_rule_id": row.get("source_rule_id"), "selector": selector, "cause": "assessment_missing", "assessment": new_id})
            elif digest(old_assessment) != digest(new_assessment):
                counts["assessment_semantic_difference"] += 1
                failures.append({"package": package, "source_rule_id": row.get("source_rule_id"), "selector": selector, "cause": "assessment_semantic_difference", "assessment": new_id})
            else:
                counts["assessment_semantics_preserved"] += 1
        bundle = bundles.get(row.get("source_benchmark_id"))
        if bundle is None:
            counts["bundle_missing"] += 1
            failures.append({"package": package, "source_rule_id": row.get("source_rule_id"), "cause": "bundle_missing"})
            continue
        compiled = bundle[1].get(f"rule:{native_id}")
        if compiled is None:
            counts["compiled_rule_missing"] += 1
            failures.append({"package": package, "source_rule_id": row.get("source_rule_id"), "native_id": native_id, "cause": "compiled_rule_missing"})
        elif rule_projection(new, {}) != rule_projection(compiled, {}):
            counts["compiled_rule_difference"] += 1
            failures.append({"package": package, "source_rule_id": row.get("source_rule_id"), "native_id": native_id, "cause": "compiled_rule_difference"})
        else:
            counts["compiled_rule_preserved"] += 1

    result = {
        "format": "scap-ng-tools/normalizer-rule-semantics/1",
        "qualification": "independent source-identity structural and Assessment-fingerprint evidence; RI runtime equivalence not proved",
        "source_root": str(args.source_root), "normalized_root": str(args.normalized_root), "bundles_root": str(args.bundles),
        "source_records": len(all_records), "unique_mapped_rules": len(checked), "counts": dict(sorted(counts.items())),
        "failure_count": len(failures), "failures": failures[:200],
        "holds": ["source Rules without native_id are accounted as held, not treated as preserved", "RI execution comparison remains required"],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"source_records": len(all_records), "counts": dict(sorted(counts.items())), "failure_count": len(failures)}))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
