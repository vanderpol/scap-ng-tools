#!/usr/bin/env python3
"""Audit pinned SCAP 1.4 archives for converter regression witnesses.

This is an independent source reader.  It does not invoke either converter,
normalizer, RI, or a generated ledger.  It inventories the four semantics
fixed in Tools commit 93b3705 and records the complete XCCDF check hierarchy
for Rules with one OVAL and two OCIL references.  The output is deliberately
source-identity and source-hash bound so it can be joined to a conversion
ledger without treating a title or a generated status as proof.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import re
from typing import Any, Iterable
from zipfile import ZipFile
import xml.etree.ElementTree as ET

XCCDF = "http://checklists.nist.gov/xccdf/1.2"
OVAL_SYSTEM = "http://oval.mitre.org/XMLSchema/oval-definitions-5"
OCIL_SYSTEM = "http://scap.nist.gov/schema/ocil/2"


def local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def digest(raw: bytes) -> str:
    return sha256(raw).hexdigest()


def direct_text(node: ET.Element) -> str:
    return "".join(node.itertext())


def attrs(node: ET.Element) -> dict[str, str]:
    return {local(k): v for k, v in node.attrib.items()}


def semantic_features(root: ET.Element) -> dict[str, list[dict[str, Any]]]:
    """Return source nodes witnessing the four corrected semantics.

    The detector is intentionally conservative: it records source shape, not
    whether a particular converter path happened to normalize it.  XML
    indentation outside scalar operands is ignored; whitespace in scalar
    lexical operands is retained as evidence.
    """
    found: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for node, path in _walk(root):
        name = local(node.tag)
        aid = node.get("id")
        if name == "criteria" and node.get("negate") == "true":
            found["nested_criteria_negation"].append({
                "id": aid, "path": path, "operator": node.get("operator", "AND"),
            })
        operation = node.get("operation")
        datatype = node.get("datatype", "")
        if operation in {"subset_of", "superset_of"} and datatype in {
                "ipv4_address", "ipv6_address", "ipv4_address", "ipv6_address"}:
            found["typed_ip_operator"].append({
                "id": aid, "path": path, "datatype": datatype,
                "operation": operation,
            })
        if name == "local_variable" and node.get("datatype") is None:
            found["local_variable_datatype_inheritance"].append({
                "id": aid, "path": path,
                "expression_nodes": sorted({local(x.tag) for x in node}),
            })
        # Only scalar lexical operands are relevant.  Do not classify the
        # pretty-printing whitespace between XML elements as source data.
        if name in {"value", "literal_component", "pattern", "regex_capture", "string_component"}:
            text = direct_text(node)
            if text and (text != text.strip() or "\n" in text or "\t" in text or re.search(r" {2,}", text)):
                found["significant_lexical_whitespace"].append({
                    "id": aid, "path": path, "element": name,
                    "text_sha256": digest(text.encode()), "text_bytes": len(text.encode()),
                })
    return {key: sorted(value, key=lambda row: (row.get("path", ""), row.get("id") or ""))
            for key, value in sorted(found.items())}


def _walk(root: ET.Element) -> Iterable[tuple[ET.Element, str]]:
    """Yield every node once with its source-local structural path."""
    def visit(node: ET.Element, path: str):
        current = f"{path}/{local(node.tag)}"
        yield node, current
        for child in node:
            yield from visit(child, current)
    yield from visit(root, "")


def _node_features(node: ET.Element) -> set[str]:
    """Classify one node without depending on its containing document."""
    name = local(node.tag)
    out: set[str] = set()
    if name == "criteria" and node.get("negate") == "true":
        out.add("nested_criteria_negation")
    if node.get("operation") in {"subset_of", "superset_of"} and node.get("datatype") in {
            "ipv4_address", "ipv6_address"}:
        out.add("typed_ip_operator")
    if name == "local_variable" and node.get("datatype") is None:
        out.add("local_variable_datatype_inheritance")
    if name in {"value", "literal_component", "pattern", "regex_capture", "string_component"}:
        text = direct_text(node)
        if text and (text != text.strip() or "\n" in text or "\t" in text or re.search(r" {2,}", text)):
            out.add("significant_lexical_whitespace")
    return out


def oval_definition_features(root: ET.Element) -> dict[str, list[str]]:
    """Attach features to Definition IDs through their referenced source graph."""
    by_id = {n.get("id"): n for n in root.iter() if n.get("id")}

    def closure(ident: str, seen: set[str] | None = None) -> set[str]:
        seen = set() if seen is None else seen
        if not ident or ident in seen:
            return set()
        seen.add(ident)
        node = by_id.get(ident)
        if node is None:
            return set()
        out = set(_node_features(node))
        for child in node.iter():
            out.update(_node_features(child))
            for key, value in child.attrib.items():
                if key.endswith("_ref"):
                    out.update(closure(value, seen))
            if local(child.tag) == "var_ref" and child.text:
                out.update(closure(child.text.strip(), seen))
        return out

    result = {}
    for node in root.iter():
        if local(node.tag) == "definition" and node.get("id"):
            result[node.get("id")] = sorted(closure(node.get("id")))
    return result

def _check_tree(node: ET.Element, system: str, selector: str) -> tuple[dict[str, Any], list[dict[str, str]]]:
    """Serialize a complete XCCDF check/complex-check subtree."""
    node_name = local(node.tag)
    effective_system = node.get("system", system)
    effective_selector = node.get("selector", selector)
    tree = {
        "element": node_name,
        "attributes": attrs(node),
        "system": effective_system,
        "selector": effective_selector,
        "children": [],
    }
    refs: list[dict[str, str]] = []
    for child in list(node):
        child_name = local(child.tag)
        if child_name == "check-content-ref":
            ref = {
                "system": effective_system,
                "selector": effective_selector,
                "href": child.get("href", ""),
                "name": child.get("name", ""),
                "idref": child.get("idref", ""),
            }
            refs.append(ref)
            tree["children"].append({"element": child_name, "attributes": attrs(child), "reference": ref})
        elif child_name in {"complex-check", "check"}:
            child_tree, child_refs = _check_tree(child, effective_system, effective_selector)
            tree["children"].append(child_tree)
            refs.extend(child_refs)
        else:
            tree["children"].append({"element": child_name, "attributes": attrs(child)})
    return tree, refs


def check_hierarchy(root: ET.Element, source_archive_sha256: str, member: str) -> list[dict[str, Any]]:
    rows = []
    for benchmark in root.iter():
        if local(benchmark.tag) != "Benchmark":
            continue
        benchmark_id = benchmark.get("id", "")
        for rule in benchmark.iter():
            if local(rule.tag) != "Rule" or not rule.get("id"):
                continue
            checks = []
            refs = []
            for check in list(rule):
                if local(check.tag) != "check":
                    continue
                tree, nested_refs = _check_tree(check, check.get("system", ""), check.get("selector", ""))
                checks.append(tree)
                refs.extend(nested_refs)
            # A single XCCDF <check> may contain mixed OVAL and OCIL
            # references, so classify by reference QName/name before
            # inheriting the parent check's system attribute.
            oval = [ref for ref in refs if ref["name"].startswith("oval:")]
            ocil = [ref for ref in refs if ref["name"].startswith("ocil:")]
            distinct_oval = sorted({ref["name"] for ref in oval if ref["name"]})
            distinct_ocil = sorted({ref["name"] for ref in ocil if ref["name"]})
            if len(distinct_oval) == 1 and len(distinct_ocil) == 2:
                rows.append({
                    "source_archive_sha256": source_archive_sha256,
                    "source_member": member,
                    "source_benchmark_id": benchmark_id,
                    "source_rule_id": rule.get("id"),
                    "source_rule_identity_hash": digest((benchmark_id + "\0" + rule.get("id")).encode()),
                    "check_count": len(checks),
                    "checks": checks,
                    "all_check_refs": refs,
                    "source_check_ids": sorted({ref["name"] for ref in refs if ref["name"]}),
                    "source_check_shape": {
                        "oval_refs": len(oval), "ocil_refs": len(ocil),
                        "distinct_definition_ids": len(distinct_oval),
                        "distinct_ocil_ids": len(distinct_ocil),
                        "other_refs": len(refs) - len(oval) - len(ocil),
                    },
                    "classification": "multiple_check_system_alternatives",
                    "representability": "not_proven_by_current_0.4.1_adapter",
                })
    return rows

def rule_feature_rows(root: ET.Element, archive_sha256: str, member: str,
                      definition_features: dict[str, list[str]]) -> list[dict[str, Any]]:
    """Join every XCCDF Rule's OVAL refs to source feature families."""
    rows = []
    for benchmark in root.iter():
        if local(benchmark.tag) != "Benchmark":
            continue
        for rule in benchmark.iter():
            if local(rule.tag) != "Rule" or not rule.get("id"):
                continue
            refs = []
            for check in list(rule):
                if local(check.tag) != "check":
                    continue
                for child in list(check):
                    if local(child.tag) == "check-content-ref" and child.get("name", "").startswith("oval:"):
                        refs.append({"name": child.get("name", ""), "href": child.get("href", "")})
            feature_set = sorted({feature for ref in refs for feature in definition_features.get(ref["name"], [])})
            if feature_set:
                rows.append({
                    "archive": member,
                    "source_archive_sha256": archive_sha256,
                    "source_benchmark_id": benchmark.get("id", ""),
                    "source_rule_id": rule.get("id"),
                    "definition_ids": sorted({ref["name"] for ref in refs}),
                    "features": feature_set,
                    "status": "resolved",
                })
    return rows

def iter_archives(root: Path) -> Iterable[Path]:
    if root.is_file():
        yield root
    else:
        yield from sorted(root.rglob("*.zip"))


def parse_xml_members(raw: bytes, archive: Path) -> Iterable[tuple[str, ET.Element]]:
    with ZipFile(archive) as package:
        for info in sorted(package.infolist(), key=lambda i: i.filename):
            if not info.filename.lower().endswith(".xml"):
                continue
            data = package.read(info)
            try:
                yield info.filename, ET.fromstring(data)
            except ET.ParseError as error:
                # A malformed XML member is an audit hold, not something to
                # skip. The source denominator must remain complete.
                raise ValueError(f"malformed XML member {archive.name}!{info.filename}: {error}") from error


def audit(root: Path) -> dict[str, Any]:
    archives = []
    all_checks = []
    feature_rows: dict[str, list[dict[str, Any]]] = defaultdict(list)
    affected_rule_rows: list[dict[str, Any]] = []
    definition_features_by_archive: dict[tuple[str, str], dict[str, list[str]]] = {}
    for archive in iter_archives(root):
        raw_archive = archive.read_bytes()
        archive_sha = digest(raw_archive)
        archive_row = {"archive_name": archive.name, "sha256": archive_sha, "bytes": len(raw_archive), "members": []}
        definitions_seen = 0
        for member, xml in parse_xml_members(raw_archive, archive):
            feats = semantic_features(xml)
            def_feats = oval_definition_features(xml)
            if def_feats:
                definitions_seen += len(def_feats)
                definition_features_by_archive[(archive_sha, Path(member).name)] = def_feats
                definition_features_by_archive.setdefault((archive_sha, "*"), {}).update(def_feats)
                affected_rule_rows.extend(rule_feature_rows(xml, archive_sha, member, def_feats))
            archive_row["members"].append({
                "name": member, "xml_root": local(xml.tag),
                "xml_sha256": digest(ET.tostring(xml, encoding="utf-8")),
                "feature_counts": {k: len(v) for k, v in feats.items()},
                "definition_count": len(def_feats),
            })
            for feature, nodes in feats.items():
                for node in nodes:
                    feature_rows[feature].append({
                        "archive": archive.name, "archive_sha256": archive_sha,
                        "member": member, **node,
                    })
            all_checks.extend(check_hierarchy(xml, archive_sha, member))
        archive_row["definition_count"] = definitions_seen
        archives.append(archive_row)
    # Map definition features to affected Rule references without duplicating
    # entire OVAL documents in the receipt. Exact href/name linkage is retained.
    affected = []
    for row in all_checks:
        row = dict(row)
        row["feature_linkage"] = []
        for ref in row["all_check_refs"]:
            if not ref["name"].startswith("oval:"):
                continue
            member_features = definition_features_by_archive.get(
                (row["source_archive_sha256"], Path(ref["href"]).name))
            if member_features is None:
                # Datastream archives embed the OVAL component in the same
                # signed XML member while XCCDF href names the logical
                # component filename. Join by Definition ID, never by a
                # guessed first check.
                member_features = definition_features_by_archive.get(
                    (row["source_archive_sha256"], "*"), {})
            features = member_features.get(ref["name"])
            row["feature_linkage"].append({
                "definition_id": ref["name"],
                "href": ref["href"],
                "features": features or [],
                "status": "resolved" if features is not None else "unresolved_definition_member",
            })
        affected.append(row)
    feature_counts = {key: len(value) for key, value in sorted(feature_rows.items())}
    manifest = sha256()
    for archive in archives:
        manifest.update(archive["archive_name"].encode())
        manifest.update(b"\0")
        manifest.update(archive["sha256"].encode())
        manifest.update(b"\0")
        manifest.update(str(archive["bytes"]).encode())
        manifest.update(b"\n")
    return {
        "format": "scap-ng-tools/source-regression-audit/1",
        "source_root": str(root),
        "source_archive_manifest_sha256": manifest.hexdigest(),
        "archives": archives,
        "archive_count": len(archives),
        "source_check_hierarchy": {
            "target_count": len(affected),
            "records": sorted(affected, key=lambda row: (row["source_archive_sha256"], row["source_rule_id"])),
            "classification_counts": dict(Counter(row["classification"] for row in affected)),
        },
        "semantic_inventory": {
            "feature_node_counts": feature_counts,
            # Keep the committed receipt reviewable. Every affected Rule is
            # retained below; raw source-node rows are summarized by archive
            # and member, with bounded witnesses rather than embedding the
            # same OVAL nodes from both consolidated and per-package archives.
            "feature_node_archive_counts": {
                feature: dict(sorted(Counter(row["archive"] for row in rows).items()))
                for feature, rows in sorted(feature_rows.items())
            },
            "feature_node_witnesses": {
                feature: rows[:20] for feature, rows in sorted(feature_rows.items())
            },
            "affected_rule_counts": dict(Counter(feature for row in affected_rule_rows for feature in row["features"])),
            "affected_rules": sorted(affected_rule_rows, key=lambda row: (row["source_rule_id"], row["source_archive_sha256"])),
            "affected_rule_mapping": "Rule-to-Definition joins retain source IDs, hrefs and resolved feature sets; no first-check selection is performed",
        },
        "qualification": "source_inventory_only; converter parity and RI execution are not proved",
    }


def render_markdown(result: dict[str, Any]) -> str:
    rows = result["source_check_hierarchy"]["records"]
    unique_rules = sorted({row["source_rule_id"] for row in rows})
    lines = [
        "# Frozen SCAP 1.4 source regression inventory",
        "",
        "This is an independent source-shape audit. It does not invoke the converter, normalizer, RI, or generated status ledger.",
        "",
        f"- Archives: **{result['archive_count']}**",
        f"- Check-hierarchy records: **{len(rows)}** ({len(unique_rules)} unique Rule IDs; consolidated and per-package archives may duplicate source Rules)",
        f"- Semantic source nodes: `{json.dumps(result['semantic_inventory']['feature_node_counts'], sort_keys=True)}`",
        "- Runtime/conversion qualification: **not performed**",
        "",
        "## Four corrected converter semantics",
        "",
        "| Semantic | Source node count | Rules linked through OVAL Definition refs |",
        "|---|---:|---:|",
    ]
    for feature, count in sorted(result["semantic_inventory"]["feature_node_counts"].items()):
        linked = sorted({row["source_rule_id"] for row in result["semantic_inventory"]["affected_rules"] if feature in row["features"]})
        lines.append(f"| `{feature}` | {count} | {len(linked)} |")
    lines += ["", "## Complete hierarchy for one OVAL plus two OCIL alternatives", "",
              "Every row retains each parent `<check>` system/selector, every href/name, and child order in the JSON receipt. The audit does not first-select a check.", "",
              "| Benchmark | Rule | Parent checks (system/selector) | References (system/name/href) |", "|---|---|---|---|"]
    for row in rows:
        parents = "<br>".join(f"{c['system']} / `{c['selector']}`" for c in row["checks"])
        refs = "<br>".join(f"{ref['system']} / `{ref['name']}` / `{ref['href']}`" for ref in row["all_check_refs"])
        lines.append(f"| `{row['source_benchmark_id']}` | `{row['source_rule_id']}` | {parents} | {refs} |")
    lines += ["", "The duplicate archive records are retained because source archive SHA is part of the identity. A Rule-level semantic qualification still requires joining these source rows to the generated Rule/Assessment trace and then RI execution.", ""]
    return "\n".join(lines)

def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True, help="directory of signed SCAP ZIPs or one ZIP")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--markdown-output", type=Path, help="optional human-readable summary")
    args = parser.parse_args()
    result = audit(args.root)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    if args.markdown_output:
        args.markdown_output.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_output.write_text(render_markdown(result))
    print(json.dumps({
        "archives": result["archive_count"],
        "check_hierarchy_targets": result["source_check_hierarchy"]["target_count"],
        "unique_check_rules": len({row["source_rule_id"] for row in result["source_check_hierarchy"]["records"]}),
        "feature_node_counts": result["semantic_inventory"]["feature_node_counts"],
        "output": str(args.output),
    }, sort_keys=True))


if __name__ == "__main__":
    main()
