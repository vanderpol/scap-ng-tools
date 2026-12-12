#!/usr/bin/env python3
"""Compare two schema-first conversion output trees by source Rule identity.

The converter emits deterministic JSON/YAML pairs, but filesystem diffs alone
cannot say which source Rule changed. This audit joins native Rule and
Assessment paths through each run's source-inventory records, retains exact
before/after hashes for every changed document, and reports status/reason
transitions separately. It does not infer qualification from a changed count.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import gzip
import json
from pathlib import Path
from typing import Any


def digest(path: Path) -> str:
    return sha256(path.read_bytes()).hexdigest()


def files(root: Path) -> dict[str, Path]:
    return {
        str(path.relative_to(root)): path
        for path in root.rglob("*")
        if path.is_file() and "/native/" in str(path.relative_to(root))
        and path.suffix in {".json", ".yaml"}
    }


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text())


def row_key(package: str, row: dict[str, Any]) -> str:
    # Rule IDs are not globally unique: Mozilla Linux and Windows, for
    # example, share several XCCDF IDs. Keep the package and benchmark in
    # the identity so the audit cannot silently overwrite one source Rule.
    return "\x00".join((package, row.get("source_benchmark_id", ""), row["source_rule_id"]))


def package_rows(root: Path) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]], dict[str, str]]:
    rows: dict[str, dict[str, Any]] = {}
    owners: dict[str, dict[str, Any]] = {}
    source_hashes: dict[str, str] = {}
    for inventory in sorted(root.glob("package-*/source-inventory.json")):
        package = inventory.parent.name
        data = load_json(inventory)
        run_result = root / "run.json"
        if run_result.is_file():
            receipt = load_json(run_result)
            results = receipt.get("results", [])
            index = int(package.split("-")[-1]) - 1
            if 0 <= index < len(results):
                source_hashes[package] = results[index].get("source_sha256", "")
        for row in data.get("records", []):
            identity = row_key(package, row)
            record = dict(row)
            record["package"] = package
            record["_row_key"] = identity
            record["source_archive_sha256"] = source_hashes.get(package, "")
            rows[identity] = record
            for native_id in (row.get("native_id"),):
                if native_id:
                    owners[f"{package}/native/{native_id}.json"] = record
                    owners[f"{package}/native/{native_id}.yaml"] = record
            if row.get("assessment_id"):
                aid = row["assessment_id"]
                owners[f"{package}/native/{aid}.json"] = record
                owners[f"{package}/native/{aid}.yaml"] = record
    # Rule documents may expose more than one Assessment choice. Associate
    # every referenced Assessment with the owning source Rule.
    for rel, path in files(root).items():
        if not rel.endswith(".json") or "/rule-" not in rel:
            continue
        try:
            document = load_json(path).get("rule", {})
            choices = document.get("assessment_choices", {})
        except (OSError, ValueError):
            continue
        owner = owners.get(rel)
        if not owner:
            continue
        package = rel.split("/", 1)[0]
        for choice in choices.values():
            aid = choice.get("assessment") if isinstance(choice, dict) else None
            if aid:
                owners[f"{package}/native/{aid}.json"] = owner
                owners[f"{package}/native/{aid}.yaml"] = owner
    return rows, owners, source_hashes


def compare(before: Path, after: Path, *, converter_commit: str = "") -> dict[str, Any]:
    before_rows, before_owners, before_sources = package_rows(before)
    after_rows, after_owners, after_sources = package_rows(after)
    before_files, after_files = files(before), files(after)
    changes = []
    for rel in sorted(set(before_files) | set(after_files)):
        old, new = before_files.get(rel), after_files.get(rel)
        old_hash = digest(old) if old else None
        new_hash = digest(new) if new else None
        if old_hash == new_hash:
            continue
        owner = after_owners.get(rel) or before_owners.get(rel)
        row = {
            "path": rel,
            "change": "added" if old is None else "removed" if new is None else "modified",
            "before_sha256": old_hash,
            "after_sha256": new_hash,
            "source_rule_id": owner.get("source_rule_id") if owner else None,
            "source_benchmark_id": owner.get("source_benchmark_id") if owner else None,
            "source_rule_ast_sha256": owner.get("source_rule_ast_sha256") if owner else None,
        }
        changes.append(row)
    by_rule: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in changes:
        owner = after_owners.get(row["path"]) or before_owners.get(row["path"])
        key = row_key(owner["package"], owner) if owner else "<unattributed>"
        by_rule[key].append(row)
    transitions = []
    for identity in sorted(set(before_rows) | set(after_rows)):
        old, new = before_rows.get(identity), after_rows.get(identity)
        if old is None or new is None or old.get("status") != new.get("status") or old.get("reason") != new.get("reason") or identity in by_rule:
            transitions.append({
                "source_rule_id": (new or old).get("source_rule_id"),
                "source_benchmark_id": (new or old).get("source_benchmark_id"),
                "package": (new or old).get("package"),
                "source_identity": identity,
                "source_archive_sha256": (new or old).get("source_archive_sha256", ""),
                "status_before": old.get("status") if old else None,
                "status_after": new.get("status") if new else None,
                "reason_before": old.get("reason") if old else None,
                "reason_after": new.get("reason") if new else None,
                "native_id_before": old.get("native_id") if old else None,
                "native_id_after": new.get("native_id") if new else None,
                "assessment_id_before": old.get("assessment_id") if old else None,
                "assessment_id_after": new.get("assessment_id") if new else None,
                "document_changes": by_rule.get(identity, []),
            })
    return {
        "format": "scap-ng-tools/conversion-run-diff/1",
        "before_root": str(before),
        "after_root": str(after),
        "converter_commit": converter_commit,
        "before_run_sha256": digest(before / "run.json"),
        "after_run_sha256": digest(after / "run.json"),
        "before_source_archive_sha256": dict(sorted(before_sources.items())),
        "after_source_archive_sha256": dict(sorted(after_sources.items())),
        "document_summary": dict(Counter(row["change"] for row in changes)),
        "changed_document_count": len(changes),
        "changed_rule_count": len([x for x in transitions if x["document_changes"]]),
        "status_transition_counts": dict(Counter(
            f"{x['status_before']}->{x['status_after']}" for x in transitions
            if x["status_before"] != x["status_after"])),
        "rules": transitions,
        "qualification": "diff_evidence_only; conversion and runtime equivalence are not proved",
    }


def render_markdown(result: dict[str, Any]) -> str:
    lines = ["# Schema-first full-corpus conversion diff", "",
             "This is a source-identity-bound document diff. It is not a qualification result.", "",
             f"- Before run: `{result['before_run_sha256']}`",
             f"- After run: `{result['after_run_sha256']}`",
             f"- Changed documents: **{result['changed_document_count']}**",
             f"- Rules with document changes: **{result['changed_rule_count']}**",
             f"- Document changes: `{result['document_summary']}`",
             f"- Status transitions: `{result['status_transition_counts']}`", "",
             "| Source Rule | Before status | After status | Documents changed | Reason after |", "|---|---|---|---:|---|"]
    for row in result["rules"]:
        if not row["document_changes"] and row["status_before"] == row["status_after"]:
            continue
        reason = (row["reason_after"] or "").replace("|", "\\|").replace("\n", " ")
        identity = f"{row['package']} / {row['source_benchmark_id']} / {row['source_rule_id']}"
        lines.append(f"| `{identity}` | `{row['status_before']}` | `{row['status_after']}` | {len(row['document_changes'])} | {reason} |")
    lines += ["", "The JSON receipt retains every changed Rule/Assessment path and exact before/after SHA-256. A changed document is not evidence of semantic equivalence.", ""]
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", type=Path, required=True)
    parser.add_argument("--after", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--markdown-output", type=Path)
    parser.add_argument("--converter-commit", default="")
    parser.add_argument("--gzip", action="store_true")
    args = parser.parse_args()
    result = compare(args.before, args.after, converter_commit=args.converter_commit)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n"
    if args.gzip:
        with gzip.open(args.output, "wb", compresslevel=9) as stream:
            stream.write(raw.encode())
    else:
        args.output.write_text(raw)
    if args.markdown_output:
        args.markdown_output.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_output.write_text(render_markdown(result))
    print(json.dumps({"changed_documents": result["changed_document_count"], "changed_rules": result["changed_rule_count"], "output": str(args.output)}, sort_keys=True))


if __name__ == "__main__":
    main()
