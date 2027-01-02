#!/usr/bin/env python3
"""Fail-closed checks for the research-only NTUSER design contract."""
from __future__ import annotations

import argparse
import json
import pathlib
import sys

import yaml


VALID_SOURCE_BEHAVIORS = {
    "matching_only": "matching_only",
    "every_ntuser": "every_ntuser",
    "omitted_legacy": "matching_only",
}


def mapping_error(mapping: dict) -> str | None:
    source = mapping.get("source_behavior")
    emitted = mapping.get("emitted_selection")
    if source not in VALID_SOURCE_BEHAVIORS:
        return "source population behavior is ambiguous or unsupported"
    if emitted not in {"matching_only", "every_ntuser"}:
        return "emitted selection is missing or unsupported"
    expected = VALID_SOURCE_BEHAVIORS[source]
    if emitted != expected:
        return f"mapping changes {source} semantics to {emitted}; expected {expected}"
    return None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=pathlib.Path, default=pathlib.Path(__file__).parents[1])
    args = parser.parse_args()
    root = args.root
    coordination = yaml.safe_load((root / "ntuser-qualification-coordination.yaml").read_text())
    schema = yaml.safe_load((root / "schema-fragments/proposed-schema.yaml").read_text())
    errors: list[str] = []

    direction = coordination["owner_approved_direction"]
    if direction["native_0_5_default"] != "every_ntuser":
        errors.append("native default is not every_ntuser")
    if direction["explicit_override"] != "matching_only":
        errors.append("explicit override is not matching_only")
    if direction["oval_conversion"]["omitted_legacy_item_creation_emits"] != "matching_only":
        errors.append("omitted legacy OVAL item creation does not emit matching_only")
    if direction["oval_conversion"]["source_unspecified"] != "reject_or_conversion_hold":
        errors.append("ambiguous source behavior is not fail-closed")

    fragment = schema["fragments"]["ntuser_assessment"]
    selection = fragment["properties"]["selection"]
    if selection.get("default") != "every_ntuser":
        errors.append("schema selection default is not every_ntuser")
    if set(selection.get("enum", [])) != {"every_ntuser", "matching_only"}:
        errors.append("schema selection enum is incomplete")
    if "selection" in fragment.get("required", []):
        errors.append("native selection must remain optional to express the default")

    # Valid mappings prove the compatibility contract, including omitted legacy OVAL.
    valid = [
        {"source_behavior": "matching_only", "emitted_selection": "matching_only"},
        {"source_behavior": "every_ntuser", "emitted_selection": "every_ntuser"},
        {"source_behavior": "omitted_legacy", "emitted_selection": "matching_only"},
    ]
    for mapping in valid:
        if mapping_error(mapping):
            errors.append(f"valid mapping rejected: {mapping}")

    # Every listed negative mapping must be rejected, and omission of the emitted
    # selection is independently rejected rather than guessed.
    negatives = coordination["negative_validation"]["cases_rejected"] + [
        {"source_behavior": "matching_only"},
        {"source_behavior": "source_unspecified", "emitted_selection": "every_ntuser"},
    ]
    for mapping in negatives:
        if mapping_error(mapping) is None:
            errors.append(f"ambiguous compatibility mapping accepted: {mapping}")

    result = {
        "status": "PASS" if not errors else "FAIL",
        "native_default": direction["native_0_5_default"],
        "omitted_legacy_oval_selection": direction["oval_conversion"]["omitted_legacy_item_creation_emits"],
        "valid_mappings_checked": len(valid),
        "negative_mappings_checked": len(negatives),
        "authoring_result_separated": "result_owns" in coordination["result_separation"],
        "decisive_outcome_rule_documented": "decisive_outcome_rule" in coordination["result_separation"],
        "errors": errors,
        "interpretation": "Research design validation only; no production schema or runtime qualification.",
    }
    print(json.dumps(result, indent=2))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
