#!/usr/bin/env python3
"""Apply an explicit, source-backed correction overlay to a SCAP source ZIP.

The converter itself remains lossless: it must preserve authored OVAL regular
expressions.  This utility creates a new, unsigned draft source archive only
when an owner-reviewed correction manifest names the exact source archive,
object ID, old lexical value, and replacement.  The original archive is never
modified.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import zipfile


class CorrectionError(ValueError):
    """The source or correction manifest did not match exactly."""


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def load_manifest(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise CorrectionError(f"invalid correction manifest: {path}: {error}") from error
    if not isinstance(value, dict) or value.get("format") != "scap-ng-tools-source-correction-overlay/1":
        raise CorrectionError("unsupported correction manifest format")
    corrections = value.get("corrections")
    if not isinstance(corrections, list) or not corrections:
        raise CorrectionError("correction manifest must contain a nonempty corrections list")
    return value


def _region_for_object(raw: bytes, object_id: str) -> tuple[int, int]:
    marker = f'id="{object_id}"'.encode("utf-8")
    start = raw.find(marker)
    if start < 0:
        raise CorrectionError(f"source object ID not found: {object_id}")
    # The source XML has bounded registry_object elements.  Restrict each
    # replacement to the named object so identical text in guidance/check
    # content cannot be changed accidentally.
    start = raw.rfind(b"<", 0, start)
    # OVAL source commonly uses a default namespace for the object element,
    # while other documents use a prefix (for example ``win-def``).  Match
    # the local name without rewriting or reparsing the source XML, so the
    # overlay remains byte-preserving outside the exact replacement.
    closing = re.compile(rb"</(?:[A-Za-z_][A-Za-z0-9_.-]*:)?registry_object\s*>")
    match = closing.search(raw, start)
    if match is None:
        raise CorrectionError(f"source object closing element not found: {object_id}")
    return start, match.end()


def apply_corrections(source: Path, manifest_path: Path, output: Path) -> dict:
    if output.exists():
        raise CorrectionError(f"refusing to overwrite output: {output}")
    manifest = load_manifest(manifest_path)
    source_raw = source.read_bytes()
    source_hash = sha256_bytes(source_raw)
    expected = manifest.get("source_archive_sha256")
    if expected != source_hash:
        raise CorrectionError(
            f"source archive SHA-256 mismatch: expected {expected}, got {source_hash}")

    members = []
    with zipfile.ZipFile(source) as archive:
        if archive.testzip() is not None:
            raise CorrectionError("source ZIP CRC failure")
        xml_names = [name for name in archive.namelist() if name.endswith(".xml")]
        if len(xml_names) != 1:
            raise CorrectionError("correction overlay requires exactly one XML member")
        for info in archive.infolist():
            members.append((info, archive.read(info.filename)))

    xml_name = xml_names[0]
    xml_raw = next(data for info, data in members if info.filename == xml_name)
    applied = []
    for correction in manifest["corrections"]:
        if not isinstance(correction, dict):
            raise CorrectionError("correction entry must be an object")
        object_id = correction.get("source_object_id")
        old = correction.get("old")
        new = correction.get("new")
        if not isinstance(object_id, str) or not object_id:
            raise CorrectionError("correction source_object_id is required")
        if not isinstance(old, str) or not isinstance(new, str) or not old or old == new:
            raise CorrectionError(f"invalid correction lexical pair for {object_id}")
        start, end = _region_for_object(xml_raw, object_id)
        region = xml_raw[start:end]
        old_raw, new_raw = old.encode("utf-8"), new.encode("utf-8")
        count = region.count(old_raw)
        if count != 1:
            raise CorrectionError(
                f"expected one old value in {object_id}, found {count}")
        xml_raw = xml_raw[:start] + region.replace(old_raw, new_raw, 1) + xml_raw[end:]
        applied.append({
            "source_object_id": object_id,
            "old": old,
            "new": new,
            "reason": correction.get("reason", ""),
        })

    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output, "w") as archive:
        for info, data in members:
            if info.filename == xml_name:
                data = xml_raw
            archive.writestr(info, data)
    result = {
        "format": "scap-ng-tools-source-correction-receipt/1",
        "source_archive_sha256": source_hash,
        "corrected_archive_sha256": sha256_bytes(output.read_bytes()),
        "correction_manifest": str(manifest_path),
        "xml_member": xml_name,
        "corrections": applied,
    }
    receipt = output.with_suffix(output.suffix + ".receipt.json")
    receipt.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--corrections", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(apply_corrections(args.source, args.corrections, args.output), sort_keys=True))
    except (CorrectionError, OSError, zipfile.BadZipFile) as error:
        parser.error(str(error))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
