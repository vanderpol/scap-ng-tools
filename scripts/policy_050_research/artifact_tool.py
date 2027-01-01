#!/usr/bin/env python3
"""Verify and safely extract SCAP-NG 0.5.0 research artifacts.

This tool deliberately does not validate or author the 0.4.1 language.  It is
only a small, dependency-free preservation helper for the research corpus.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import tarfile
from typing import Iterable


def sha256(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def safe_members(archive: tarfile.TarFile) -> Iterable[tarfile.TarInfo]:
    for member in archive.getmembers():
        name = pathlib.PurePosixPath(member.name)
        if name.is_absolute() or ".." in name.parts:
            raise ValueError(f"unsafe archive member: {member.name}")
        yield member


def verify(archive: pathlib.Path, expected: str | None) -> dict[str, object]:
    actual = sha256(archive)
    result: dict[str, object] = {"archive": str(archive), "sha256": actual}
    if expected:
        result["expected_sha256"] = expected
        result["sha256_match"] = actual == expected
        if actual != expected:
            raise SystemExit(f"SHA-256 mismatch: {actual} != {expected}")
    with tarfile.open(archive, "r:gz") as stream:
        members = list(safe_members(stream))
        result["member_count"] = len(members)
        receipts = [m for m in members if m.name.endswith("/receipt.json")]
        result["receipt_paths"] = [m.name for m in receipts]
    return result


def extract(archive: pathlib.Path, destination: pathlib.Path) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive, "r:gz") as stream:
        members = list(safe_members(stream))
        stream.extractall(destination, members=members)


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    verify_parser = sub.add_parser("verify")
    verify_parser.add_argument("archive", type=pathlib.Path)
    verify_parser.add_argument("--sha256")
    verify_parser.add_argument("--json", action="store_true")
    extract_parser = sub.add_parser("extract")
    extract_parser.add_argument("archive", type=pathlib.Path)
    extract_parser.add_argument("destination", type=pathlib.Path)
    args = parser.parse_args()
    if args.command == "verify":
        result = verify(args.archive, args.sha256)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    extract(args.archive, args.destination)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
