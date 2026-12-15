#!/usr/bin/env python3
"""Stage pinned OVAL Self-Assertion support fixtures without editing source.

The source README prescribes support.zip under /opt on Unix-like systems and
under C:\\ on Windows, plus unix_symlink_support.tarz under /opt on Unix. This
utility creates an isolated fixture root with that same layout. It never
rewrites OVAL XML and never mutates a host root; a platform runner may copy the
manifest-bound staged tree to a qualified host in a separate, explicit step.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import tarfile
import zipfile

SOURCE_COMMIT = "e3538595c5083b9c34d937a81d319234df9bbfaa"
MARKER = ".scap-ng-self-assertion-fixture"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def member_path(root: Path, name: str) -> Path:
    relative = PurePosixPath(name)
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError(f"unsafe archive member path: {name!r}")
    destination = root.joinpath(*relative.parts)
    if os.path.commonpath((str(root.resolve()), str(destination.resolve()))) != str(root.resolve()):
        raise ValueError(f"archive member escapes fixture root: {name!r}")
    return destination


def extract_zip(archive: Path, root: Path) -> int:
    count = 0
    with zipfile.ZipFile(archive) as stream:
        for info in stream.infolist():
            destination = member_path(root, info.filename)
            if info.is_dir():
                destination.mkdir(parents=True, exist_ok=True)
                continue
            destination.parent.mkdir(parents=True, exist_ok=True)
            with stream.open(info) as source, destination.open("wb") as target:
                shutil.copyfileobj(source, target)
            count += 1
    return count


def extract_tar(archive: Path, root: Path) -> int:
    count = 0
    with tarfile.open(archive) as stream:
        for info in stream.getmembers():
            destination = member_path(root, info.name)
            if info.isdir():
                destination.mkdir(parents=True, exist_ok=True)
            elif info.issym() or info.islnk():
                destination.parent.mkdir(parents=True, exist_ok=True)
                if destination.exists() or destination.is_symlink():
                    destination.unlink()
                os.symlink(info.linkname, destination)
                count += 1
            elif info.isfile():
                source = stream.extractfile(info)
                if source is None:
                    raise ValueError(f"cannot read archive member: {info.name!r}")
                destination.parent.mkdir(parents=True, exist_ok=True)
                with source, destination.open("wb") as target:
                    shutil.copyfileobj(source, target)
                os.chmod(destination, info.mode & 0o777)
                count += 1
            else:
                raise ValueError(f"unsupported archive member type: {info.name!r}")
    return count


def prepare(source_root: Path, platform: str, output: Path, source_commit: str) -> dict:
    support_zip = source_root / "support.zip"
    symlink_tar = source_root / "unix_symlink_support.tarz"
    if not support_zip.is_file():
        raise FileNotFoundError(support_zip)
    if platform == "linux" and not symlink_tar.is_file():
        raise FileNotFoundError(symlink_tar)
    if output.exists():
        raise FileExistsError(f"output exists; choose a new path or clean it first: {output}")
    output.mkdir(parents=True)
    (output / MARKER).write_text("SCAP-NG Self-Assertion fixture; safe to remove via --cleanup\n")
    target = output / ("opt" if platform == "linux" else "C")
    target.mkdir()
    files = extract_zip(support_zip, target)
    archives = [{"path": "support.zip", "sha256": sha256(support_zip), "members_extracted": files}]
    if platform == "linux":
        count = extract_tar(symlink_tar, target)
        archives.append({"path": "unix_symlink_support.tarz", "sha256": sha256(symlink_tar), "members_extracted": count})
    manifest = {
        "format": "scap-ng-tools/self-assertion-fixture/1",
        "source_repository": "OVAL-Community/SCAP-Self-Assertion",
        "source_commit": source_commit,
        "source_root": str(source_root),
        "platform": platform,
        "staged_root": str(output),
        "authoritative_install_layout": "/opt/support plus /opt/support/symlinks on Linux" if platform == "linux" else "C:\\support on Windows",
        "archives": archives,
        "source_xml_untouched": True,
        "host_mutation": False,
        "cleanup_marker": MARKER,
    }
    (output / "fixture-manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    return manifest


def cleanup(manifest_path: Path) -> None:
    manifest = json.loads(manifest_path.read_text())
    root = Path(manifest["staged_root"]).resolve()
    if (root / MARKER).read_text() != "SCAP-NG Self-Assertion fixture; safe to remove via --cleanup\n":
        raise ValueError("fixture marker mismatch; refusing cleanup")
    shutil.rmtree(root)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    prepare_parser = sub.add_parser("prepare")
    prepare_parser.add_argument("--source-root", type=Path, required=True, help=".../SCAP_1.4/OVAL_Test_Content")
    prepare_parser.add_argument("--platform", choices=("linux", "windows"), required=True)
    prepare_parser.add_argument("--output", type=Path, required=True)
    prepare_parser.add_argument("--source-commit", default=SOURCE_COMMIT)
    clean_parser = sub.add_parser("cleanup")
    clean_parser.add_argument("--manifest", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "prepare":
        print(json.dumps(prepare(args.source_root, args.platform, args.output, args.source_commit), indent=2, sort_keys=True))
    else:
        cleanup(args.manifest)
        print(json.dumps({"cleaned": True, "manifest": str(args.manifest)}))


if __name__ == "__main__":
    main()
