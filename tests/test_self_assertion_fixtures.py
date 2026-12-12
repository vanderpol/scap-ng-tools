from __future__ import annotations

import json
import tarfile
import zipfile
from pathlib import Path

import pytest

from scripts.self_assertion_fixtures import cleanup, prepare


def _source(tmp_path: Path) -> Path:
    root = tmp_path / "source"
    root.mkdir()
    with zipfile.ZipFile(root / "support.zip", "w") as archive:
        archive.writestr("support/var/linux-external-variables.xml", "<variables/>")
        archive.writestr("support/txt/txtfile/example.txt", "fixture")
    with tarfile.open(root / "unix_symlink_support.tarz", "w") as archive:
        info = tarfile.TarInfo("./support/symlinks/target.txt")
        data = b"target"
        info.size = len(data)
        archive.addfile(info, __import__("io").BytesIO(data))
        link = tarfile.TarInfo("./support/symlinks/link.txt")
        link.type = tarfile.SYMTYPE
        link.linkname = "/opt/support/symlinks/target.txt"
        archive.addfile(link)
    return root


def test_prepare_preserves_authoritative_linux_layout_and_hashes(tmp_path: Path) -> None:
    output = tmp_path / "linux"
    manifest = prepare(_source(tmp_path), "linux", output, "source-pin")
    assert manifest["source_commit"] == "source-pin"
    assert (output / "opt/support/var/linux-external-variables.xml").is_file()
    assert (output / "opt/support/symlinks/link.txt").is_symlink()
    assert len(manifest["archives"]) == 2
    cleanup(output / "fixture-manifest.json")
    assert not output.exists()


def test_windows_staging_does_not_include_unix_symlink_archive(tmp_path: Path) -> None:
    output = tmp_path / "windows"
    manifest = prepare(_source(tmp_path), "windows", output, "source-pin")
    assert (output / "C/support/txt/txtfile/example.txt").is_file()
    assert len(manifest["archives"]) == 1
    cleanup(output / "fixture-manifest.json")


def test_archive_path_traversal_is_rejected(tmp_path: Path) -> None:
    root = tmp_path / "source"
    root.mkdir()
    with zipfile.ZipFile(root / "support.zip", "w") as archive:
        archive.writestr("../escape.txt", "bad")
    with pytest.raises(ValueError, match="unsafe archive member"):
        prepare(root, "windows", tmp_path / "out", "source-pin")
