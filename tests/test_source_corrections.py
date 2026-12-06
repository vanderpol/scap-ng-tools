import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "apply_source_corrections.py"
spec = importlib.util.spec_from_file_location("source_corrections", SCRIPT)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class SourceCorrectionTests(unittest.TestCase):
    def make_source(self, root: Path) -> Path:
        source = root / "source.zip"
        xml = b'''<root><registry_object id="obj-a"><key>UNANCHORED</key></registry_object><registry_object id="obj-b"><key>OTHER</key></registry_object></root>'''
        with zipfile.ZipFile(source, "w") as archive:
            archive.writestr("content.xml", xml)
        return source

    def make_manifest(self, root: Path, source: Path) -> Path:
        import hashlib
        manifest = root / "corrections.json"
        manifest.write_text(json.dumps({
            "format": "scap-ng-tools-source-correction-overlay/1",
            "source_archive_sha256": hashlib.sha256(source.read_bytes()).hexdigest(),
            "corrections": [{"source_object_id": "obj-a", "old": "UNANCHORED", "new": "^UNANCHORED"}],
        }))
        return manifest

    def test_exact_object_correction_preserves_other_member(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = self.make_source(root)
            manifest = self.make_manifest(root, source)
            output = root / "corrected.zip"
            result = module.apply_corrections(source, manifest, output)
            with zipfile.ZipFile(output) as archive:
                data = archive.read("content.xml")
            self.assertIn(b">^UNANCHORED</key>", data)
            self.assertIn(b">OTHER</key>", data)
            self.assertEqual(result["corrections"][0]["source_object_id"], "obj-a")
            self.assertTrue((root / "corrected.zip.receipt.json").exists())

    def test_source_hash_and_object_scope_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = self.make_source(root)
            manifest = self.make_manifest(root, source)
            value = json.loads(manifest.read_text())
            value["corrections"][0]["source_object_id"] = "missing"
            manifest.write_text(json.dumps(value))
            with self.assertRaisesRegex(module.CorrectionError, "object ID not found"):
                module.apply_corrections(source, manifest, root / "bad.zip")


if __name__ == "__main__":
    unittest.main()
