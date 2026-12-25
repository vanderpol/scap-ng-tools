from pathlib import Path
import io
import sys
import tarfile
import unittest

sys.path.insert(0, str(Path(__file__).parents[1] / "scripts" / "policy_050_research"))
from artifact_tool import safe_members  # noqa: E402


class Policy050ArtifactToolTests(unittest.TestCase):
    def test_research_archives_have_safe_members(self):
        root = Path(__file__).parents[1] / "docs" / "research" / "policy-0.5.0" / "artifacts"
        archives = sorted(root.glob("*.tar.gz"))
        self.assertTrue(archives)
        for archive in archives:
            with tarfile.open(archive, "r:gz") as stream:
                members = list(safe_members(stream))
            self.assertTrue(members)
            self.assertTrue(all(not member.name.startswith("/") for member in members))

    def test_rejects_parent_traversal(self):
        info = tarfile.TarInfo("../escape")
        info.size = 0
        payload = io.BytesIO()
        with tarfile.open(fileobj=payload, mode="w") as stream:
            stream.addfile(info)
        payload.seek(0)
        with tarfile.open(fileobj=payload, mode="r:") as stream:
            with self.assertRaises(ValueError):
                list(safe_members(stream))


if __name__ == "__main__":
    unittest.main()
