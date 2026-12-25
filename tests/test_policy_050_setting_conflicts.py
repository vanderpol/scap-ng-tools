"""Regression tests for the 0.5.0 research setting-conflict detector."""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest


ROOT = pathlib.Path(__file__).parents[1]
DETECTOR = ROOT / "scripts/policy_050_research/detect_setting_inconsistencies.py"


class SettingConflictDetectorTests(unittest.TestCase):
    def test_aggregates_sibling_tests_before_comparing_assessments(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / "shared/assessments").mkdir(parents=True)
            (root / "policy-elements").mkdir()

            def assessment(name: str, values: list[str]) -> None:
                tests = "".join(
                    "  t{}:\n"
                    "    capability: unix.sysctl\n"
                    "    object:\n"
                    "      name: foo\n"
                    "    require:\n"
                    "      fields:\n"
                    "        value:\n"
                    "          equals: {}\n".format(index, value)
                    for index, value in enumerate(values)
                )
                (root / "shared/assessments" / f"{name}.yaml").write_text(
                    f"id: {name}\nmode: automated\ntests:\n{tests}", encoding="utf-8"
                )

            def element(name: str) -> None:
                (root / "policy-elements" / f"{name}.yaml").write_text(
                    f"policy_element:\n"
                    f"  policy_element_id: {name}\n"
                    f"  source_occurrences:\n"
                    f"    - strict_assessment_id: {name}\n"
                    f"      source_stig: S{name}\n"
                    f"      source_rule: R{name}\n",
                    encoding="utf-8",
                )

            # a and c have two sibling values that are the same complete
            # requirement; b is the only conflicting source Assessment.
            for name, values in (("a", ["x", "y"]), ("b", ["z"]), ("c", ["x", "y"])):
                assessment(name, values)
                element(name)
            output = root / "result.json"
            subprocess.run(
                [sys.executable, str(DETECTOR), str(root), "--output", str(output)],
                check=True,
                capture_output=True,
                text=True,
            )
            result = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(result["conflict_group_count"], 1)
            self.assertEqual(result["conflict_source_rule_count"], 3)


if __name__ == "__main__":
    unittest.main()
