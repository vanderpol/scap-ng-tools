"""Mechanics-only tests for the independent 0.5.0 adjudication research tool."""
import importlib.util
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
path = ROOT / "scripts/policy_050_research/adjudicate_review.py"
spec = importlib.util.spec_from_file_location("policy_adjudication", path)
assert spec and spec.loader
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def rule(title, description, fix, *, automated=True, manual=False, core=()):
    return {
        "title": title,
        "description": description,
        "fix": fix,
        "has_automated": automated,
        "has_manual": manual,
        "oval_core": list(core),
        "manual_signature": ["manual procedure"] if manual else [],
        "idents": [],
        "rule_id": "SV-1r1_rule",
    }


class PolicyAdjudicationMechanics(unittest.TestCase):
    def test_exact_source_evidence_is_identical_implementation(self):
        left = rule("Control must be enabled", "same discussion", "set value to 1", core=("core",))
        right = rule("Control must be enabled", "same discussion", "set value to 1", core=("core",))
        decision, confidence, _ = module.adjudicate(left, right, "exact-assessment-seed")
        self.assertEqual(decision, "identical_requirement_and_implementation")
        self.assertEqual(confidence, "high")

    def test_parameter_difference_is_not_identical(self):
        left = rule("Windows 10 control must be enabled", "same discussion", "set value to 1", core=("core-a",))
        right = rule("Windows 11 control must be enabled", "same discussion", "set value to 2", core=("core-b",))
        decision, _, _ = module.adjudicate(left, right, "structural-assessment-candidate")
        self.assertEqual(decision, "equivalent_requirement_with_different_parameters")

    def test_unrelated_structural_candidate_is_rejected(self):
        left = rule("Audit records must be retained", "retain audit evidence", "configure auditd")
        right = rule("Network encryption must be enabled", "configure TLS", "configure TLS")
        decision, _, _ = module.adjudicate(left, right, "parameterized-assessment-candidate")
        self.assertEqual(decision, "incorrect_match")

    def test_nist_only_signal_remains_insufficient(self):
        left = rule("One control", "first discussion", "first fix")
        right = rule("Another control", "second discussion", "second fix")
        decision, _, _ = module.adjudicate(left, right, "independent_nist_same_rule_id")
        self.assertEqual(decision, "insufficient_information")


if __name__ == "__main__":
    unittest.main()
