"""Small adversarial tests for the research-only normalization calculator.

These tests qualify the calculator's mechanics, not the semantic truth of any
candidate grouping.  The production authoring and scanner paths are untouched.
"""
from pathlib import Path
import importlib.util
import unittest


ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "scripts/policy_050_research/independent_metrics.py"
_spec = importlib.util.spec_from_file_location("independent_metrics", MODULE_PATH)
assert _spec and _spec.loader
_metrics = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_metrics)


class IndependentMetricsResearchTests(unittest.TestCase):
    def row(self, stig, rule, title, nist=None, elements=()):
        return {
            "source_stig": stig,
            "source_rule": rule,
            "source_title": title,
            "nist_cross_reference": ({"nist_rule_id": nist} if nist else {}),
            "policy_element_ids": list(elements),
        }

    def test_normalized_title_removes_platform_noise_but_keeps_requirement_text(self):
        self.assertEqual(
            _metrics.normalized_title(
                "Windows Server 2025 STIG Rule: The account must be protected"
            ),
            "account must be protected",
        )

    def test_challenge_graph_unions_transitively_and_reports_nonsemantic_status(self):
        rows = [
            self.row("a", "V-1r1_rule", "Windows 10: Shared requirement", "N-1", (101,)),
            self.row("b", "V-1r2_rule", "Windows 11: Shared requirement", "N-1", (101,)),
            # This row is connected only through the normalized title, proving
            # that the result is a transitive sensitivity graph, not a count of
            # independently approved pair matches.
            self.row("c", "V-9r1_rule", "Shared requirement", None, ()),
            self.row("d", "V-2r1_rule", "Unrelated requirement", None, ()),
        ]
        keys = {_metrics.source_rule_key(r["source_stig"], r["source_rule"]) for r in rows}
        result = _metrics.simple_candidate_reconstruction(rows, keys)
        self.assertEqual(result["components"], 2)
        self.assertEqual(result["candidate_savings"], 2)
        self.assertEqual(result["candidate_reduction_pct"], 50.0)
        self.assertEqual(result["status"], "challenge-only; not the original matcher and not semantic approval")

        # Mutation check: removing every cross-publication signal from b must
        # break only b's candidate component, not silently preserve a match.
        mutated = [dict(row) for row in rows]
        mutated[1].update({
            "source_rule": "V-8r2_rule",
            "source_title": "Distinct requirement",
            "nist_cross_reference": {"nist_rule_id": "N-2"},
            "policy_element_ids": [202],
        })
        mutated_keys = {
            _metrics.source_rule_key(r["source_stig"], r["source_rule"])
            for r in mutated
        }
        mutated_result = _metrics.simple_candidate_reconstruction(mutated, mutated_keys)
        self.assertEqual(mutated_result["components"], 3)
        self.assertEqual(mutated_result["candidate_savings"], 1)

    def test_same_stig_rows_are_not_cross_publication_candidates(self):
        rows = [
            self.row("same", "V-1r1_rule", "Windows: Same text", "N-1", (101,)),
            self.row("same", "V-1r2_rule", "Windows: Same text", "N-1", (101,)),
        ]
        keys = {_metrics.source_rule_key(r["source_stig"], r["source_rule"]) for r in rows}
        result = _metrics.simple_candidate_reconstruction(rows, keys)
        self.assertEqual(result["components"], 2)
        self.assertEqual(result["candidate_savings"], 0)


if __name__ == "__main__":
    unittest.main()
