from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest
from zipfile import ZipFile, ZIP_DEFLATED

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import audit_source_regressions as audit


XML = b'''<data-stream-collection xmlns="http://scap.nist.gov/schema/scap/source/1.2"
 xmlns:x="http://checklists.nist.gov/xccdf/1.2"
 xmlns:o="http://oval.mitre.org/XMLSchema/oval-definitions-5">
 <component><x:Benchmark id="bench"><x:Rule id="rule-1">
  <x:check system="http://oval.mitre.org/XMLSchema/oval-definitions-5" selector="default">
   <x:check-content-ref href="logical-oval.xml" name="oval:example:def:1"/>
   <x:check-content-ref href="logical-ocil.xml" name="ocil:example:q:1"/>
  </x:check>
  <x:check system="http://scap.nist.gov/schema/ocil/2" selector="manual">
   <x:check-content-ref href="logical-ocil.xml" name="ocil:example:q:2"/>
  </x:check>
 </x:Rule></x:Benchmark></component>
 <component><o:oval_definitions>
  <o:definitions><o:definition id="oval:example:def:1"><o:criteria>
   <o:criteria negate="true"><o:criterion test_ref="oval:example:test:1"/></o:criteria>
  </o:criteria></o:definition></o:definitions>
  <o:tests><o:ipv4_test id="oval:example:test:1"><o:object object_ref="oval:example:obj:1"/></o:ipv4_test></o:tests>
  <o:objects><o:ipv4_object id="oval:example:obj:1"><o:address datatype="ipv4_address" operation="subset_of">10.0.0.0/8</o:address></o:ipv4_object></o:objects>
  <o:variables><o:local_variable id="oval:example:var:1"><o:concat><o:string_component>  significant  </o:string_component></o:concat></o:local_variable></o:variables>
 </o:oval_definitions></component>
</data-stream-collection>'''


class SourceRegressionAuditTests(unittest.TestCase):
    def test_audit_is_independent_and_preserves_mixed_check_hierarchy(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "fixture.zip"
            with ZipFile(archive, "w", ZIP_DEFLATED) as package:
                package.writestr("fixture.xml", XML)
            report = audit.audit(archive)
            self.assertEqual(report["archive_count"], 1)
            checks = report["source_check_hierarchy"]["records"]
            self.assertEqual(len(checks), 1)
            row = checks[0]
            self.assertEqual(row["source_rule_id"], "rule-1")
            self.assertEqual(row["source_check_shape"]["distinct_definition_ids"], 1)
            self.assertEqual(row["source_check_shape"]["distinct_ocil_ids"], 2)
            self.assertEqual(len(row["checks"]), 2)
            self.assertEqual(row["checks"][0]["selector"], "default")
            self.assertEqual(row["checks"][1]["selector"], "manual")
            self.assertEqual(row["feature_linkage"][0]["status"], "resolved")
            self.assertIn("nested_criteria_negation", row["feature_linkage"][0]["features"])
            inventory = report["semantic_inventory"]["feature_node_counts"]
            self.assertGreaterEqual(inventory["nested_criteria_negation"], 1)
            self.assertGreaterEqual(inventory["typed_ip_operator"], 1)
            self.assertGreaterEqual(inventory["local_variable_datatype_inheritance"], 1)
            self.assertGreaterEqual(inventory["significant_lexical_whitespace"], 1)

    def test_mutated_second_oval_definition_is_not_misclassified_as_same_definition(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "fixture.zip"
            mutated = XML.replace(b'<x:check-content-ref href="logical-ocil.xml"', b'<x:check-content-ref href="logical-oval.xml" name="oval:example:def:2"/><x:check-content-ref href="logical-ocil.xml"', 1)
            with ZipFile(archive, "w", ZIP_DEFLATED) as package:
                package.writestr("fixture.xml", mutated)
            report = audit.audit(archive)
            self.assertEqual(report["source_check_hierarchy"]["target_count"], 0)

    def test_malformed_xml_member_is_audit_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "fixture.zip"
            with ZipFile(archive, "w", ZIP_DEFLATED) as package:
                package.writestr("broken.xml", b"<not-closed>")
            with self.assertRaisesRegex(ValueError, "malformed XML member"):
                audit.audit(archive)

    def test_output_is_json_and_never_claims_runtime_qualification(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "fixture.zip"
            output = Path(directory) / "audit.json"
            with ZipFile(archive, "w", ZIP_DEFLATED) as package:
                package.writestr("fixture.xml", XML)
            result = audit.audit(archive)
            output.write_text(json.dumps(result, sort_keys=True))
            self.assertEqual(json.loads(output.read_text())["qualification"], "source_inventory_only; converter parity and RI execution are not proved")


if __name__ == "__main__":
    unittest.main()
