"""Regression tests for optional, non-semantic legacy result metadata."""

import copy
from hashlib import sha256
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from xml.etree import ElementTree as ET

from scap_ng_tools.converter.xccdf_compatibility import build_xccdf_compatibility
from scap_ng_tools.converter import direct04


def fixture():
    root = ET.fromstring("""<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2"
        id="xccdf_example_benchmark_test" resolved="true">
      <version update="urn:release:2">1</version>
      <model system="urn:xccdf:scoring:default"/>
      <Profile id="xccdf_example_profile_test">
        <select idref="xccdf_example_rule_blocked" selected="false"/>
      </Profile>
      <Group id="xccdf_example_group_outer" weight="2.0">
        <Value id="xccdf_example_value_limit" type="number"><value>5</value></Value>
        <Group id="xccdf_example_group_inner" weight="3.0">
          <Rule id="xccdf_example_rule_automated" severity="high" role="unscored" weight="4.0">
            <version>SV-123</version>
            <check system="http://oval.mitre.org/XMLSchema/oval-definitions-5" multi-check="true">
              <check-export export-name="oval:example:var:1" value-id="xccdf_example_value_limit"/>
              <check-content-ref href="checks.xml" name="oval:example:def:1"/>
              <check-content>not needed in Results metadata</check-content>
            </check>
          </Rule>
          <Rule id="xccdf_example_rule_manual" role="full">
            <check system="http://scap.nist.gov/schema/ocil/2"><check-content-ref href="manual.xml" name="q"/></check>
          </Rule>
          <Rule id="xccdf_example_rule_blocked" selected="false"/>
        </Group>
      </Group>
    </Benchmark>""")
    source = SimpleNamespace(benchmark=root, parents={c:p for p in root.iter() for c in p},
        zip_sha256="a"*64, xml_sha256="b"*64, member="stream.xml",
        benchmark_component="component", component_hashes={"component": "c"*64},
        checklist=ET.Element("component-ref", {"id":"checklist"}))
    trace = {"source_zip_sha256":source.zip_sha256, "source_xml_sha256":source.xml_sha256,
        "source_member":source.member, "source_benchmark_component":source.benchmark_component,
        "source_benchmark_id":root.get("id"), "native_benchmark_id":"native-benchmark",
        "profiles":[{"source_id":"xccdf_example_profile_test","native_id":"profile-test"}],
        "rules":[
            {"source_rule":"xccdf_example_rule_automated","native_rule":"rule-a","assessment":"a",
             "conversion_warnings":[{"source_value":"xccdf_example_value_limit","parameter":"limit"}]},
            {"source_rule":"xccdf_example_rule_manual","native_rule":"rule-m","assessment":"m"},
        ]}
    docs = {
        "authoring/benchmark.json":{"benchmark":{"id":"native-benchmark"}},
        "authoring/rules/a.json":{"rule":{"id":"rule-a","role":"full"}},
        "authoring/rules/m.json":{"rule":{"id":"rule-m"}},
        "authoring/assessments/a.json":{"assessment":{"id":"a"}},
    }
    coverage = {"rules":[{"source_rule": "xccdf_example_rule_"+name,"status":status}
        for name,status in (("automated","converted"),("manual","manual_only"),("blocked","blocked"))]}
    return source,docs,trace,coverage


class CompatibilityTests(unittest.TestCase):
    def test_source_metadata_and_complete_accounting(self):
        source, docs, trace, coverage = fixture()
        before = copy.deepcopy(docs)
        result = build_xccdf_compatibility(source, docs, trace, coverage)
        self.assertEqual(docs, before)
        self.assertEqual(result, build_xccdf_compatibility(source, docs, trace, coverage))
        self.assertEqual(result["benchmark"]["source_id"], "xccdf_example_benchmark_test")
        a,m,b = result["rules"]
        self.assertEqual([x["conversion_status"] for x in (a,m,b)], ["converted","manual_only","blocked"])
        self.assertEqual(a["source_role_or_default"],"unscored")
        self.assertEqual(a["group_path"],["xccdf_example_group_outer","xccdf_example_group_inner"])
        self.assertEqual(a["attributes"]["weight"],"4.0")
        self.assertEqual(a["checks"][0]["attributes"]["multi-check"],"true")
        self.assertEqual(a["checks"][0]["references"][0]["name"],"oval:example:def:1")
        self.assertTrue(a["checks"][0]["embedded_content_present"])
        self.assertNotIn("not needed in Results metadata",json.dumps(result))
        self.assertIsNone(b["native_id"])
        self.assertEqual(b["attributes"]["selected"],"false")
        self.assertEqual(result["parameter_links"],[{"source_value_id":"xccdf_example_value_limit",
                                                    "native_parameter_id":"limit"}])
        self.assertEqual(result["profiles"][0]["native_id"],"profile-test")
        self.assertFalse(result["qualification"]["package_digest_bound"])

    def test_content_mutation_changes_binding(self):
        source, docs, trace, coverage = fixture()
        old = build_xccdf_compatibility(source, docs, trace, coverage)
        docs["authoring/assessments/a.json"]["assessment"]["id"] = "changed"
        new = build_xccdf_compatibility(source, docs, trace, coverage)
        self.assertNotEqual(old["native_content_binding"],new["native_content_binding"])

    def test_focused_accounts_for_unselected_source_rules(self):
        source, docs, trace, _ = fixture()
        result = build_xccdf_compatibility(source, docs, trace)
        self.assertEqual(result["rules"][-1]["conversion_status"],"outside_focused_selection")

    def test_reject_incomplete_coverage_duplicate_mapping_and_wrong_source(self):
        source, docs, trace, coverage = fixture()
        with self.assertRaisesRegex(ValueError,"account for all"):
            build_xccdf_compatibility(source,docs,trace,{"rules":coverage["rules"][:-1]})
        duplicate = copy.deepcopy(trace)
        duplicate["rules"][1]["native_rule"]="rule-a"
        with self.assertRaisesRegex(ValueError,"duplicate"):
            build_xccdf_compatibility(source,docs,duplicate,coverage)
        trace["source_xml_sha256"]="wrong"
        with self.assertRaisesRegex(ValueError,"source pin mismatch"):
            build_xccdf_compatibility(source,docs,trace,coverage)

    def test_cli_sidecar_and_byte_hashes_opt_in(self):
        source,docs,trace,coverage = fixture()
        sidecar = build_xccdf_compatibility(source,docs,trace,coverage)
        rendered = {path:(json.dumps(doc),json.dumps(doc)) for path,doc in docs.items()}
        with TemporaryDirectory() as temp:
            for enabled in (False,True):
                output = Path(temp)/str(enabled)
                argv = ["scapng-convert-v04","--schema-root",temp,"source.zip",
                        "--sha256","a"*64,"--rule","source-rule","--output",str(output)]
                if enabled:
                    argv.append("--include-xccdf-compatibility")
                returned_trace = dict(trace)
                if enabled:
                    returned_trace["xccdf_compatibility"]=copy.deepcopy(sidecar)
                with patch.object(sys,"argv",argv), \
                     patch.object(direct04,"convert_focused",return_value=(docs,returned_trace)) as convert, \
                     patch.object(direct04,"load_pinned_snapshot"), \
                     patch.object(direct04,"render_native_documents",return_value=rendered):
                    direct04.main()
                self.assertEqual(convert.call_args.kwargs["include_xccdf_compatibility"],enabled)
                path = output/"compatibility/xccdf-1.2.json"
                self.assertEqual(path.exists(),enabled)
                if enabled:
                    actual = json.loads(path.read_bytes())
                    written_trace = json.loads((output/"source-trace.json").read_bytes())
                    self.assertEqual(written_trace["xccdf_compatibility_ref"]["sha256"],
                                     sha256(path.read_bytes()).hexdigest())
                    self.assertEqual(actual["native_content_binding"]["emitted_json_sha256"],
                        {name:sha256((output/name).read_bytes()).hexdigest() for name in docs})


if __name__ == "__main__":
    unittest.main()
