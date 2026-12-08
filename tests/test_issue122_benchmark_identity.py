"""Tools #122 source-derived Benchmark identity regression coverage."""
import hashlib
import os
from pathlib import Path
import re
import unittest

from scap_ng_tools.converter.direct04 import load_pinned_snapshot, load_runtime
from scap_ng_tools.converter.applicability import build_applicability

_runtime = load_runtime()
assemble_subset = _runtime.assemble_subset
SourceModel = _runtime.SourceModel
source_native_identifier = _runtime.source_native_identifier
benchmark_native_identifier = _runtime.benchmark_native_identifier
artifact_filename = _runtime.artifact_filename


UBUNTU_BENCHMARKS = (
    ("U_CAN_Ubuntu_18-04_LTS_V2R12_STIG_SCAP_1-4_Benchmark-enhancedV17-signed.zip",
     "xccdf_mil.disa.stig_benchmark_CAN_Ubuntu_18-04_STIG",
     "7b5ebb608e75afbdc637eb3f6bdcc62a83d62404f6659a5b18ccc08cd20b9953"),
    ("U_CAN_Ubuntu_20-04_LTS_V2R5_STIG_SCAP_1-4_Benchmark-enhancedV19-signed.zip",
     "xccdf_mil.disa.stig_benchmark_Canonical_Ubuntu_20-04_LTS_STIG",
     "f9bd992232599535b66fcbc26bd9063fcc992da871f353e0830651b3866aa682"),
    ("U_CAN_Ubuntu_22-04_LTS_V2R8_STIG_SCAP_1-4_Benchmark-enhancedV11-signed.zip",
     "xccdf_mil.disa.stig_benchmark_CAN_Ubuntu_22-04_LTS_STIG",
     "0dd35a101f1a36c0d514778bdbbb7a41691d32f7ce8d836a9fd2333d5ea48d53"),
    ("U_CAN_Ubuntu_24-04_LTS_V1R6_STIG_SCAP_1-4_Benchmark-enhancedV8-signed.zip",
     "xccdf_mil.disa.stig_benchmark_CAN_Ubuntu_24-04_STIG",
     "9429eb85a8fd36f9b46360f1567a61c251a0a8016b5575d8e595536b41dbca42"),
)


class Issue122IdentityTests(unittest.TestCase):
    def test_benchmark_identity_is_readable_and_release_stable(self):
        cases = (
            (
                "Canonical Ubuntu 24.04 LTS STIG SCAP Benchmark - NIWC Enhanced with Manual Questions",
                "U_CAN_Ubuntu_24-04_LTS_V1R6_STIG_SCAP_1-4_Benchmark-enhancedV8-signed.zip",
                "ubuntu-24-04-lts-stig",
            ),
            (
                "Microsoft Windows 11 STIG SCAP Benchmark - NIWC Enhanced with Manual Questions",
                "U_MS_Windows_11_V2R10_STIG_SCAP_1-4_Benchmark-enhancedV18-signed.zip",
                "windows-11-stig",
            ),
            (
                "Mozilla Firefox for Linux STIG SCAP Benchmark - NIWC Enhanced with Manual Questions",
                "U_MOZ_Firefox_Linux_V6R7_STIG_SCAP_1-4_Benchmark-enhancedV12-signed.zip",
                "firefox-linux-stig",
            ),
        )
        for title, filename, expected in cases:
            actual = benchmark_native_identifier(title, filename)
            self.assertEqual(actual, expected)
            self.assertLessEqual(len(actual), 64)
            self.assertRegex(actual, r"^[a-z][a-z0-9-]*$")
            self.assertNotRegex(actual, r"-[0-9a-f]{12}$")

    def test_source_native_identity_is_bounded_stable_and_collision_resistant(self):
        values = ["source/Ubuntu 24.04", "source/ubuntu-24.04", "source/Ubuntu 24.04"]
        ids = [source_native_identifier(value, "benchmark-") for value in values]
        self.assertEqual(ids[0], ids[2])
        self.assertNotEqual(ids[0], ids[1])
        for identifier in ids:
            self.assertLessEqual(len(identifier), 64)
            self.assertRegex(identifier, r"^[a-z][a-z0-9-]*$")

    def test_long_artifact_filenames_are_bounded_and_retain_kind_suffix(self):
        assessment = "exchange-have-anti-spam-filtering-installed-sv-259689-assessment"
        rule = "exchange-have-anti-spam-filtering-installed-sv-259689-rule"
        assessment_path = artifact_filename(assessment, "assessment")
        rule_path = artifact_filename(rule, "rule")
        self.assertLessEqual(len(assessment_path), 48)
        self.assertLessEqual(len(rule_path), 48)
        self.assertTrue(assessment_path.endswith("-assessment.json"))
        self.assertTrue(rule_path.endswith("-rule.json"))
        self.assertIn("sv-259689", assessment_path)
        self.assertIn("sv-259689", rule_path)
        self.assertNotEqual(assessment_path, rule_path)
        self.assertEqual(artifact_filename("short-assessment", "assessment"), "short-assessment.json")

    def test_four_authentic_ubuntu_benchmarks_publish_source_derived_identities(self):
        root = os.environ.get("SCAP_NG_UBUNTU_FIXTURES_ROOT")
        if not root:
            self.skipTest("set SCAP_NG_UBUNTU_FIXTURES_ROOT for authentic Ubuntu archive regression")
        root = Path(root)
        schema_root = os.environ.get("SCAP_NG_SCHEMA_ROOT")
        if not schema_root:
            schema_root = str(Path(root).parent.parent / "scap-ng" / "schema")
        snapshot = load_pinned_snapshot(schema_root)
        mappings = snapshot.supported_mappings(_runtime.CAPABILITIES)
        outputs = []
        for filename, source_id, expected_sha256 in UBUNTU_BENCHMARKS:
            archive = root / filename
            if not archive.is_file():
                self.skipTest(f"missing authentic archive: {archive}")
            actual_sha256 = hashlib.sha256(archive.read_bytes()).hexdigest()
            self.assertEqual(actual_sha256, expected_sha256,
                             f"source pin changed for authentic archive: {filename}")
            source = SourceModel(archive, expected_sha256)
            self.assertEqual(source.benchmark.get("id"), source_id)
            source_rule = next(iter(source.rules))
            documents, trace = assemble_subset(
                source, {}, [{"source_rule": source_rule, "native_rule": "fixture-rule"}], [],
            )
            wrapper = documents["authoring/direct-slice/benchmark.json"]["benchmark"]
            catalog = documents["authoring/direct-slice/applicability.json"]["applicability"]
            self.assertEqual(wrapper["id"], benchmark_native_identifier(
                source.benchmark.findtext("{http://checklists.nist.gov/xccdf/1.2}title"),
                source.source_filename,
            ))
            self.assertNotRegex(wrapper["id"], r"-[0-9a-f]{12}$")
            self.assertEqual(wrapper["applicability_catalog"], catalog["id"])
            self.assertEqual(wrapper["platform"]["id"], source_native_identifier(source_id + "\x00platform", "platform-"))
            self.assertNotIn("direct-slice", wrapper["id"])
            self.assertNotIn("fixture-", wrapper["platform"]["id"])
            self.assertNotIn("fixture-", catalog["id"])
            self.assertNotIn("[AUTOMATED PROTOTYPE SUBSET]", wrapper["title"][0]["text"])
            self.assertTrue(wrapper["metadata"]["partial_conversion"])
            self.assertEqual(wrapper["metadata"]["source_benchmark_id"], source_id)
            self.assertEqual(trace["source_benchmark_id"], source_id)
            documents, applicability_trace = build_applicability(
                source, documents, {"rules": [{"source_rule": source_rule,
                    "status": "converted", "artifacts": []}]}, mappings)
            condition_rows = applicability_trace["conditions"]
            self.assertEqual(len(condition_rows), 1)
            self.assertEqual(len(applicability_trace["shared_assessments"]), 1)
            fact = applicability_trace["shared_assessments"][0]["source_fact_refs"][0]
            self.assertEqual(fact["id_ref"],
                             "oval:mil.disa.stig.ubuntu%sos:def:1" % source_id.split("Ubuntu_")[1].split("_")[0].replace("-", ""))
            self.assertEqual(fact["cpe_name"], condition_rows[0]["source"]["idref"])
            self.assertEqual(len(fact["cpe_item_sha256"]), 64)
            outputs.append((wrapper["id"], wrapper["platform"]["id"], catalog["id"]))
        self.assertEqual(len({row[0] for row in outputs}), 4)
        self.assertEqual(len({row[1] for row in outputs}), 4)
        self.assertEqual(len({row[2] for row in outputs}), 4)

class CPEHrefResolutionTests(unittest.TestCase):
    def test_stale_cpe_href_resolves_by_unique_definition_component(self):
        import xml.etree.ElementTree as ET
        source = object.__new__(SourceModel)
        cpe = ET.fromstring('''
          <cpe:cpe-list xmlns:cpe="http://cpe.mitre.org/dictionary/2.0">
            <cpe:cpe-item name="cpe:/a:microsoft:sqlserver:2022">
              <cpe:check system="http://oval.mitre.org/XMLSchema/oval-definitions-5"
                href="old-cpe-oval.xml">oval:test:def:100</cpe:check>
            </cpe:cpe-item>
          </cpe:cpe-list>''')
        oval = ET.fromstring('''
          <oval:oval_definitions xmlns:oval="http://oval.mitre.org/XMLSchema/oval-definitions-5">
            <oval:definitions><oval:definition id="oval:test:def:100" /></oval:definitions>
          </oval:oval_definitions>''')
        source.components = {"dictionary": cpe, "new-cpe-component.xml": oval}
        source.nodes = {"dictionary": {}, "new-cpe-component.xml": {"oval:test:def:100": oval.find('.//{http://oval.mitre.org/XMLSchema/oval-definitions-5}definition')}}
        component, definition, _, _, href = source.cpe_check("cpe:/a:microsoft:sqlserver:2022")
        self.assertEqual(component, "new-cpe-component.xml")
        self.assertEqual(definition, "oval:test:def:100")
        self.assertEqual(href, "old-cpe-oval.xml")

    def test_ambiguous_definition_remains_rejected(self):
        import xml.etree.ElementTree as ET
        source = object.__new__(SourceModel)
        cpe = ET.fromstring('''
          <cpe:cpe-list xmlns:cpe="http://cpe.mitre.org/dictionary/2.0">
            <cpe:cpe-item name="cpe:/a:example:product:1">
              <cpe:check system="http://oval.mitre.org/XMLSchema/oval-definitions-5"
                href="missing.xml">oval:test:def:100</cpe:check>
            </cpe:cpe-item>
          </cpe:cpe-list>''')
        oval = ET.fromstring('''
          <oval:oval_definitions xmlns:oval="http://oval.mitre.org/XMLSchema/oval-definitions-5">
            <oval:definitions><oval:definition id="oval:test:def:100" /></oval:definitions>
          </oval:oval_definitions>''')
        source.components = {"dictionary": cpe, "one.xml": oval, "two.xml": oval}
        definition_node = oval.find('.//{http://oval.mitre.org/XMLSchema/oval-definitions-5}definition')
        source.nodes = {"dictionary": {}, "one.xml": {"oval:test:def:100": definition_node}, "two.xml": {"oval:test:def:100": definition_node}}
        with self.assertRaises(ValueError):
            source.cpe_check("cpe:/a:example:product:1")
