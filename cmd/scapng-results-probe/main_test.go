package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSyntheticResultShapeIsNotComplianceEvidence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "result.xml")
	sidecar := map[string]any{"source_sha256": "source-sha", "source_path": "source.zip"}
	benchmark := map[string]any{
		"id":       "xccdf_example_benchmark_1",
		"profiles": []any{map[string]any{"id": "xccdf_example_profile_1"}},
	}
	rules := []any{
		map[string]any{"id": "xccdf_example_rule_1", "severity": "medium"},
		map[string]any{"id": "xccdf_example_rule_2", "severity": "low"},
	}
	if err := writeResultXML(path, sidecar, benchmark, rules); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !syntheticResultShape(data, len(rules)) {
		t.Fatalf("synthetic result shape rejected: %s", data)
	}
	if strings.Contains(string(data), ">pass<") || strings.Contains(string(data), ">fail<") {
		t.Fatalf("compliance status fabricated: %s", data)
	}
}

func TestValidatorReportsMissingRequiredScoreAsInvalid(t *testing.T) {
	if _, err := os.Stat("/usr/bin/oscap"); err != nil {
		t.Skip("OpenSCAP is not installed")
	}
	path := filepath.Join(t.TempDir(), "result.xml")
	if err := os.WriteFile(path, []byte(`<TestResult xmlns="http://checklists.nist.gov/xccdf/1.2" id="xccdf_test_testresult_1" end-time="2026-12-13T00:00:00Z"><target>x</target><rule-result idref="xccdf_test_rule_1"><result>notchecked</result></rule-result></TestResult>`), 0o600); err != nil {
		t.Fatal(err)
	}
	result := validateXML("/usr/bin/oscap", path)
	if result.Status != "invalid" || !strings.Contains(result.Diagnostics, "Missing child element") {
		t.Fatalf("status=%q diagnostics=%s", result.Status, result.Diagnostics)
	}
}

func TestProbeStatusExposesSchemaHold(t *testing.T) {
	if got := probeStatus([]packageReport{{XCCDFValidation: &validation{Status: "invalid"}}}); got != "synthetic_notchecked_probe_with_schema_hold" {
		t.Fatalf("status=%q", got)
	}
	if got := probeStatus([]packageReport{{XCCDFValidation: &validation{Status: "valid"}}}); got != "synthetic_notchecked_probe" {
		t.Fatalf("status=%q", got)
	}
	if got := probeStatus(nil); got != "incomplete" {
		t.Fatalf("status=%q", got)
	}
}
