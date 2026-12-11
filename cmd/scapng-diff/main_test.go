package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestRawStringIDsAcceptsHistoricalForms(t *testing.T) {
	if got := rawStringIDs(json.RawMessage(`["rule-a","rule-b"]`)); len(got) != 2 || got[1] != "rule-b" {
		t.Fatalf("strings=%v", got)
	}
	if got := rawStringIDs(json.RawMessage(`[{"source_rule":"rule-a"},{"id":"rule-b"}]`)); len(got) != 2 || got[0] != "rule-a" || got[1] != "rule-b" {
		t.Fatalf("objects=%v", got)
	}
}

func TestComparePackageJoinsBySourceIdentityAndReportsIDNonReuse(t *testing.T) {
	native := "native-new"
	candidate := candidatePackage{
		Package: "package-001", SidecarPath: "candidate/metadata-001.json", SourceSHA: "same", BenchmarkID: "benchmark-source",
		Rules: []string{"rule-a"}, Mappings: map[string]candidateMapping{"rule-a": {SourceRuleID: "rule-a", Status: "converted_with_hold", NativeID: &native}},
	}
	old := baselinePackage{Root: "historical/benchmark", SourceZIPSHA: "same", BenchmarkID: "benchmark-source", Rules: map[string]baselineRule{
		"rule-a": {SourceRuleID: "rule-a", SourceHash: "rule-sha", Status: "converted", NativeRule: "native-old"},
	}}
	got := comparePackage(candidate, old, true)
	if !got.SourceSHA256Match || len(got.Rows) != 1 {
		t.Fatalf("diff=%#v", got)
	}
	classes := got.Rows[0].Classifications
	if len(classes) != 3 || classes[0] != "source-identity-preserved" || classes[1] != "conversion-status-diff" || classes[2] != "native-id-not-reused-expected" {
		t.Fatalf("classes=%v", classes)
	}
}

func TestPipelineLabelsAreNotAcceptedAsNormativeIdentity(t *testing.T) {
	for _, value := range []string{"direct slice", "inventory", "unverified", "legacy"} {
		if !containsPipelineLabel(value) {
			t.Fatalf("label %q was accepted", value)
		}
	}
	for _, value := range []string{"xccdf.example.benchmark", "rule-sv-248903", "converted_with_hold"} {
		if containsPipelineLabel(value) {
			t.Fatalf("normal identity %q was rejected", value)
		}
	}
}

func TestLoadCandidateRejectsMissingSourceIdentity(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "package-001", "compatibility", "xccdf-1.2")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	data := []byte(`{"format":"scap-ng-tools/xccdf-1.2-compatibility/3","benchmark":{"id":"b","rules":[]}}`)
	if err := os.WriteFile(filepath.Join(dir, "metadata-001.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCandidate(root); err == nil {
		t.Fatal("missing source SHA was accepted")
	}
}

func TestLoadCandidateRejectsPipelineLabelInBenchmarkIdentity(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "package-001", "compatibility", "xccdf-1.2")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	data := []byte(`{"format":"scap-ng-tools/xccdf-1.2-compatibility/3","source_sha256":"source","benchmark":{"id":"benchmark-direct slice","rules":[]}}`)
	if err := os.WriteFile(filepath.Join(dir, "metadata-001.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCandidate(root); err == nil {
		t.Fatal("pipeline label in Benchmark identity was accepted")
	}
}
