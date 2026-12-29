package convert

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vanderpol/scap-ng-tools/internal/profile"
	"github.com/vanderpol/scap-ng-tools/internal/source"
)

func TestEntityLinksPreserveSourceIdentityWithoutSyntheticIDs(t *testing.T) {
	benchmark := source.Benchmark{ID: "xccdf.example.benchmark", Rules: []source.Rule{{ID: "xccdf.example.rule", CheckRefs: []source.CheckRef{{System: "oval", Name: "oval:example:def:1"}}}}}
	pkg := source.Package{SourcePath: "source.xml", SourceSHA256: "sha", SourceEntities: []source.SourceEntity{{XMLName: "Benchmark", ID: benchmark.ID}, {XMLName: "Rule", ID: benchmark.Rules[0].ID}}}
	links := entityLinks(pkg, benchmark)
	if len(links) != 3 {
		t.Fatalf("links=%d, want benchmark/rule/check", len(links))
	}
	for _, link := range links {
		if link.NativeID != nil {
			t.Fatalf("synthetic native ID for %#v", link)
		}
		if link.SourceID == "direct slice" || link.SourceID == "inventory" || link.SourceID == "unverified" {
			t.Fatalf("pipeline label used as identity: %#v", link)
		}
	}
}

func TestEntityLinksPreserveRuleElementVersion(t *testing.T) {
	benchmark := source.Benchmark{ID: "xccdf.example.benchmark"}
	pkg := source.Package{SourcePath: "source.xml", SourceSHA256: "sha", SourceEntities: []source.SourceEntity{{XMLName: "Rule", ID: "xccdf.example.rule", VersionValue: "RULE-7"}}}
	links := entityLinks(pkg, benchmark)
	if len(links) != 1 || links[0].SourceVersionValue != "RULE-7" {
		t.Fatalf("links=%#v", links)
	}
}

func TestEntityKindRecognizesOVALFamilies(t *testing.T) {
	tests := map[string]string{"textfilecontent54_test": "test", "textfilecontent54_object": "object", "textfilecontent54_state": "state", "external_variable": "variable"}
	for name, want := range tests {
		if got := entityKind(name); got != want {
			t.Errorf("entityKind(%q)=%q, want %q", name, got, want)
		}
	}
}

func TestCountHeldRecordsIsAnExplicitStrictGate(t *testing.T) {
	records := []Record{{Status: "converted_with_hold"}, {Status: "held"}, {Status: "held"}}
	if got := countHeldRecords(records); got != 2 {
		t.Fatalf("held=%d", got)
	}
}

func TestHoldClassIsConservativeAndExplicit(t *testing.T) {
	cases := map[string]string{
		"independent.sql source Object context=\"instance\" conflicts with database selector":               "unsupported-source-construct",
		"no pinned capability mapping for OVAL Test \"accesstoken_test\"":                                   "deprecated-source-construct",
		"no pinned capability mapping for OVAL Test \"wmi_test\"":                                           "deprecated-source-construct",
		"no pinned capability mapping for OVAL Test \"user_test\"":                                          "deprecated-source-construct",
		"linux.rpmverifyfile behavior \"nomd5\" is absent":                                                  "deprecated-source-construct",
		"source ID is duplicated":                                                                           "source-invalid",
		"OVAL Test has no object_ref":                                                                       "source-invalid",
		"OVAL variable Object has no var_ref":                                                               "source-invalid",
		"source-invalid: OVAL Test requires Object":                                                         "source-invalid",
		"no pinned capability mapping for OVAL Test":                                                        "schema-mapping-gap",
		"OVAL external Variable has no XCCDF check-export/Input binding":                                    "source-binding-gap",
		"OVAL object_component record_field is not represented":                                             "unsupported-source-construct",
		"Registry value field \"value\" has a string operand but its type guard is not statically resolved": "unsupported-source-construct",
		"OVAL State record field \"value\" is not supported in a Set filter":                                "unsupported-source-construct",
		"datatype compatibility for field \"value\" requires a profiled state_operator; got \"or\"":         "schema-mapping-gap",
	}
	deprecated := map[string]bool{"accesstoken_test": true, "wmi_test": true, "wmi_object": true, "user_test": true, "nomd5": true}
	for reason, want := range cases {
		if got := holdClass("held", reason, deprecated); got != want {
			t.Errorf("holdClass(%q)=%q, want %q", reason, got, want)
		}
	}
	if got := holdClass("converted_with_hold", "no pinned capability mapping", deprecated); got != "" {
		t.Fatalf("converted status got hold class %q", got)
	}
}

func TestSummarizeReportsExplicitHoldClasses(t *testing.T) {
	result := Result{Records: []Record{
		{Status: "held", HoldClass: "source-invalid"},
		{Status: "held", HoldClass: "source-invalid"},
		{Status: "held", HoldClass: "deprecated-source-construct"},
		{Status: "converted_with_hold"},
	}}
	summary := summarize(result)
	if summary.HeldCount != 3 {
		t.Fatalf("held=%d", summary.HeldCount)
	}
	if summary.HoldClassCounts["source-invalid"] != 2 || summary.HoldClassCounts["deprecated-source-construct"] != 1 {
		t.Fatalf("hold counts=%#v", summary.HoldClassCounts)
	}
}

func TestSourceRuleRefsPreserveBoundedOVALClosure(t *testing.T) {
	pkg := source.Package{SourceTree: &source.Node{Name: "oval_definitions", Children: []*source.Node{
		{Name: "definition", Attributes: []source.Attribute{{Name: "id", Value: "oval:def:1"}}, Children: []*source.Node{
			{Name: "criteria", Children: []*source.Node{{Name: "criterion", Attributes: []source.Attribute{{Name: "test_ref", Value: "oval:test:1"}}}}},
		}},
		{Name: "shellcommand_test", Attributes: []source.Attribute{{Name: "id", Value: "oval:test:1"}}, Children: []*source.Node{
			{Name: "object", Attributes: []source.Attribute{{Name: "object_ref", Value: "oval:obj:1"}}},
			{Name: "state", Attributes: []source.Attribute{{Name: "state_ref", Value: "oval:state:1"}}},
		}},
		{Name: "shellcommand_object", Attributes: []source.Attribute{{Name: "id", Value: "oval:obj:1"}}, Children: []*source.Node{
			{Name: "command", Attributes: []source.Attribute{{Name: "var_ref", Value: "oval:var:1"}}},
			{Name: "set", Children: []*source.Node{{Name: "object_reference", Text: "oval:obj:1"}, {Name: "filter", Text: "oval:state:1"}}},
		}},
		{Name: "shellcommand_state", Attributes: []source.Attribute{{Name: "id", Value: "oval:state:1"}}},
		{Name: "constant_variable", Attributes: []source.Attribute{{Name: "id", Value: "oval:var:1"}}},
	}}}
	refs := sourceRuleRefs(source.Rule{CheckRefs: []source.CheckRef{{System: "oval", Name: "oval:def:1"}}}, source.IndexOVAL(pkg))
	if got, want := refs.CheckIDs, []string{"oval:def:1"}; !equalStrings(got, want) {
		t.Fatalf("checks=%v want %v", got, want)
	}
	if got, want := refs.DefinitionIDs, []string{"oval:def:1"}; !equalStrings(got, want) {
		t.Fatalf("definitions=%v want %v", got, want)
	}
	if got, want := refs.TestIDs, []string{"oval:test:1"}; !equalStrings(got, want) {
		t.Fatalf("tests=%v want %v", got, want)
	}
	if got, want := refs.ObjectIDs, []string{"oval:obj:1"}; !equalStrings(got, want) {
		t.Fatalf("objects=%v want %v", got, want)
	}
	if got, want := refs.StateIDs, []string{"oval:state:1"}; !equalStrings(got, want) {
		t.Fatalf("states=%v want %v", got, want)
	}
	if got, want := refs.VariableIDs, []string{"oval:var:1"}; !equalStrings(got, want) {
		t.Fatalf("variables=%v want %v", got, want)
	}
}

func equalStrings(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func TestCompatibilitySidecarUsesBenchmarkSubtreeAndCompactEntityIndex(t *testing.T) {
	benchmarkTree := &source.Node{Name: "Benchmark", Children: []*source.Node{{Name: "metadata"}}}
	packageTree := &source.Node{Name: "data-stream-collection", Children: []*source.Node{{Name: "component"}}}
	pkg := source.Package{
		SourcePath:     "source.zip",
		SourceSHA256:   "source-sha",
		XMLSHA256:      "xml-sha",
		XMLMembers:     []string{"source.xml"},
		SourceDocument: source.DocumentInfo{XMLName: "data-stream-collection"},
		SourceTree:     packageTree,
		SourceEntities: []source.SourceEntity{{XMLName: "shellcommand_test", ID: "oval:example:tst:1"}},
	}
	b := source.Benchmark{ID: "xccdf.example.benchmark", SourceTree: benchmarkTree}
	sidecar := makeCompatibilitySidecar(pkg, b, "partial", nil, nil, "profile-digest")
	if sidecar.Format != "scap-ng-tools/xccdf-1.2-compatibility/3" {
		t.Fatalf("format=%q", sidecar.Format)
	}
	if sidecar.SourceTree != benchmarkTree || sidecar.SourceTree.Name != "Benchmark" {
		t.Fatalf("source tree=%#v", sidecar.SourceTree)
	}
	if len(sidecar.SourceEntities) != 1 || sidecar.SourceEntities[0].XMLName != "shellcommand_test" {
		t.Fatalf("entities=%#v", sidecar.SourceEntities)
	}
}

type failingNativeValidator struct{}

func (failingNativeValidator) ValidateKind(kind string, document map[string]any) error {
	return fmt.Errorf("adversarial validation failure for %s", kind)
}

func TestRunPipelineAtomicValidationFailureEmitsNoAssociatedDocuments(t *testing.T) {
	dir := t.TempDir()
	sourcePath := filepath.Join(dir, "source.xml")
	xml := `<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="xccdf.example.benchmark"><title>Example</title><Rule id="xccdf.example.rule"><title>Example Rule</title><check system="http://scap.nist.gov/schema/ocil/2"><check-content-ref name="ocil:example:questionnaire:1"/><check-content>perform the manual check</check-content></check></Rule></Benchmark>`
	if err := os.WriteFile(sourcePath, []byte(xml), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	err := RunWithOptions([]string{sourcePath}, profile.Loaded{}, out, 1, Options{validatorOverride: failingNativeValidator{}})
	if err != nil {
		t.Fatal(err)
	}
	inventory, err := os.ReadFile(filepath.Join(out, "package-001", "source-inventory.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(inventory), `"status": "held"`) || !strings.Contains(string(inventory), "atomic Rule/Assessment emission failed") {
		t.Fatalf("pipeline did not retain atomic validation hold: %s", inventory)
	}
	if _, err := os.Stat(filepath.Join(out, "package-001", "native")); !os.IsNotExist(err) {
		t.Fatalf("associated native documents were emitted after validation failure: err=%v", err)
	}
}

func TestReferenceClosureRejectsDanglingApplicabilityAndAssessmentReferences(t *testing.T) {
	docs := []NativeDocument{{Kind: "rule", Path: "rules/r.json", Document: map[string]any{"rule": map[string]any{
		"applicability":      map[string]any{"condition": "missing-condition"},
		"assessment_choices": map[string]any{"source": map[string]any{"assessment": "missing-assessment"}},
	}}}}
	if err := validateReferenceClosure(docs); err == nil || !strings.Contains(err.Error(), "missing applicability condition") {
		t.Fatalf("expected dangling condition hold, got %v", err)
	}
	docs[0].Document["rule"].(map[string]any)["applicability"] = nil
	if err := validateReferenceClosure(docs); err == nil || !strings.Contains(err.Error(), "missing Assessment reference") {
		t.Fatalf("expected dangling assessment hold, got %v", err)
	}
}

func TestReferenceClosureAcceptsCompleteApplicabilityDocumentSet(t *testing.T) {
	docs := []NativeDocument{
		{Kind: "applicability", Path: "applicability/c.json", Document: map[string]any{"applicability": map[string]any{"id": "catalog", "conditions": map[string]any{"condition": map[string]any{}}}}},
		{Kind: "assessment", Path: "assessments/a.json", Document: map[string]any{"assessment": map[string]any{"id": "assessment"}}},
		{Kind: "benchmark", Path: "benchmarks/b.json", Document: map[string]any{"benchmark": map[string]any{"applicability_catalog": "catalog", "platform": map[string]any{"applicability": map[string]any{"condition": "condition"}}}}},
		{Kind: "rule", Path: "rules/r.json", Document: map[string]any{"rule": map[string]any{"applicability": map[string]any{"condition": "condition"}, "assessment_choices": map[string]any{"source": map[string]any{"assessment": "assessment"}}}}},
	}
	if err := validateReferenceClosure(docs); err != nil {
		t.Fatal(err)
	}
}
