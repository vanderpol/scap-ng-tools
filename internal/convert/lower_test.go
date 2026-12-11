package convert

import (
	"strings"
	"testing"

	"github.com/vanderpol/scap-ng-tools/internal/profile"
	"github.com/vanderpol/scap-ng-tools/internal/source"
)

func rpminfoMapping() map[string]profile.Mapping {
	return map[string]profile.Mapping{"linux.rpminfo": {
		Capability: "linux.rpminfo",
		Source:     profile.SourceMapping{Test: "rpminfo_test", Object: "rpminfo_object", State: "rpminfo_state"},
		Native: profile.NativeMapping{
			SelectorMap:          map[string]string{"name": "package_name"},
			StateFieldMap:        map[string]string{"name": "package_name", "version": "version"},
			CollectionParameters: map[string]profile.Parameter{"include_file_paths": {Type: "boolean", Required: true}},
		},
		MigrationCrosswalk: profile.MigrationCrosswalk{Behaviors: map[string]string{"filepaths": "object.include_file_paths"}, MaterializedDefaults: map[string]any{"behaviors.filepaths": false}},
	}}
}

func rpminfoFixture() (source.Package, source.Benchmark, source.Rule) {
	root := &source.Node{Name: "data-stream-collection", Children: []*source.Node{
		{Name: "Benchmark", Attributes: []source.Attribute{{Name: "id", Value: "xccdf.example.benchmark"}}},
		{Name: "definition", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:def:1"}}, Children: []*source.Node{
			{Name: "criteria", Children: []*source.Node{{Name: "criterion", Attributes: []source.Attribute{{Name: "test_ref", Value: "oval:example:tst:1"}}}}},
		}},
		{Name: "rpminfo_test", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:tst:1"}, {Name: "check_existence", Value: "all_exist"}}, Children: []*source.Node{
			{Name: "object", Attributes: []source.Attribute{{Name: "object_ref", Value: "oval:example:obj:1"}}},
			{Name: "state", Attributes: []source.Attribute{{Name: "state_ref", Value: "oval:example:ste:1"}}},
		}},
		{Name: "rpminfo_object", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:obj:1"}}, Children: []*source.Node{
			{Name: "name", Text: "example-package"},
			{Name: "behaviors", Attributes: []source.Attribute{{Name: "filepaths", Value: "false"}}},
		}},
		{Name: "rpminfo_state", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:ste:1"}}, Children: []*source.Node{
			{Name: "version", Text: "1.2", Attributes: []source.Attribute{{Name: "operation", Value: "less_than_or_equal"}}},
		}},
	}}
	pkg := source.Package{SourcePath: "fixture.xml", SourceSHA256: "fixture-sha", SourceTree: root}
	benchmark := source.Benchmark{ID: "xccdf.example.benchmark"}
	rule := source.Rule{ID: "SV-123", Titles: []source.Text{{Value: "Package must be current"}}, CheckRefs: []source.CheckRef{{System: "http://oval.mitre.org", Name: "oval:example:def:1"}}}
	return pkg, benchmark, rule
}

func TestLowerRuleUsesPinnedRpminfoMapping(t *testing.T) {
	pkg, benchmark, rule := rpminfoFixture()
	lowered := LowerRule(pkg, benchmark, rule, source.IndexOVAL(pkg), rpminfoMapping())
	if lowered.Document == nil || len(lowered.Documents) != 2 || lowered.Status != "converted_with_hold" {
		t.Fatalf("lowered=%#v", lowered)
	}
	test := lowered.Document.Document["assessment"].(map[string]any)["tests"].(map[string]any)
	for _, raw := range test {
		testDoc := raw.(map[string]any)
		object := testDoc["object"].(map[string]any)
		if object["package_name"].(map[string]any)["equals"] != "example-package" {
			t.Fatalf("object=%#v", object)
		}
		fields := testDoc["require"].(map[string]any)["fields"].(map[string]any)
		if fields["version"].(map[string]any)["less_than_or_equal"] != "1.2" {
			t.Fatalf("fields=%#v", fields)
		}
	}
}

func TestLowerRuleHoldsOnUnmappedStateField(t *testing.T) {
	pkg, benchmark, rule := rpminfoFixture()
	pkg.SourceTree.Children[4].Children = append(pkg.SourceTree.Children[4].Children, &source.Node{Name: "unknown_field", Text: "x", Attributes: []source.Attribute{{Name: "operation", Value: "equals"}}})
	lowered := LowerRule(pkg, benchmark, rule, source.IndexOVAL(pkg), rpminfoMapping())
	if lowered.Document != nil || lowered.Status != "held" || !strings.Contains(lowered.Reason, "absent from the pinned capability mapping") {
		t.Fatalf("lowered=%#v", lowered)
	}
}

func TestNativeIDsNeverContainPipelineLabels(t *testing.T) {
	pkg, benchmark, rule := rpminfoFixture()
	lowered := LowerRule(pkg, benchmark, rule, source.IndexOVAL(pkg), rpminfoMapping())
	id := lowered.NativeIDs[rule.ID]
	for _, label := range []string{"direct", "slice", "inventory", "unverified", "manual"} {
		if strings.Contains(id, label) {
			t.Fatalf("native ID %q contains pipeline label %q", id, label)
		}
	}
}

func TestLowerRuleHoldsOnInvalidTypedLiteral(t *testing.T) {
	pkg, benchmark, rule := rpminfoFixture()
	pkg.SourceTree.Children[4].Children[0].Attributes = append(pkg.SourceTree.Children[4].Children[0].Attributes, source.Attribute{Name: "datatype", Value: "integer"})
	pkg.SourceTree.Children[4].Children[0].Text = "not-an-integer"
	lowered := LowerRule(pkg, benchmark, rule, source.IndexOVAL(pkg), rpminfoMapping())
	if lowered.Document != nil || lowered.Status != "held" || !strings.Contains(lowered.Reason, "invalid integer literal") {
		t.Fatalf("lowered=%#v", lowered)
	}
}
