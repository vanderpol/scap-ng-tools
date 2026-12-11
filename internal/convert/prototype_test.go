package convert

import (
	"testing"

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
