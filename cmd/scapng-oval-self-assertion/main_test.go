package main

import (
	"strings"
	"testing"

	"github.com/vanderpol/scap-ng-tools/internal/convert"
)

func TestBuildSourceTracePublishesConverterTestBindings(t *testing.T) {
	result := convert.StandaloneOVALResult{
		SourcePath: "fixture.xml", SourceSHA256: strings.Repeat("a", 64),
		SourceRuleHashes: map[string]string{"oval:def:1": strings.Repeat("b", 64)},
		Documents: []convert.NativeDocument{
			{Kind: "assessment", SourceRule: "oval:def:1", Document: map[string]any{"assessment": map[string]any{"id": "assessment-1"}}},
			{Kind: "rule", SourceRule: "oval:def:1", Document: map[string]any{"rule": map[string]any{"id": "rule-1"}}},
		},
		TestBindings: []convert.SourceTestBinding{{
			SourceDefinition: "oval:def:1", SourceTest: "oval:tst:1", NativeTest: "test-1", NativeTests: []string{"test-1"},
			SourceObject: "oval:obj:1", SourceStates: []string{"oval:ste:1"},
		}},
	}
	trace, err := buildSourceTrace(result)
	if err != nil {
		t.Fatal(err)
	}
	if len(trace.ConverterTrace.TestBindings) != 1 || trace.ConverterTrace.TestBindings[0].SourceTest != "oval:tst:1" {
		t.Fatalf("trace=%#v", trace)
	}
}

func TestBuildSourceTraceRejectsMissingConverterTestBindings(t *testing.T) {
	result := convert.StandaloneOVALResult{
		SourcePath: "fixture.xml", SourceSHA256: strings.Repeat("a", 64),
		SourceRuleHashes: map[string]string{"oval:def:1": strings.Repeat("b", 64)},
		Documents: []convert.NativeDocument{
			{Kind: "assessment", SourceRule: "oval:def:1", Document: map[string]any{"assessment": map[string]any{"id": "assessment-1"}}},
			{Kind: "rule", SourceRule: "oval:def:1", Document: map[string]any{"rule": map[string]any{"id": "rule-1"}}},
		},
	}
	if _, err := buildSourceTrace(result); err == nil || !strings.Contains(err.Error(), "no source Test bindings") {
		t.Fatalf("expected missing binding rejection, got %v", err)
	}
}
