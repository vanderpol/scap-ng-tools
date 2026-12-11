package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestKindForPathRejectsUnknownNativeDocument(t *testing.T) {
	if got, err := kindForPath("package-001/native/unknown.json"); err == nil || got != "" {
		t.Fatalf("kind=%q err=%v", got, err)
	}
	for path, want := range map[string]string{
		"native/assessment-example.json":                   "assessment",
		"native/assessment-example-manual-assessment.json": "assessment",
		"native/rule-example.json":                         "rule",
		"native/benchmark-example.json":                    "benchmark",
		"native/applicability-example.json":                "applicability",
		"native/assessment-example.yaml":                   "assessment",
		"native/rule-example.yml":                          "rule",
	} {
		if got, err := kindForPath(path); err != nil || got != want {
			t.Errorf("%s: kind=%q err=%v", path, got, err)
		}
	}
}

func TestCanonicalJSONIsIdempotent(t *testing.T) {
	value := map[string]any{"z": float64(1), "a": map[string]any{"b": true, "a": "x"}}
	a, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	a = append(a, '\n')
	var roundTrip map[string]any
	if err := json.Unmarshal(a, &roundTrip); err != nil {
		t.Fatal(err)
	}
	b, err := json.MarshalIndent(roundTrip, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	if string(a) != string(b) {
		t.Fatalf("not idempotent:\n%s\n%s", a, b)
	}
	if !strings.Contains(string(a), "\"a\"") || strings.Index(string(a), "\"a\"") > strings.Index(string(a), "\"z\"") {
		t.Fatalf("JSON keys were not canonicalized: %s", a)
	}
}
