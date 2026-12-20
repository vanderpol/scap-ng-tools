package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKindForPathRejectsUnknownNativeDocument(t *testing.T) {
	if got, err := kindForPath("package-001/native/unknown.json"); err == nil || got != "" {
		t.Fatalf("kind=%q err=%v", got, err)
	}
	for path, want := range map[string]string{
		"native/assessment-example.json":                          "assessment",
		"native/assessment-example-manual-assessment.json":        "assessment",
		"native/rule-example.json":                                "rule",
		"native/benchmark-example.json":                           "benchmark",
		"native/applicability-example.json":                       "applicability",
		"native/applicability-assessment-example-assessment.json": "assessment",
		"native/assessment-example.yaml":                          "assessment",
		"native/rule-example.yml":                                 "rule",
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

func TestParseJSONPreservesIntegerLexemesAboveFloatPrecision(t *testing.T) {
	raw := []byte(`{"assessment":{"id":"a","i31":2147483647,"u32":4294967295,"i53":9007199254740991,"two53":9007199254740992,"above53":9007199254740993,"i63":9223372036854775807,"max_qword":18446744073709551615,"negative":-9223372036854775808}}`)
	document, err := parseNativeDocument(raw, "assessment-a.json")
	if err != nil {
		t.Fatal(err)
	}
	assessment := document["assessment"].(map[string]any)
	wants := map[string]string{
		"i31": "2147483647", "u32": "4294967295", "i53": "9007199254740991",
		"two53": "9007199254740992", "above53": "9007199254740993",
		"i63": "9223372036854775807", "max_qword": "18446744073709551615",
		"negative": "-9223372036854775808",
	}
	for key, want := range wants {
		if got := assessment[key].(json.Number).String(); got != want {
			t.Errorf("%s=%q, want %q; integer was rounded or coerced", key, got, want)
		}
	}
}

func TestParseYAMLPreservesIntegerTypesAndRejectsNonStringKeys(t *testing.T) {
	raw := []byte("assessment:\n  id: a\n  value: 9007199254740993\n  max_qword: 18446744073709551615\n")
	document, err := parseNativeDocument(raw, "assessment-a.yaml")
	if err != nil {
		t.Fatal(err)
	}
	assessment := document["assessment"].(map[string]any)
	if got := assessment["value"].(json.Number).String(); got != "9007199254740993" {
		t.Fatalf("value=%q; YAML integer was rounded or coerced", got)
	}
	if got := assessment["max_qword"].(json.Number).String(); got != "18446744073709551615" {
		t.Fatalf("max_qword=%q; uint64 boundary was not retained", got)
	}

	_, err = parseNativeDocument([]byte("assessment:\n  id: a\n  ? 1\n  : invalid\n"), "assessment-a.yaml")
	if err == nil || !strings.Contains(err.Error(), "non-string type") {
		t.Fatalf("non-string YAML key was accepted: %v", err)
	}
}

func TestParseJSONRejectsTrailingValue(t *testing.T) {
	_, err := parseNativeDocument([]byte(`{"assessment":{"id":"a"}} {"assessment":{"id":"b"}}`), "assessment-a.json")
	if err == nil || !strings.Contains(err.Error(), "multiple JSON values") {
		t.Fatalf("trailing JSON value was accepted: %v", err)
	}
}

func TestParseJSONRejectsDuplicateObjectKeys(t *testing.T) {
	_, err := parseNativeDocument([]byte(`{"assessment":{"id":"a","id":"b"}}`), "assessment-a.json")
	if err == nil || !strings.Contains(err.Error(), "duplicate JSON object key") {
		t.Fatalf("duplicate JSON key was accepted: %v", err)
	}
}

func TestValidatePackageReferencesRejectsDanglingAssessment(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "package-001", "native", "rule-example.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"rule":{"id":"rule-example","assessment_choices":{"source":{"assessment":"missing-assessment"}}}}`)
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	err := validateReferenceClosure([]job{{path: path, rel: "package-001/native/rule-example.json", kind: "rule"}})
	if err == nil || !strings.Contains(err.Error(), "missing Assessment reference") {
		t.Fatalf("dangling Assessment was accepted: %v", err)
	}
}

func TestValidatePackageReferencesAcceptsApplicabilityAssessmentClosure(t *testing.T) {
	root := t.TempDir()
	catalogPath := filepath.Join(root, "package-001", "native", "applicability-example.json")
	assessmentPath := filepath.Join(root, "package-001", "native", "assessment-example.json")
	for _, path := range []string{catalogPath, assessmentPath} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(catalogPath, []byte(`{"applicability":{"id":"catalog-a","conditions":{"condition-a":{"assessment":"assessment-a"}}}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(assessmentPath, []byte(`{"assessment":{"id":"assessment-a"}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := validateReferenceClosure([]job{
		{path: catalogPath, rel: "package-001/native/applicability-example.json", kind: "applicability"},
		{path: assessmentPath, rel: "package-001/native/assessment-example.json", kind: "assessment"},
	}); err != nil {
		t.Fatal(err)
	}
}

func TestMarshalYAMLPreservesIntegerLexemes(t *testing.T) {
	document := map[string]any{"assessment": map[string]any{
		"id":    "assessment-a",
		"value": json.Number("10737418240"),
		"large": json.Number("18446744073709551615"),
	}}
	data, err := marshalNativeDocument(document, "assessment-a.yaml")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseNativeDocument(data, "assessment-a.yaml")
	if err != nil {
		t.Fatal(err)
	}
	assessment := parsed["assessment"].(map[string]any)
	for key, want := range map[string]string{"value": "10737418240", "large": "18446744073709551615"} {
		got, ok := assessment[key].(json.Number)
		if !ok || got.String() != want {
			t.Fatalf("%s=%#v, want integer lexical %q", key, assessment[key], want)
		}
	}
}

func TestMarshalNativeDocumentPreservesTabsInStringContent(t *testing.T) {
	document := map[string]any{"assessment": map[string]any{
		"id":   "assessment-tabs",
		"text": "first\n\t\n  \tvalue\nlast",
	}}
	data, err := marshalNativeDocument(document, "assessment-tabs.yaml")
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseNativeDocument(data, "assessment-tabs.yaml")
	if err != nil {
		t.Fatalf("generated YAML must parse: %v\n%s", err, data)
	}
	got := parsed["assessment"].(map[string]any)["text"]
	if got != document["assessment"].(map[string]any)["text"] {
		t.Fatalf("generated YAML changed tab-containing text: got=%q", got)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "\t") {
			t.Fatalf("generated YAML contains a tab in indentation: %q", line)
		}
	}
}

func TestSharedAssessmentPathIsRecognizedOnlyForAuthoringDiscovery(t *testing.T) {
	if got, err := kindForPath("shared/assessments/file-check-a1b2c3d4.assessment.yaml"); err != nil || got != "assessment" {
		t.Fatalf("shared Assessment kind=%q err=%v", got, err)
	}
	root := t.TempDir()
	shared := filepath.Join(root, "shared", "assessments", "file-check-a1b2c3d4.assessment.yaml")
	if err := os.MkdirAll(filepath.Dir(shared), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(shared, []byte("assessment:\n  id: ng-shared-file-check-a1b2c3d4\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, jobs, err := discover(root, false); err != nil || len(jobs) != 0 {
		t.Fatalf("package discovery included shared authoring document: jobs=%v err=%v", jobs, err)
	}
	if _, jobs, err := discover(root, true); err != nil || len(jobs) != 1 || jobs[0].kind != "assessment" {
		t.Fatalf("authoring discovery missed shared Assessment: jobs=%v err=%v", jobs, err)
	}
}
