package convert

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/vanderpol/scap-ng-tools/internal/source"
)

func TestNativeYAMLIsDeterministicAndDataEquivalent(t *testing.T) {
	document := map[string]any{
		"assessment": map[string]any{
			"id":      "assessment-example",
			"version": 1,
			"tests":   []any{map[string]any{"id": "test-example", "values": []any{"a", "b"}}},
		},
		// This struct has json omitempty fields. YAML must not marshal it
		// directly or it will diverge from the authoritative JSON model.
		"benchmark": map[string]any{"statuses": []source.Status{{Value: "draft", Attributes: []source.Attribute{{Name: "role", Value: "source"}}}}},
	}
	first, err := marshalNativeYAML(document)
	if err != nil {
		t.Fatal(err)
	}
	second, err := marshalNativeYAML(document)
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatalf("YAML serialization is not deterministic:\n%s\n%s", first, second)
	}
	decoded, err := yamlJSONValue(first)
	if err != nil {
		t.Fatal(err)
	}
	want, err := canonicalJSONValue(document)
	if err != nil {
		t.Fatal(err)
	}
	got, err := canonicalJSONValue(decoded)
	if err != nil {
		t.Fatal(err)
	}
	var wantValue, gotValue any
	if err := json.Unmarshal(want, &wantValue); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(got, &gotValue); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(wantValue, gotValue) {
		t.Fatalf("YAML data differs from JSON: want=%#v got=%#v", wantValue, gotValue)
	}
}

func TestNativeYAMLPreservesLeadingNewlineStrings(t *testing.T) {
	document := map[string]any{"assessment": map[string]any{"query": "\nSELECT 1"}}
	data, err := marshalNativeYAML(document)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := yamlJSONValue(data)
	if err != nil {
		t.Fatal(err)
	}
	query := decoded.(map[string]any)["assessment"].(map[string]any)["query"]
	if query != "\nSELECT 1" {
		t.Fatalf("leading newline was not preserved: got %q", query)
	}
}

func TestWriteNativeDocumentPairEmitsJSONAndYAML(t *testing.T) {
	dir := t.TempDir()
	native := NativeDocument{Path: "assessments/assessment-example.json", Document: map[string]any{"assessment": map[string]any{"id": "assessment-example"}}}
	if err := writeNativeDocumentPair(dir, native); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"assessment-example.json", "assessment-example.yaml"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("missing %s: %v", name, err)
		}
	}
}
