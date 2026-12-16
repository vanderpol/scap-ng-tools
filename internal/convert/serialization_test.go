package convert

import (
	"bytes"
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

func TestNativeYAMLEmitsValidTabContainingString(t *testing.T) {
	document := map[string]any{"benchmark": map[string]any{"metadata": "first\n\t\n\t\t\nlast\n"}}
	data, err := marshalNativeYAML(document)
	if err != nil {
		t.Fatal(err)
	}
	got, err := yamlJSONValue(data)
	if err != nil {
		t.Fatalf("generated YAML must parse: %v\n%s", err, data)
	}
	wantJSON, err := canonicalJSONValue(document)
	if err != nil {
		t.Fatal(err)
	}
	gotJSON, err := canonicalJSONValue(got)
	if err != nil {
		t.Fatal(err)
	}
	var wantValue, gotValue any
	if err := json.Unmarshal(wantJSON, &wantValue); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(gotJSON, &gotValue); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(wantValue, gotValue) {
		t.Fatalf("YAML changed tab-containing string: want=%#v got=%#v", wantValue, gotValue)
	}
	if bytes.Contains(data, []byte("\n\t")) {
		t.Fatalf("generated YAML retains literal tab after a line break: %q", data)
	}
}
