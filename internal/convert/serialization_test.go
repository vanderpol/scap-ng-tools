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

func TestNativeYAMLPreservesLeadingNewlineInMultilineSourceScalar(t *testing.T) {
	// SQL Server source text commonly begins with a formatting newline. The
	// YAML presentation must retain it exactly; otherwise JSON/YAML pairs with
	// the same native ID are not semantically equivalent at package admission.
	document := map[string]any{
		"assessment": map[string]any{
			"id": "assessment-sql-leading-newline",
			"tests": []any{map[string]any{
				"id": "test-sql",
				"object": map[string]any{"sql": map[string]any{
					"equals": "\nDECLARE @xplist AS TABLE\n(\n       xp_name sysname\n)",
				}},
			}},
		},
	}
	data, err := marshalNativeYAML(document)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := yamlJSONValue(data)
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
		t.Fatalf("leading newline was not preserved: want=%#v got=%#v; YAML:\n%s", wantValue, gotValue, data)
	}
}

func TestNativeYAMLPreservesJSONNumberRepresentation(t *testing.T) {
	document := map[string]any{
		"assessment": map[string]any{
			"id": "assessment-number-fidelity",
			"tests": []any{map[string]any{
				"id": "test-number",
				"require": map[string]any{"fields": map[string]any{
					"threshold": map[string]any{"greater_than_or_equal": float64(4000000)},
				}},
			}},
		},
	}
	data, err := marshalNativeYAML(document)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := yamlJSONValue(data)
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
		t.Fatalf("JSON number representation was not preserved: want=%#v got=%#v; YAML:\n%s", wantValue, gotValue, data)
	}
}
