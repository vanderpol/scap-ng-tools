package yamlutil

import (
	"encoding/json"
	"reflect"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestMarshalJSONModelPreservesTabOnlyLines(t *testing.T) {
	input := []byte(`{"text":"\n\t\n\t\n"}`)
	data, err := MarshalJSONModel(input)
	if err != nil {
		t.Fatal(err)
	}
	var got any
	if err := yaml.Unmarshal(data, &got); err != nil {
		t.Fatalf("generated YAML must parse: %v\n%s", err, data)
	}
	gotJSON, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var wantValue, gotValue any
	if err := json.Unmarshal(input, &wantValue); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(gotJSON, &gotValue); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(wantValue, gotValue) {
		t.Fatalf("YAML changed string contents: want=%#v got=%#v", wantValue, gotValue)
	}
	if string(data) != "text: \"\\n\\t\\n\\t\\n\"\n" {
		t.Fatalf("tab-containing scalar was not safely quoted: %q", data)
	}
}

func TestMarshalJSONModelPreservesNonblankTabs(t *testing.T) {
	input := []byte(`{"text":"\tvalue\n  \tvalue\n"}`)
	data, err := MarshalJSONModel(input)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := yaml.Unmarshal(data, &got); err != nil {
		t.Fatalf("generated YAML must parse: %v\n%s", err, data)
	}
	if got["text"] != "\tvalue\n  \tvalue\n" {
		t.Fatalf("nonblank tabs changed: %q", got["text"])
	}
}
