package convert

import (
	"reflect"
	"testing"

	"github.com/vanderpol/scap-ng-tools/internal/source"
)

func TestSourceVariableDatatypeOverridesArePinnedToWUAIdentity(t *testing.T) {
	const sha = "e593f5c5c2b4ec09390ec8c8c2a907084714f79707a71b15e9880f532da2f26b"
	want := map[string]string{"oval:navy.navwar.niwcatlantic.scc.windows.update:var:4": "boolean"}
	got := sourceVariableDatatypeOverrides(`/source/windows/win-def_wuaupdatesearcher_test.xml`, sha)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("overrides=%#v, want %#v", got, want)
	}
	if got := sourceVariableDatatypeOverrides(`/source/windows/win-def_wuaupdatesearcher_test.xml`, "different"); got != nil {
		t.Fatalf("different source hash received override: %#v", got)
	}
	if got := sourceVariableDatatypeOverrides(`/source/windows/other.xml`, sha); got != nil {
		t.Fatalf("different source path received override: %#v", got)
	}
}

func TestVariableLowererNormalizesPinnedBooleanLexicalValues(t *testing.T) {
	const variableID = "oval:navy.navwar.niwcatlantic.scc.windows.update:var:4"
	node := &source.Node{Name: "constant_variable", Attributes: []source.Attribute{
		{Name: "id", Value: variableID}, {Name: "datatype", Value: "string"},
	}, Children: []*source.Node{
		{Name: "value", Text: "0"}, {Name: "value", Text: "1"},
	}}
	v := &variableLowerer{
		index:             source.OVALIndex{Variables: map[string]*source.Node{variableID: node}},
		declarations:      map[string]any{},
		resolving:         map[string]bool{},
		datatypeOverrides: map[string]string{variableID: "boolean"},
	}
	name, err := v.lower(variableID)
	if err != nil {
		t.Fatal(err)
	}
	declaration := v.declarations[name].(map[string]any)
	literal := declaration["expression"].(map[string]any)["literal"].(map[string]any)
	if got := literal["datatype"]; got != "boolean" {
		t.Fatalf("datatype=%#v", got)
	}
	if got := literal["value"]; !reflect.DeepEqual(got, []any{false, true}) {
		t.Fatalf("values=%#v, want [false true]", got)
	}
}
