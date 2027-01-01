package convert

import (
	"reflect"
	"regexp"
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
	root := &source.Node{Name: "Benchmark", Children: []*source.Node{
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

func TestNativeVariableDatatypeUsesCanonicalProfileTokens(t *testing.T) {
	tests := map[string]string{
		"int": "integer", "long": "integer", "unsigned_int": "integer", "unsigned_long": "integer",
		"evr_string": "rpm_evr", "debian_evr_string": "debian_evr",
		"ipv4_address": "ipv4", "ipv6_address": "ipv6",
		"string": "string", "version": "version",
	}
	for source, want := range tests {
		if got := nativeVariableDatatype(source); got != want {
			t.Fatalf("nativeVariableDatatype(%q)=%q, want %q", source, got, want)
		}
	}
}

func TestCollectionParameterDefaultUsesBehaviorCrosswalk(t *testing.T) {
	mapping := profile.Mapping{
		Capability: "linux.rpmverifyfile",
		Native: profile.NativeMapping{
			CollectionParameters: map[string]profile.Parameter{"skip_capabilities": {Type: "boolean", Required: true}},
		},
		MigrationCrosswalk: profile.MigrationCrosswalk{
			Behaviors: map[string]string{"nocaps": "object.skip_capabilities"},
		},
	}
	variables := &variableLowerer{sourceDefaults: &source.OVALSchemaDefaults{UniqueAttributeDefaults: map[string]string{"nocaps": "false"}}}
	got, ok, err := collectionParameterDefault(mapping, "skip_capabilities", mapping.Native.CollectionParameters["skip_capabilities"], variables)
	if err != nil || !ok || got != false {
		t.Fatalf("default=%#v ok=%v err=%v", got, ok, err)
	}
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

func TestLowerRuleLowersObjectSetWithoutFlattening(t *testing.T) {
	pkg, benchmark, rule := rpminfoFixture()
	object := pkg.SourceTree.Children[3]
	object.Children = []*source.Node{{Name: "set", Attributes: []source.Attribute{{Name: "set_operator", Value: "UNION"}}, Children: []*source.Node{
		{Name: "object_reference", Text: "oval:example:obj:2"},
		{Name: "object_reference", Text: "oval:example:obj:3"},
	}}}
	pkg.SourceTree.Children = append(pkg.SourceTree.Children,
		&source.Node{Name: "rpminfo_object", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:obj:2"}}, Children: []*source.Node{{Name: "name", Text: "one"}}},
		&source.Node{Name: "rpminfo_object", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:obj:3"}}, Children: []*source.Node{{Name: "name", Text: "two"}}},
	)
	lowered := LowerRule(pkg, benchmark, rule, source.IndexOVAL(pkg), rpminfoMapping())
	if lowered.Document == nil {
		t.Fatalf("lowered=%#v", lowered)
	}
	for _, raw := range lowered.Document.Document["assessment"].(map[string]any)["tests"].(map[string]any) {
		object := raw.(map[string]any)["object"].(map[string]any)
		set := object["set"].(map[string]any)
		if set["operator"] != "union" || len(set["operands"].([]any)) != 2 {
			t.Fatalf("set=%#v", set)
		}
	}
}

func TestLowerRulePreservesConstantVariableReference(t *testing.T) {
	pkg, benchmark, rule := rpminfoFixture()
	pkg.SourceTree.Children[3].Children[0].Attributes = []source.Attribute{{Name: "var_ref", Value: "oval:example:var:1"}}
	pkg.SourceTree.Children = append(pkg.SourceTree.Children, &source.Node{Name: "constant_variable", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:var:1"}, {Name: "datatype", Value: "string"}}, Children: []*source.Node{{Name: "value", Text: "example-package"}}})
	lowered := LowerRule(pkg, benchmark, rule, source.IndexOVAL(pkg), rpminfoMapping())
	if lowered.Document == nil {
		t.Fatalf("lowered=%#v", lowered)
	}
	assessment := lowered.Document.Document["assessment"].(map[string]any)
	variables := assessment["variables"].(map[string]any)
	if len(variables) != 1 {
		t.Fatalf("variables=%#v", variables)
	}
	for _, raw := range assessment["tests"].(map[string]any) {
		object := raw.(map[string]any)["object"].(map[string]any)
		if _, ok := object["package_name"].(map[string]any)["equals"].(map[string]any)["variable"]; !ok {
			t.Fatalf("object=%#v", object)
		}
	}
}

func compatibilityRule(guards []string, bits int) profile.DatatypeCompatibility {
	return profile.DatatypeCompatibility{
		Field: "value", SourceDatatypes: []string{"string"}, NativeDatatype: "integer",
		GuardField: "type", GuardValues: guards, Operations: []string{"equals"},
		Parser: "canonical_unsigned_decimal", Bits: bits, StateOperators: []string{"and"},
		TestExistence:     []string{"at_least_one_exists", "one_or_more_exists"},
		GuardEntityChecks: []string{"all"}, GuardExistence: []string{"at_least_one_exists", "one_or_more_exists"},
		GuardVarChecks: []string{"all"}, ValueEntityChecks: []string{"all"},
		ValueExistence: []string{"at_least_one_exists", "one_or_more_exists"}, LiteralVariableChecks: []string{"all"},
	}
}

func registryDwordTestMapping() profile.Mapping {
	return profile.Mapping{
		Capability: "windows.registry",
		Native: profile.NativeMapping{
			StateFieldMap:       map[string]string{"type": "type", "value": "value"},
			FieldDatatypes:      map[string][]string{"value": {"string", "integer", "binary", "version"}},
			StateValueCrosswalk: map[string]string{"type": "registry_type"},
			DatatypeCompatibility: []profile.DatatypeCompatibility{
				compatibilityRule([]string{"dword", "dword_big_endian"}, 32),
			},
		},
		MigrationCrosswalk: profile.MigrationCrosswalk{
			ValueMaps: map[string]map[string]string{"registry_type": {
				"reg_dword":            "dword",
				"reg_dword_big_endian": "dword_big_endian",
				"reg_qword":            "qword",
				"reg_sz":               "string",
				"reg_binary":           "binary",
			}},
		},
	}
}

func registryDwordTestState(value *source.Node, typeValue *source.Node) (*source.Node, *variableLowerer) {
	typeNode := typeValue
	if typeNode == nil {
		typeNode = &source.Node{Name: "type", Text: "reg_dword", Attributes: []source.Attribute{{Name: "datatype", Value: "string"}}}
	}
	state := &source.Node{Name: "registry_state", Children: []*source.Node{typeNode, value}}
	root := &source.Node{Name: "oval_definitions", Children: []*source.Node{
		{Name: "constant_variable", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:var:type"}, {Name: "datatype", Value: "string"}}, Children: []*source.Node{{Name: "value", Text: "reg_dword"}}},
	}}
	index := source.IndexOVAL(source.Package{SourceTree: root})
	return state, &variableLowerer{index: index, mappings: map[string]profile.Mapping{}, declarations: map[string]any{}, resolving: map[string]bool{}}
}

func TestLowerStateNarrowsCanonicalRegistryDwordStringVariable(t *testing.T) {
	value := &source.Node{Name: "value", Attributes: []source.Attribute{{Name: "datatype", Value: "string"}, {Name: "operation", Value: "equals"}, {Name: "var_ref", Value: "oval:example:var:value"}}}
	state, variables := registryDwordTestState(value, &source.Node{Name: "type", Attributes: []source.Attribute{{Name: "datatype", Value: "string"}, {Name: "operation", Value: "equals"}, {Name: "var_ref", Value: "oval:example:var:type"}}})
	variables.index.Variables["oval:example:var:value"] = &source.Node{Name: "constant_variable", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:var:value"}, {Name: "datatype", Value: "string"}}, Children: []*source.Node{{Name: "value", Text: "0"}}}
	got, err := lowerStateWithResolverMode(state, registryDwordTestMapping(), variables, false)
	if err != nil {
		t.Fatal(err)
	}
	predicate := got["value"].(map[string]any)
	if predicate["equals"] != int64(0) {
		t.Fatalf("value predicate=%#v; source string was not narrowed to a uint32 integer", predicate)
	}
	if _, exists := predicate["value_match"]; exists {
		t.Fatalf("narrowed scalar retained Variable-only value_match: %#v", predicate)
	}
	if _, declared := variables.declarations[variables.nativeName("oval:example:var:value")]; declared {
		t.Fatalf("narrowed value variable was unnecessarily emitted: %#v", variables.declarations)
	}
}

func TestLowerStateHoldsNonCanonicalRegistryDwordString(t *testing.T) {
	value := &source.Node{Name: "value", Text: "01", Attributes: []source.Attribute{{Name: "datatype", Value: "string"}, {Name: "operation", Value: "equals"}}}
	state, variables := registryDwordTestState(value, nil)
	_, err := lowerStateWithResolverMode(state, registryDwordTestMapping(), variables, false)
	if err == nil || !strings.Contains(err.Error(), "canonical unsigned decimal literal") {
		t.Fatalf("expected fail-closed lexical hold, got %v", err)
	}
}

func TestLowerStateAcceptsRegistryDwordUint32Maximum(t *testing.T) {
	value := &source.Node{Name: "value", Text: "4294967295", Attributes: []source.Attribute{{Name: "datatype", Value: "string"}, {Name: "operation", Value: "equals"}}}
	state, variables := registryDwordTestState(value, nil)
	got, err := lowerStateWithResolverMode(state, registryDwordTestMapping(), variables, false)
	if err != nil {
		t.Fatal(err)
	}
	if got["value"].(map[string]any)["equals"] != int64(4294967295) {
		t.Fatalf("maximum DWORD was not preserved as uint32-range integer: %#v", got)
	}
}

func TestLowerStateHoldsRegistryDwordOutOfRange(t *testing.T) {
	value := &source.Node{Name: "value", Text: "4294967296", Attributes: []source.Attribute{{Name: "datatype", Value: "string"}, {Name: "operation", Value: "equals"}}}
	state, variables := registryDwordTestState(value, nil)
	_, err := lowerStateWithResolverMode(state, registryDwordTestMapping(), variables, false)
	if err == nil || !strings.Contains(err.Error(), "canonical unsigned decimal literal") {
		t.Fatalf("expected fail-closed uint32 range hold, got %v", err)
	}
}

func TestLowerStateKeepsRegistryStringValueString(t *testing.T) {
	typeNode := &source.Node{Name: "type", Text: "reg_sz", Attributes: []source.Attribute{{Name: "datatype", Value: "string"}}}
	value := &source.Node{Name: "value", Text: "0", Attributes: []source.Attribute{{Name: "datatype", Value: "string"}, {Name: "operation", Value: "equals"}}}
	state, variables := registryDwordTestState(value, typeNode)
	got, err := lowerStateWithResolverMode(state, registryDwordTestMapping(), variables, false)
	if err != nil {
		t.Fatal(err)
	}
	if got["value"].(map[string]any)["equals"] != "0" {
		t.Fatalf("registry string value was cast unexpectedly: %#v", got)
	}
}

func TestLowerStateMapsNoneSatisfyForNativeStringValue(t *testing.T) {
	typeNode := &source.Node{Name: "type", Text: "reg_sz", Attributes: []source.Attribute{{Name: "datatype", Value: "string"}}}
	value := &source.Node{Name: "value", Text: `(^| *, *)RequireMutualAuthentication=(?!1( *, *|$))`, Attributes: []source.Attribute{{Name: "datatype", Value: "string"}, {Name: "operation", Value: "pattern match"}, {Name: "entity_check", Value: "none satisfy"}}}
	state, variables := registryDwordTestState(value, typeNode)
	got, err := lowerStateWithResolverMode(state, registryDwordTestMapping(), variables, false)
	if err != nil {
		t.Fatalf("none satisfy on ordinary registry string was held: %v", err)
	}
	predicate := got["value"].(map[string]any)
	if predicate["matches_regex"] != value.Text || predicate["values_found"] != "one_or_more" || predicate["values_matching"] != "none" {
		t.Fatalf("none satisfy was not preserved as native values_matching none: %#v", predicate)
	}
}

func TestLowerStateNoneSatisfyDoesNotBypassNumericCompatibility(t *testing.T) {
	typeNode := &source.Node{Name: "type", Text: "reg_dword", Attributes: []source.Attribute{{Name: "datatype", Value: "string"}}}
	value := &source.Node{Name: "value", Text: "7", Attributes: []source.Attribute{{Name: "datatype", Value: "string"}, {Name: "operation", Value: "equals"}, {Name: "entity_check", Value: "none satisfy"}}}
	state, variables := registryDwordTestState(value, typeNode)
	if _, err := lowerStateWithResolverMode(state, registryDwordTestMapping(), variables, false); err == nil || !strings.Contains(err.Error(), "unsupported entity_check") {
		t.Fatalf("numeric compatibility cardinality mutation was accepted: %v", err)
	}
}

func TestLowerStatePreservesStringLexicalWhitespace(t *testing.T) {
	typeNode := &source.Node{Name: "type", Text: "reg_sz", Attributes: []source.Attribute{{Name: "datatype", Value: "string"}}}
	value := &source.Node{Name: "value", Text: "  value with boundary whitespace  ", Attributes: []source.Attribute{{Name: "datatype", Value: "string"}, {Name: "operation", Value: "equals"}}}
	state, variables := registryDwordTestState(value, typeNode)
	got, err := lowerStateWithResolverMode(state, registryDwordTestMapping(), variables, false)
	if err != nil {
		t.Fatal(err)
	}
	if got["value"].(map[string]any)["equals"] != "  value with boundary whitespace  " {
		t.Fatalf("string lexical whitespace was changed: %#v", got)
	}
}

func TestLowerStateCompatibilityIsCapabilityGeneric(t *testing.T) {
	mapping := profile.Mapping{
		Capability: "example.typed",
		Native: profile.NativeMapping{
			StateFieldMap:       map[string]string{"kind": "kind", "amount": "amount"},
			FieldDatatypes:      map[string][]string{"amount": {"string", "integer"}},
			StateValueCrosswalk: map[string]string{"kind": "kind"},
			DatatypeCompatibility: []profile.DatatypeCompatibility{{
				Field: "amount", SourceDatatypes: []string{"string"}, NativeDatatype: "integer",
				GuardField: "kind", GuardValues: []string{"numeric"}, Operations: []string{"equals"},
				Parser: "canonical_unsigned_decimal", Bits: 16, StateOperators: []string{"and"}, TestExistence: []string{"at_least_one_exists"},
				GuardEntityChecks: []string{"all"}, GuardExistence: []string{"at_least_one_exists"}, GuardVarChecks: []string{"all"},
				ValueEntityChecks: []string{"all"}, ValueExistence: []string{"at_least_one_exists"}, LiteralVariableChecks: []string{"all"},
			}},
		},
		MigrationCrosswalk: profile.MigrationCrosswalk{ValueMaps: map[string]map[string]string{"kind": {"source_numeric": "numeric", "source_text": "text"}}},
	}
	state := &source.Node{Name: "typed_state", Children: []*source.Node{
		{Name: "kind", Text: "source_numeric", Attributes: []source.Attribute{{Name: "datatype", Value: "string"}}},
		{Name: "amount", Text: "7", Attributes: []source.Attribute{{Name: "datatype", Value: "string"}, {Name: "operation", Value: "equals"}}},
	}}
	got, err := lowerStateWithResolverMode(state, mapping, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if got["amount"].(map[string]any)["equals"] != int64(7) {
		t.Fatalf("generic compatibility did not lower integer: %#v", got)
	}
}

func TestLowerStateCompatibilityHoldsUnresolvedGuardOrOperation(t *testing.T) {
	mapping := registryDwordTestMapping()
	unknownType := &source.Node{Name: "type", Attributes: []source.Attribute{{Name: "datatype", Value: "string"}, {Name: "var_ref", Value: "oval:example:var:type"}}}
	value := &source.Node{Name: "value", Text: "7", Attributes: []source.Attribute{{Name: "datatype", Value: "string"}, {Name: "operation", Value: "equals"}}}
	state, variables := registryDwordTestState(value, unknownType)
	variables.index.Variables["oval:example:var:type"] = &source.Node{Name: "external_variable", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:var:type"}, {Name: "datatype", Value: "string"}}}
	variables.external = map[string]externalBinding{}
	variables.inputs = map[string]any{}
	variables.inputBindings = map[string]string{}
	variables.external["oval:example:var:type"] = externalBinding{inputName: "type-input", parameterID: "type-input", contract: map[string]any{"datatype": "string"}}
	if _, err := lowerStateWithResolverMode(state, mapping, variables, false); err == nil || !strings.Contains(err.Error(), "unresolved") {
		t.Fatalf("unresolved guard was not held: %v", err)
	}

	notEqual := &source.Node{Name: "value", Text: "7", Attributes: []source.Attribute{{Name: "datatype", Value: "string"}, {Name: "operation", Value: "less than"}}}
	state, variables = registryDwordTestState(notEqual, nil)
	if _, err := lowerStateWithResolverMode(state, mapping, variables, false); err == nil || !strings.Contains(err.Error(), "does not permit operation") {
		t.Fatalf("non-permitted operation was not held: %v", err)
	}
}

func TestLowerStateCompatibilitySupportsUnsignedQwordRange(t *testing.T) {
	mapping := registryDwordTestMapping()
	mapping.Native.DatatypeCompatibility = append(mapping.Native.DatatypeCompatibility, compatibilityRule([]string{"qword"}, 64))
	typeNode := &source.Node{Name: "type", Text: "reg_qword", Attributes: []source.Attribute{{Name: "datatype", Value: "string"}}}
	value := &source.Node{Name: "value", Text: "18446744073709551615", Attributes: []source.Attribute{{Name: "datatype", Value: "string"}, {Name: "operation", Value: "equals"}}}
	state, variables := registryDwordTestState(value, typeNode)
	got, err := lowerStateWithResolverMode(state, mapping, variables, false)
	if err != nil {
		t.Fatal(err)
	}
	if got["value"].(map[string]any)["equals"] != uint64(18446744073709551615) {
		t.Fatalf("qword maximum was not preserved: %#v", got)
	}
}

func TestLowerRuleHoldsOnMissingVariableReference(t *testing.T) {
	pkg, benchmark, rule := rpminfoFixture()
	pkg.SourceTree.Children[3].Children[0].Attributes = []source.Attribute{{Name: "var_ref", Value: "oval:example:var:missing"}}
	lowered := LowerRule(pkg, benchmark, rule, source.IndexOVAL(pkg), rpminfoMapping())
	if lowered.Document != nil || lowered.Status != "held" || !strings.Contains(lowered.Reason, `OVAL Variable "oval:example:var:missing" not found`) {
		t.Fatalf("lowered=%#v", lowered)
	}
}

func TestLowerRuleHoldsOnVariableCycle(t *testing.T) {
	pkg, benchmark, rule := rpminfoFixture()
	pkg.SourceTree.Children[3].Children[0].Attributes = []source.Attribute{{Name: "var_ref", Value: "oval:example:var:a"}}
	pkg.SourceTree.Children = append(pkg.SourceTree.Children,
		&source.Node{Name: "local_variable", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:var:a"}}, Children: []*source.Node{{Name: "variable_component", Attributes: []source.Attribute{{Name: "var_ref", Value: "oval:example:var:b"}}}}},
		&source.Node{Name: "local_variable", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:var:b"}}, Children: []*source.Node{{Name: "variable_component", Attributes: []source.Attribute{{Name: "var_ref", Value: "oval:example:var:a"}}}}},
	)
	lowered := LowerRule(pkg, benchmark, rule, source.IndexOVAL(pkg), rpminfoMapping())
	if lowered.Document != nil || lowered.Status != "held" || !strings.Contains(lowered.Reason, "Variable cycle") {
		t.Fatalf("lowered=%#v", lowered)
	}
}

func TestLowerRuleHoldsOnUnsupportedVariableObjectComponent(t *testing.T) {
	pkg, benchmark, rule := rpminfoFixture()
	pkg.SourceTree.Children[3].Children[0].Attributes = []source.Attribute{{Name: "var_ref", Value: "oval:example:var:1"}}
	pkg.SourceTree.Children = append(pkg.SourceTree.Children,
		&source.Node{Name: "rpminfo_object", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:obj:record"}}, Children: []*source.Node{{Name: "name", Text: "example-package"}}},
		&source.Node{Name: "local_variable", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:var:1"}}, Children: []*source.Node{{Name: "object_component", Attributes: []source.Attribute{{Name: "object_ref", Value: "oval:example:obj:record"}, {Name: "item_field", Value: "name"}, {Name: "record_field", Value: "field"}}}}},
	)
	lowered := LowerRule(pkg, benchmark, rule, source.IndexOVAL(pkg), rpminfoMapping())
	if lowered.Document != nil || lowered.Status != "held" || !strings.Contains(lowered.Reason, `record_field "field" requires record-valued item field "name"`) {
		t.Fatalf("lowered=%#v", lowered)
	}
}

func unixFileTraversalMapping() profile.Mapping {
	return profile.Mapping{
		Capability: "unix.file",
		Source:     profile.SourceMapping{Object: "file_object"},
		Native: profile.NativeMapping{
			SelectorMap:         map[string]string{"path": "path", "filename": "filename"},
			TraversalDefinition: "file_traversal",
		},
		MigrationCrosswalk: profile.MigrationCrosswalk{Traversal: map[string]string{
			"recurse.symlinks and directories": "symlinks_and_directories",
			"recurse.directories":              "directories",
			"recurse_direction.down":           "implicit_downward_traversal",
			"recurse_direction.none":           "no_traversal",
			"recurse_file_system.all":          "all",
			"recurse_file_system.local":        "local",
			"recurse_file_system.defined":      "same",
		}},
	}
}

func TestLowerObjectPreservesSourceTraversalDefaults(t *testing.T) {
	mapping := unixFileTraversalMapping()
	object := &source.Node{Name: "file_object", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:obj:1"}}, Children: []*source.Node{
		{Name: "path", Text: "/etc"},
		{Name: "behaviors", Attributes: []source.Attribute{{Name: "recurse_direction", Value: "down"}}},
	}}
	lowered, err := lowerObjectWithResolver(object, mapping, source.OVALIndex{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	traversal, ok := lowered["traversal"].(map[string]any)
	if !ok || traversal["recurse"] != "symlinks_and_directories" || traversal["max_depth"] != "unlimited" {
		t.Fatalf("lowered=%#v", lowered)
	}
}

func TestLowerObjectBehaviorsUsesHierarchyDepthWithoutRecurseVocabulary(t *testing.T) {
	mapping := profile.Mapping{Capability: "windows.registry", Native: profile.NativeMapping{TraversalDefinition: "hierarchy_traversal"}}
	out := map[string]any{}
	err := lowerObjectBehaviors(&source.Node{Name: "behaviors", Attributes: []source.Attribute{{Name: "recurse_direction", Value: "down"}}}, mapping, out)
	if err != nil {
		t.Fatal(err)
	}
	traversal, ok := out["traversal"].(map[string]any)
	if !ok || traversal["max_depth"] != "unlimited" {
		t.Fatalf("traversal=%#v", out["traversal"])
	}
	if _, exists := traversal["recurse"]; exists {
		t.Fatalf("invented recurse token=%#v", traversal)
	}
}

func TestLowerObjectBehaviorsHoldsMissingMappedRecurseDefault(t *testing.T) {
	mapping := profile.Mapping{Capability: "independent.file", Native: profile.NativeMapping{TraversalDefinition: "file_traversal"}, MigrationCrosswalk: profile.MigrationCrosswalk{Traversal: map[string]string{"recurse.directories": "directories"}}}
	out := map[string]any{}
	if err := lowerObjectBehaviors(&source.Node{Name: "behaviors", Attributes: []source.Attribute{{Name: "recurse_direction", Value: "down"}}}, mapping, out); err == nil || !strings.Contains(err.Error(), "no pinned default traversal") {
		t.Fatalf("err=%v", err)
	}
}

func TestLowerObjectRejectsDeprecatedUpwardTraversal(t *testing.T) {
	mapping := unixFileTraversalMapping()
	object := &source.Node{Name: "file_object", Children: []*source.Node{{Name: "path", Text: "/etc"}, {Name: "behaviors", Attributes: []source.Attribute{{Name: "recurse_direction", Value: "up"}}}}}
	if _, err := lowerObjectWithResolver(object, mapping, source.OVALIndex{}, nil); err == nil || !strings.Contains(err.Error(), "deprecated") {
		t.Fatalf("err=%v", err)
	}
}

func TestBuildApplicabilityResolvesDirectCPEItemCheck(t *testing.T) {
	pkg, _, rule := rpminfoFixture()
	// Keep the OVAL fixture nodes in the same source tree as the embedded CPE
	// dictionary, matching a SCAP data-stream package.
	root := &source.Node{Name: "Benchmark", Children: []*source.Node{
		{Name: "platform", Namespace: "http://checklists.nist.gov/xccdf/1.2", Attributes: []source.Attribute{{Name: "idref", Value: "cpe:/o:example:linux:1"}}},
		{Name: "cpe-item", Namespace: "http://cpe.mitre.org/dictionary/2.0", Attributes: []source.Attribute{{Name: "name", Value: "cpe:/o:example:linux:1"}}, Children: []*source.Node{
			{Name: "check", Attributes: []source.Attribute{{Name: "system", Value: "http://oval.mitre.org/XMLSchema/oval-definitions-5"}, {Name: "href", Value: "example-oval.xml"}}, Text: "oval:example:def:1"},
		}},
		pkg.SourceTree.Children[1], pkg.SourceTree.Children[2], pkg.SourceTree.Children[3], pkg.SourceTree.Children[4],
	}}
	benchmark := source.Benchmark{ID: "xccdf.example.benchmark", SourceTree: root}
	benchmark.Rules = []source.Rule{rule}
	app, err := buildApplicability(source.Package{SourceSHA256: "source", SourceTree: root}, benchmark, source.IndexOVAL(source.Package{SourceTree: root}), rpminfoMapping(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(app.Holds) != 0 {
		t.Fatalf("direct CPE item remained held: %v", app.Holds)
	}
	condition := app.Catalog.Document["applicability"].(map[string]any)["conditions"].(map[string]any)
	if len(condition) != 1 {
		t.Fatalf("conditions=%#v", condition)
	}
	for _, raw := range condition {
		value := raw.(map[string]any)
		if value["assessment"] == nil {
			t.Fatalf("CPE check did not retain executable Assessment reference: %#v", value)
		}
		if value["source"].(map[string]any)["href"] != "example-oval.xml" {
			t.Fatalf("CPE check provenance=%#v", value)
		}
	}
}

func TestNativeApplicabilityRetainsCPEIdentityAndSourceDigest(t *testing.T) {
	benchmark := source.Benchmark{ID: "xccdf.example.benchmark", Titles: []source.Text{{Value: "Example"}}, Platforms: []*source.Node{{Name: "platform", Attributes: []source.Attribute{{Name: "idref", Value: "cpe:/o:example:linux:1"}}}}, SourceTree: &source.Node{Name: "Benchmark", Children: []*source.Node{{Name: "platform-specification"}}}}
	native, err := makeNativeApplicability(benchmark, "source-sha")
	if err != nil || native == nil {
		t.Fatalf("native=%#v err=%v", native, err)
	}
	catalog := native.Document["applicability"].(map[string]any)
	conditions := catalog["conditions"].(map[string]any)
	if len(conditions) != 1 {
		t.Fatalf("catalog=%#v", catalog)
	}
	for _, raw := range conditions {
		condition := raw.(map[string]any)
		sourceValue := condition["source"].(map[string]any)
		if sourceValue["kind"] != "cpe_platform" || sourceValue["sha256"] == "" {
			t.Fatalf("condition=%#v", condition)
		}
	}
}

func TestLowerRuleBindsExternalVariableToNativeInput(t *testing.T) {
	pkg, benchmark, rule := rpminfoFixture()
	variableID := "oval:example:var:external"
	valueID := "xccdf.example.value"
	pkg.SourceTree.Children[3].Children[0].Attributes = []source.Attribute{{Name: "var_ref", Value: variableID}}
	pkg.SourceTree.Children = append(pkg.SourceTree.Children, &source.Node{Name: "external_variable", Attributes: []source.Attribute{{Name: "id", Value: variableID}, {Name: "datatype", Value: "string"}, {Name: "comment", Value: "external package name"}}})
	benchmark.Values = []source.Value{{ID: valueID, Type: "string", Title: "Package name", SourceTree: &source.Node{Name: "Value", Attributes: []source.Attribute{{Name: "id", Value: valueID}, {Name: "type", Value: "string"}}, Children: []*source.Node{{Name: "value", Text: "example-package"}}}}}
	rule.SourceTree = &source.Node{Name: "Rule", Children: []*source.Node{{Name: "check", Children: []*source.Node{{Name: "check-export", Attributes: []source.Attribute{{Name: "export-name", Value: variableID}, {Name: "value-id", Value: valueID}}}}}}}
	lowered := LowerRule(pkg, benchmark, rule, source.IndexOVAL(pkg), rpminfoMapping())
	if lowered.Document == nil {
		t.Fatalf("lowered=%#v", lowered)
	}
	assessment := lowered.Document.Document["assessment"].(map[string]any)
	inputs := assessment["inputs"].(map[string]any)
	if len(inputs) != 1 {
		t.Fatalf("inputs=%#v", inputs)
	}
	variables := assessment["variables"].(map[string]any)
	if len(variables) != 1 {
		t.Fatalf("variables=%#v", variables)
	}
	for _, declaration := range variables {
		expression := declaration.(map[string]any)["expression"].(map[string]any)
		if _, ok := expression["input"]; !ok {
			t.Fatalf("declaration=%#v", declaration)
		}
	}
	ruleDoc := lowered.Documents[1].Document["rule"].(map[string]any)
	choice := ruleDoc["assessment_choices"].(map[string]any)["source"].(map[string]any)
	if _, ok := choice["inputs"]; !ok {
		t.Fatalf("choice=%#v", choice)
	}
}

func TestLowerRuleMaterializesUnboundExternalVariableAsRequiredInput(t *testing.T) {
	pkg, benchmark, rule := rpminfoFixture()
	variableID := "oval:example:var:unbound"
	pkg.SourceTree.Children[3].Children[0].Attributes = []source.Attribute{{Name: "var_ref", Value: variableID}}
	pkg.SourceTree.Children = append(pkg.SourceTree.Children, &source.Node{Name: "external_variable", Attributes: []source.Attribute{{Name: "id", Value: variableID}, {Name: "datatype", Value: "string"}, {Name: "comment", Value: "End user supplied package name"}}})
	lowered := LowerRule(pkg, benchmark, rule, source.IndexOVAL(pkg), rpminfoMapping())
	if lowered.Document == nil || len(lowered.InputParameters) != 1 {
		t.Fatalf("lowered=%#v", lowered)
	}
	assessment := lowered.Document.Document["assessment"].(map[string]any)
	inputs := assessment["inputs"].(map[string]any)
	inputName := stableNativeID("input", variableID, "-input")
	contract := inputs[inputName].(map[string]any)
	if contract["required"] != true || contract["cardinality"] != "exactly_one" || contract["datatype"] != "string" {
		t.Fatalf("contract=%#v", contract)
	}
	if _, exists := contract["default"]; exists {
		t.Fatalf("unbound input received an invented default: %#v", contract)
	}
	parameter := lowered.InputParameters[inputName]
	if parameter["source_id"] != variableID || parameter["datatype"] != "string" {
		t.Fatalf("parameter=%#v", parameter)
	}
	ruleDoc := lowered.Documents[1].Document["rule"].(map[string]any)
	choice := ruleDoc["assessment_choices"].(map[string]any)["source"].(map[string]any)
	if choiceInputs := choice["inputs"].(map[string]any); choiceInputs[inputName] == nil {
		t.Fatalf("Rule input binding=%#v", choiceInputs)
	}
}

func TestUnboundExternalVariableRejectsUnsupportedDatatype(t *testing.T) {
	_, err := makeUnboundExternalBinding("oval:example:var:bad", &source.Node{Name: "external_variable", Attributes: []source.Attribute{{Name: "datatype", Value: "record"}}})
	if err == nil || !strings.Contains(err.Error(), "not representable") {
		t.Fatalf("err=%v", err)
	}
}

func TestLowerRuleLowersNonOVALCheckAsManualAssessment(t *testing.T) {
	pkg, benchmark, rule := rpminfoFixture()
	rule.CheckRefs = []source.CheckRef{{Name: "ocil:example:questionnaire:1", Href: "questionnaire.xml"}}
	lowered := LowerRule(pkg, benchmark, rule, source.IndexOVAL(pkg), rpminfoMapping())
	if lowered.Document == nil || lowered.Document.Kind != "manual-assessment" || len(lowered.Documents) != 2 || lowered.Status != "converted_with_hold" {
		t.Fatalf("lowered=%#v", lowered)
	}
	assessment := lowered.Document.Document["assessment"].(map[string]any)
	if assessment["mode"] != "manual" {
		t.Fatalf("assessment=%#v", assessment)
	}
}

func TestLowerRuleHoldsWhenNoChecksExist(t *testing.T) {
	pkg, benchmark, rule := rpminfoFixture()
	rule.CheckRefs = nil
	lowered := LowerRule(pkg, benchmark, rule, source.IndexOVAL(pkg), rpminfoMapping())
	if lowered.Document != nil || lowered.Status != "held" || !strings.Contains(lowered.Reason, "no check-content-ref") {
		t.Fatalf("lowered=%#v", lowered)
	}
}

func TestLowerStateFilterUsesOVALDefaultAndConjoinsFields(t *testing.T) {
	pkg, benchmark, _ := rpminfoFixture()
	_ = benchmark
	pkg.SourceTree.Children = append(pkg.SourceTree.Children, &source.Node{Name: "rpminfo_state", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:ste:filter"}}, Children: []*source.Node{
		{Name: "name", Text: "one", Attributes: []source.Attribute{{Name: "operation", Value: "equals"}}},
		{Name: "version", Text: "2.0", Attributes: []source.Attribute{{Name: "operation", Value: "pattern_match"}}},
	}})
	filter := &source.Node{Name: "filter", Text: "oval:example:ste:filter"}
	got, err := lowerStateFilter(filter, rpminfoMapping()["linux.rpminfo"], source.IndexOVAL(pkg), nil)
	if err != nil {
		t.Fatal(err)
	}
	exclude, ok := got["exclude"].(map[string]any)
	if !ok {
		t.Fatalf("default filter action/result=%#v", got)
	}
	and, ok := exclude["and"].([]any)
	if !ok || len(and) != 2 {
		t.Fatalf("multi-field filter=%#v", got)
	}
	if _, ok := and[1].(map[string]any)["version"].(map[string]any)["matches_regex"]; !ok {
		t.Fatalf("pattern operation was not normalized: %#v", got)
	}
	for _, raw := range and {
		field := raw.(map[string]any)
		for _, rawPredicate := range field {
			predicate := rawPredicate.(map[string]any)
			if predicate["values_found"] != "one_or_more" || predicate["values_matching"] != "every" {
				t.Fatalf("filter cardinality=%#v", got)
			}
		}
	}
}

func TestLowerObjectUsesSchemaValueCrosswalkAndEnumOperation(t *testing.T) {
	mapping := profile.Mapping{
		Native: profile.NativeMapping{
			SelectorMap:            map[string]string{"hive": "hive"},
			SelectorValueCrosswalk: map[string]string{"hive": "hive"},
			SelectorValueEnums:     map[string][]string{"hive": {"local_machine"}},
		},
		MigrationCrosswalk: profile.MigrationCrosswalk{
			ValueMaps: map[string]map[string]string{"hive": {"HKEY_LOCAL_MACHINE": "local_machine"}},
			Operation: map[string]string{"case insensitive equals": "case_insensitive_equals"},
		},
	}
	object, err := lowerObject(&source.Node{Name: "registry_object", Children: []*source.Node{{
		Name: "hive", Text: "HKEY_LOCAL_MACHINE", Attributes: []source.Attribute{{Name: "operation", Value: "case insensitive equals"}},
	}}}, mapping)
	if err != nil {
		t.Fatal(err)
	}
	predicate := object["hive"].(map[string]any)
	if predicate["equals"] != "local_machine" {
		t.Fatalf("crosswalked registry selector=%#v", object)
	}
	if _, invalid := predicate["case_insensitive_equals"]; invalid {
		t.Fatalf("enum selector retained invalid native operation=%#v", object)
	}
}

func TestLowerObjectIgnoresInheritedOVALNotesMetadata(t *testing.T) {
	mapping := profile.Mapping{
		Capability: "independent.environmentvariable",
		Native:     profile.NativeMapping{SelectorMap: map[string]string{"name": "name"}},
	}
	object := &source.Node{Name: "environmentvariable58_object", Children: []*source.Node{
		{Name: "notes", Children: []*source.Node{{Name: "note", Text: "descriptive source metadata"}}},
		{Name: "name", Text: "PATH"},
	}}
	lowered, err := lowerObject(object, mapping)
	if err != nil {
		t.Fatal(err)
	}
	if lowered["name"] == nil {
		t.Fatalf("lowered object lost executable selector: %#v", lowered)
	}
	if _, exists := lowered["notes"]; exists {
		t.Fatalf("metadata leaked into executable object: %#v", lowered)
	}
}

func TestLowerVariableSourceUsesSchemaTestField(t *testing.T) {
	mapping := profile.Mapping{
		Capability: "variable.value",
		Source:     profile.SourceMapping{Namespace: "", Test: "variable_test", Object: "variable_object", State: "variable_state"},
		Native: profile.NativeMapping{
			TestSource:    &profile.TestSource{Kind: "variable", Field: "variable"},
			StateFieldMap: map[string]string{"value": "value"},
		},
	}
	root := &source.Node{Name: "oval_definitions", Children: []*source.Node{
		{Name: "variable_test", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:tst:variable"}, {Name: "check_existence", Value: "all_exist"}}, Children: []*source.Node{
			{Name: "object", Attributes: []source.Attribute{{Name: "object_ref", Value: "oval:example:obj:variable"}}},
			{Name: "state", Attributes: []source.Attribute{{Name: "state_ref", Value: "oval:example:ste:variable"}}},
		}},
		{Name: "variable_object", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:obj:variable"}}, Children: []*source.Node{{Name: "var_ref", Text: "oval:example:var:variable"}}},
		{Name: "variable_state", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:ste:variable"}}, Children: []*source.Node{{Name: "value", Text: "expected", Attributes: []source.Attribute{{Name: "operation", Value: "equals"}}}}},
		{Name: "constant_variable", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:var:variable"}, {Name: "datatype", Value: "string"}}, Children: []*source.Node{{Name: "value", Text: "actual"}}},
	}}
	pkg := source.Package{SourceTree: root}
	index := source.IndexOVAL(pkg)
	variables := &variableLowerer{index: index, mappings: map[string]profile.Mapping{"variable.value": mapping}, declarations: map[string]any{}, resolving: map[string]bool{}}
	lowered, err := lowerSourceTest(index.Tests["oval:example:tst:variable"], index, variables.mappings, variables)
	if err != nil {
		t.Fatal(err)
	}
	if got := lowered.Document["variable"]; got != variables.nativeName("oval:example:var:variable") {
		t.Fatalf("variable test=%#v", lowered.Document)
	}
	if _, ok := lowered.Document["object"]; ok {
		t.Fatalf("variable source unexpectedly emitted object=%#v", lowered.Document)
	}
}

func TestLowerVariableObjectUnionPreservesItemGroups(t *testing.T) {
	mapping := profile.Mapping{
		Capability: "variable.value",
		Source:     profile.SourceMapping{Test: "variable_test", Object: "variable_object", State: "variable_state"},
		Native: profile.NativeMapping{
			TestSource:    &profile.TestSource{Kind: "variable", Field: "variable"},
			StateFieldMap: map[string]string{"value": "value"},
		},
		MigrationCrosswalk: profile.MigrationCrosswalk{Check: map[string]string{"at least one": "one_or_more"}, Existence: map[string]string{"at_least_one_exists": "one_or_more"}},
	}
	root := &source.Node{Name: "oval_definitions", Children: []*source.Node{
		{Name: "variable_test", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:tst:union"}, {Name: "check_existence", Value: "at_least_one_exists"}, {Name: "check", Value: "at least one"}}, Children: []*source.Node{
			{Name: "object", Attributes: []source.Attribute{{Name: "object_ref", Value: "oval:example:obj:union"}}},
			{Name: "state", Attributes: []source.Attribute{{Name: "state_ref", Value: "oval:example:ste:union"}}},
		}},
		{Name: "variable_object", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:obj:union"}}, Children: []*source.Node{{Name: "set", Attributes: []source.Attribute{{Name: "set_operator", Value: "UNION"}}, Children: []*source.Node{
			{Name: "object_reference", Text: "oval:example:obj:left"}, {Name: "object_reference", Text: "oval:example:obj:right"},
		}}}},
		{Name: "variable_object", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:obj:left"}}, Children: []*source.Node{{Name: "var_ref", Text: "oval:example:var:left"}}},
		{Name: "variable_object", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:obj:right"}}, Children: []*source.Node{{Name: "var_ref", Text: "oval:example:var:right"}}},
		{Name: "variable_state", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:ste:union"}}, Children: []*source.Node{{Name: "value", Text: "0", Attributes: []source.Attribute{{Name: "datatype", Value: "int"}, {Name: "operation", Value: "greater than"}}}}},
		{Name: "constant_variable", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:var:left"}, {Name: "datatype", Value: "int"}}, Children: []*source.Node{{Name: "value", Text: "0"}}},
		{Name: "constant_variable", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:var:right"}, {Name: "datatype", Value: "int"}}, Children: []*source.Node{{Name: "value", Text: "1"}, {Name: "value", Text: "2"}}},
	}}
	index := source.IndexOVAL(source.Package{SourceTree: root})
	variables := &variableLowerer{index: index, mappings: map[string]profile.Mapping{"variable.value": mapping}, declarations: map[string]any{}, resolving: map[string]bool{}}
	lowered, err := lowerSourceTest(index.Tests["oval:example:tst:union"], index, variables.mappings, variables)
	if err != nil {
		t.Fatal(err)
	}
	if len(lowered.Components) != 2 || lowered.Expression == nil {
		t.Fatalf("grouped lowering lost source Items: %#v", lowered)
	}
	if _, ok := lowered.Expression["or"]; !ok {
		t.Fatalf("source at-least-one check was not lowered as OR: %#v", lowered.Expression)
	}
	for _, component := range lowered.Components {
		require := component.Document["require"].(map[string]any)
		items := require["item_requirement"].(map[string]any)
		if items["items_satisfying"] != "every" {
			t.Fatalf("child Test retained parent cardinality: %#v", items)
		}
	}
}

func TestLowerObjectMaterializesPinnedOVALAttributeDefault(t *testing.T) {
	pkg, _, _ := rpminfoFixture()
	mapping := rpminfoMapping()["linux.rpminfo"]
	mapping.Native.CollectionParameters["include_group"] = profile.Parameter{Type: "boolean", Required: true}
	variables := &variableLowerer{index: source.IndexOVAL(pkg), mappings: map[string]profile.Mapping{"linux.rpminfo": mapping}, sourceDefaults: &source.OVALSchemaDefaults{UniqueAttributeDefaults: map[string]string{"include_group": "true"}}}
	object, err := lowerObjectWithResolver(pkg.SourceTree.Children[3], mapping, variables.index, variables)
	if err != nil {
		t.Fatal(err)
	}
	if object["include_group"] != true {
		t.Fatalf("object=%#v", object)
	}
}

func TestNativeRulePrefersXCCDFVersionElement(t *testing.T) {
	rule := source.Rule{ID: "xccdf.example.rule", Version: "source-attribute", VersionValue: "source-element"}
	doc, err := makeNativeRule(rule, "native-rule", "assessment", "source-sha", nil)
	if err != nil {
		t.Fatal(err)
	}
	native := doc.Document["rule"].(map[string]any)
	if native["version"] != "source-element" {
		t.Fatalf("native version=%#v", native["version"])
	}
}

func TestNativeRulePreservesXCCDFRequiresAndConflicts(t *testing.T) {
	pkg, benchmark, rule := rpminfoFixture()
	rule.Requires = []string{"xccdf.example.one xccdf.example.two", "xccdf.example.three"}
	rule.Conflicts = []string{"xccdf.example.four"}
	lowered := LowerRule(pkg, benchmark, rule, source.IndexOVAL(pkg), rpminfoMapping())
	if len(lowered.Documents) != 2 {
		t.Fatalf("documents=%#v", lowered.Documents)
	}
	nativeRule := lowered.Documents[1].Document["rule"].(map[string]any)
	requires := nativeRule["requires"].([]any)
	if len(requires) != 2 || requires[0].(map[string]any)["any_of"].([]any)[0] != "xccdf.example.one" || requires[1] != "xccdf.example.three" {
		t.Fatalf("requires=%#v", requires)
	}
	conflicts := nativeRule["conflicts"].([]any)
	if len(conflicts) != 1 || conflicts[0] != "xccdf.example.four" {
		t.Fatalf("conflicts=%#v", conflicts)
	}
}

func TestNativeBenchmarkHoldsUnrepresentedGroupRelationships(t *testing.T) {
	benchmark := source.Benchmark{ID: "xccdf.example.benchmark", Groups: []source.Group{{ID: "xccdf.example.group", Requires: []string{"xccdf.example.other"}}}}
	if _, err := makeNativeBenchmark(benchmark, "source-sha", map[string]string{}, false, nil); err == nil || !strings.Contains(err.Error(), "Group") {
		t.Fatalf("err=%v", err)
	}
}

func TestStrictGateAggregatesHoldClasses(t *testing.T) {
	err := strictGateError([]PackageSummary{
		{HeldCount: 2, HoldClassCounts: map[string]int{"source-invalid": 1, "schema-mapping-gap": 1}},
		{HeldCount: 1, HoldClassCounts: map[string]int{"source-invalid": 1}},
	})
	if err == nil || !strings.Contains(err.Error(), "3 source Rules remain held across 2 package(s)") || !strings.Contains(err.Error(), "schema-mapping-gap=1") || !strings.Contains(err.Error(), "source-invalid=2") {
		t.Fatalf("strict error=%v", err)
	}
	if err := strictGateError([]PackageSummary{{HeldCount: 0}}); err != nil {
		t.Fatalf("unexpected strict error=%v", err)
	}
	err = strictGateError([]PackageSummary{{SourceComponentHolds: []string{"missing.xml"}}})
	if err == nil || !strings.Contains(err.Error(), "1 source components unavailable") {
		t.Fatalf("source component strict error=%v", err)
	}
}

func TestLowerObjectSetDoesNotRequireEnclosingCollectionParameters(t *testing.T) {
	mapping := profile.Mapping{
		Capability: "independent.shellcommand",
		Native: profile.NativeMapping{
			SelectorMap:          map[string]string{"command": "command"},
			CollectionParameters: map[string]profile.Parameter{"command": {Type: "string", Required: true}},
		},
		MigrationCrosswalk: profile.MigrationCrosswalk{},
	}
	object := &source.Node{
		Name:     "shellcommand_object",
		Children: []*source.Node{{Name: "set", Attributes: []source.Attribute{{Name: "set_operator", Value: "UNION"}}, Children: []*source.Node{{Name: "object_reference", Text: "oval:example:obj:operand"}}}},
	}
	operand := &source.Node{Name: "shellcommand_object", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:obj:operand"}}, Children: []*source.Node{{Name: "command", Text: "printf test"}}}
	root := &source.Node{Name: "data-stream-collection", Children: []*source.Node{operand}}
	index := source.IndexOVAL(source.Package{SourceTree: root})
	got, err := lowerObjectWithResolver(object, mapping, index, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got["set"]; !ok {
		t.Fatalf("set=%#v", got)
	}
	if _, ok := got["command"]; ok {
		t.Fatalf("enclosing set unexpectedly received command=%#v", got)
	}
	mixed := &source.Node{
		Name: "shellcommand_object",
		Children: []*source.Node{
			{Name: "set", Attributes: []source.Attribute{{Name: "set_operator", Value: "UNION"}}, Children: []*source.Node{{Name: "object_reference", Text: "oval:example:obj:operand"}}},
			{Name: "command", Text: "not valid with a set"},
		},
	}
	if _, err := lowerObjectWithResolver(mixed, mapping, index, nil); err == nil || !strings.Contains(err.Error(), "source-invalid") {
		t.Fatalf("mixed set object err=%v", err)
	}
}

func TestDatatypeCompatibilityHoldsStateOperatorAndCardinalityMutations(t *testing.T) {
	mapping := registryDwordTestMapping()
	value := &source.Node{Name: "value", Text: "7", Attributes: []source.Attribute{{Name: "datatype", Value: "string"}, {Name: "operation", Value: "equals"}}}
	cases := []struct {
		name   string
		mutate func(*source.Node)
		want   string
	}{
		{"state operator", func(state *source.Node) { _ = state }, "requires a profiled state_operator"},
		{"guard entity cardinality", func(state *source.Node) {
			state.Children[0].Attributes = append(state.Children[0].Attributes, source.Attribute{Name: "entity_check", Value: "at_least_one"})
		}, "unsupported entity_check"},
		{"guard existence", func(state *source.Node) {
			state.Children[0].Attributes = append(state.Children[0].Attributes, source.Attribute{Name: "check_existence", Value: "none_exist"})
		}, "unsupported check_existence"},
	}
	for _, tc := range cases[1:] {
		t.Run(tc.name, func(t *testing.T) {
			state, variables := registryDwordTestState(value, nil)
			tc.mutate(state)
			_, err := lowerStateWithResolverModeContext(state, mapping, variables, false, compatibilityContext{StateOperator: "and", TestExistence: "at_least_one_exists"})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected guarded hold containing %q, got %v", tc.want, err)
			}
		})
	}
	state, variables := registryDwordTestState(value, nil)
	_, err := lowerStateWithResolverModeContext(state, mapping, variables, false, compatibilityContext{StateOperator: "or", TestExistence: "at_least_one_exists"})
	if err == nil || !strings.Contains(err.Error(), cases[0].want) {
		t.Fatalf("expected state-operator hold, got %v", err)
	}
}

func TestSingletonConstantVariableInliningRequiresProfiledVarCheck(t *testing.T) {
	for _, check := range []string{"all", "at least one", "only one", "none satisfy", "none exist"} {
		t.Run(check, func(t *testing.T) {
			value := &source.Node{Name: "value", Text: "", Attributes: []source.Attribute{{Name: "datatype", Value: "string"}, {Name: "operation", Value: "equals"}, {Name: "var_ref", Value: "oval:example:var:value"}, {Name: "var_check", Value: check}}}
			state, variables := registryDwordTestState(value, nil)
			variables.index.Variables["oval:example:var:value"] = &source.Node{Name: "constant_variable", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:var:value"}, {Name: "datatype", Value: "string"}}, Children: []*source.Node{{Name: "value", Text: "7"}}}
			if check == "all" {
				got, err := lowerStateWithResolverMode(state, registryDwordTestMapping(), variables, false)
				if err != nil {
					t.Fatal(err)
				}
				if got["value"].(map[string]any)["equals"] != int64(7) {
					t.Fatalf("singleton all did not preserve literal semantics: %#v", got)
				}
				return
			}
			_, err := lowerStateWithResolverMode(state, registryDwordTestMapping(), variables, false)
			if err == nil || !strings.Contains(err.Error(), "cannot replace constant Variable with literal") {
				t.Fatalf("var_check %q was not held: %v", check, err)
			}
		})
	}
}

func userRightMapping() map[string]profile.Mapping {
	return map[string]profile.Mapping{"windows.userright": {
		Capability:         "windows.userright",
		Source:             profile.SourceMapping{Namespace: "http://oval.mitre.org/XMLSchema/oval-definitions-5#windows", Test: "userright_test", Object: "userright_object", State: "userright_state"},
		Native:             profile.NativeMapping{SelectorMap: map[string]string{"userright": "userright"}, StateFieldMap: map[string]string{"trustee_name": "trustee_name"}},
		MigrationCrosswalk: profile.MigrationCrosswalk{Check: map[string]string{"all": "every"}, Existence: map[string]string{"at_least_one_exists": "one_or_more", "all_exist": "one_or_more", "only_one_exists": "exactly_one"}},
	}}
}

func TestLowerUserRightEmptyTrusteePreservesEmptyAssignmentSemantics(t *testing.T) {
	for _, tc := range []struct {
		name, existence, check, stateOperator, trustee string
		want                                           string
	}{
		{name: "default empty trustee", want: "zero_or_more"},
		{name: "explicit at least one", existence: "at_least_one_exists", want: "zero_or_more"},
		{name: "explicit all", existence: "all_exist", want: "zero_or_more"},
		{name: "explicit only one", existence: "only_one_exists", want: "exactly_one"},
		{name: "nonempty trustee", trustee: "Administrators", want: "one_or_more"},
		{name: "OR state operator", stateOperator: "OR", want: "one_or_more"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attrs := []source.Attribute{{Name: "id", Value: "oval:example:tst:userright"}, {Name: "check", Value: tc.check}}
			if tc.existence != "" {
				attrs = append(attrs, source.Attribute{Name: "check_existence", Value: tc.existence})
			}
			if tc.stateOperator != "" {
				attrs = append(attrs, source.Attribute{Name: "state_operator", Value: tc.stateOperator})
			}
			root := &source.Node{Name: "oval_definitions", Children: []*source.Node{
				{Name: "userright_test", Namespace: "http://oval.mitre.org/XMLSchema/oval-definitions-5#windows", Attributes: attrs, Children: []*source.Node{
					{Name: "object", Attributes: []source.Attribute{{Name: "object_ref", Value: "oval:example:obj:userright"}}},
					{Name: "state", Attributes: []source.Attribute{{Name: "state_ref", Value: "oval:example:ste:userright"}}},
				}},
				{Name: "userright_object", Namespace: "http://oval.mitre.org/XMLSchema/oval-definitions-5#windows", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:obj:userright"}}, Children: []*source.Node{{Name: "userright", Text: "SE_ENABLE_DELEGATION_NAME"}}},
				{Name: "userright_state", Namespace: "http://oval.mitre.org/XMLSchema/oval-definitions-5#windows", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:ste:userright"}}, Children: []*source.Node{{Name: "trustee_name", Text: tc.trustee}}},
			}}
			index := source.IndexOVAL(source.Package{SourceTree: root})
			lowered, err := lowerSourceTest(index.Tests["oval:example:tst:userright"], index, userRightMapping(), nil)
			if err != nil {
				t.Fatal(err)
			}
			require := lowered.Document["require"].(map[string]any)
			items := require["item_requirement"].(map[string]any)
			if items["items_found"] != tc.want {
				t.Fatalf("items_found=%v, want %q; document=%#v", items["items_found"], tc.want, lowered.Document)
			}
		})
	}
}

func TestLowerSourceTestMapsOVALExistenceCardinality(t *testing.T) {
	want := map[string]string{
		"none_exist":          "none",
		"any_exist":           "zero_or_more",
		"only_one_exists":     "exactly_one",
		"at_least_one_exists": "one_or_more",
		"all_exist":           "one_or_more",
	}
	for sourceExistence, nativeCardinality := range want {
		t.Run(sourceExistence, func(t *testing.T) {
			pkg, benchmark, rule := rpminfoFixture()
			test := pkg.SourceTree.Children[2]
			test.Attributes = []source.Attribute{{Name: "id", Value: "oval:example:tst:1"}, {Name: "check_existence", Value: sourceExistence}}
			lowered := LowerRule(pkg, benchmark, rule, source.IndexOVAL(pkg), rpminfoMapping())
			if lowered.Document == nil {
				t.Fatalf("existence %q was not lowered: %#v", sourceExistence, lowered)
			}
			assessment := lowered.Document.Document["assessment"].(map[string]any)
			for id, raw := range assessment["tests"].(map[string]any) {
				require := raw.(map[string]any)["require"].(map[string]any)
				got := require["item_requirement"].(map[string]any)["items_found"]
				if got != nativeCardinality {
					t.Fatalf("test %s mapped OVAL check_existence=%q to %v, want %q", id, sourceExistence, got, nativeCardinality)
				}
			}
		})
	}
}

func TestLowerSourceTestPreservesMultipleStateReferencesAsNativeGroup(t *testing.T) {
	pkg, benchmark, rule := rpminfoFixture()
	test := pkg.SourceTree.Children[2]
	test.Children = append(test.Children, &source.Node{Name: "state", Attributes: []source.Attribute{{Name: "state_ref", Value: "oval:example:ste:1"}}})
	lowered := LowerRule(pkg, benchmark, rule, source.IndexOVAL(pkg), rpminfoMapping())
	if lowered.Status == "held" || lowered.Document == nil {
		t.Fatalf("multiple State references were held: %#v", lowered)
	}
	assessment := lowered.Document.Document["assessment"].(map[string]any)
	tests := assessment["tests"].(map[string]any)
	for _, raw := range tests {
		require := raw.(map[string]any)["require"].(map[string]any)
		branches := require["and"].([]any)
		if len(branches) != 2 {
			t.Fatalf("state branches=%#v", require)
		}
		for _, branch := range branches {
			if _, ok := branch.(map[string]any)["fields"]; !ok {
				t.Fatalf("branch lost complete State condition: %#v", branch)
			}
		}
	}
}

func TestBuildApplicabilityPreservesInheritedCompoundHierarchy(t *testing.T) {
	xccdfPlatform := func(id string) *source.Node {
		return &source.Node{Name: "platform", Namespace: "http://checklists.nist.gov/xccdf/1.2", Attributes: []source.Attribute{{Name: "idref", Value: id}}}
	}
	rule := &source.Node{Name: "Rule", Attributes: []source.Attribute{{Name: "id", Value: "rule-nested"}}, Children: []*source.Node{xccdfPlatform("cpe:/rule")}}
	nested := &source.Node{Name: "Group", Attributes: []source.Attribute{{Name: "id", Value: "group-nested"}}, Children: []*source.Node{xccdfPlatform("cpe:/nested"), rule}}
	group := &source.Node{Name: "Group", Attributes: []source.Attribute{{Name: "id", Value: "group-parent"}}, Children: []*source.Node{xccdfPlatform("cpe:/group"), nested}}
	root := &source.Node{Name: "Benchmark", Children: []*source.Node{xccdfPlatform("cpe:/benchmark"), group}}
	benchmark := source.Benchmark{ID: "benchmark", SourceTree: root, Rules: []source.Rule{{ID: "rule-nested", SourceTree: rule}}}
	app, err := buildApplicability(source.Package{SourceSHA256: "source"}, benchmark, source.OVALIndex{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(app.GroupExpressions) != 2 || len(app.RuleExpressions) != 1 {
		t.Fatalf("groups=%#v rules=%#v", app.GroupExpressions, app.RuleExpressions)
	}
	groupExpr := app.GroupExpressions["group-nested"]
	if groupExpr["all_of"] == nil {
		t.Fatalf("nested group lost inherited applicability: %#v", groupExpr)
	}
	ruleExpr := app.RuleExpressions["rule-nested"]
	if ruleExpr["all_of"] == nil {
		t.Fatalf("rule lost inherited applicability: %#v", ruleExpr)
	}
	catalog := app.Catalog.Document["applicability"].(map[string]any)
	if got := len(catalog["conditions"].(map[string]any)); got != 4 {
		t.Fatalf("condition count=%d want 4", got)
	}
	if len(app.Holds) != 4 {
		t.Fatalf("holds=%v", app.Holds)
	}
}

func TestBuildApplicabilityPreservesCPELogicalOperatorAndNegation(t *testing.T) {
	logical := &source.Node{
		Name:       "logical-test",
		Attributes: []source.Attribute{{Name: "operator", Value: "OR"}, {Name: "negate", Value: "true"}},
		Children: []*source.Node{
			{Name: "check-fact-ref", Attributes: []source.Attribute{{Name: "id-ref", Value: "oval:def:one"}, {Name: "href", Value: "oval.xml"}}},
			{Name: "check-fact-ref", Attributes: []source.Attribute{{Name: "id-ref", Value: "oval:def:two"}}},
		},
	}
	cpePlatform := &source.Node{
		Name: "platform", Namespace: cpeLanguageNamespace,
		Attributes: []source.Attribute{{Name: "id", Value: "platform:compound"}},
		Children:   []*source.Node{{Name: "title", Text: "compound"}, logical},
	}

	root := &source.Node{Name: "Benchmark", Children: []*source.Node{
		{Name: "platform-specification", Children: []*source.Node{cpePlatform}},
		{Name: "platform", Attributes: []source.Attribute{{Name: "idref", Value: "platform:compound"}}},
	}}
	benchmark := source.Benchmark{ID: "benchmark", SourceTree: root}
	app, err := buildApplicability(source.Package{SourceSHA256: "source"}, benchmark, source.OVALIndex{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	expression := app.BenchmarkExpression
	not, ok := expression["not"].(map[string]any)
	if !ok {
		t.Fatalf("negation lost: %#v", expression)
	}
	anyOf, ok := not["any_of"].([]any)
	if !ok || len(anyOf) != 2 {
		t.Fatalf("OR operator lost: %#v", expression)
	}
	if len(app.Catalog.Document["applicability"].(map[string]any)["conditions"].(map[string]any)) != 2 {
		t.Fatalf("conditions=%#v", app.Catalog)
	}
}

func TestLowerRuleHoldsMultipleCheckReferencesWithoutSelectingOne(t *testing.T) {
	pkg, benchmark, rule := rpminfoFixture()
	rule.CheckRefs = []source.CheckRef{
		{System: "http://oval.mitre.org", Name: "oval:example:def:one"},
		{System: "http://oval.mitre.org", Name: "oval:example:def:two"},
	}
	lowered := LowerRule(pkg, benchmark, rule, source.IndexOVAL(pkg), rpminfoMapping())
	if lowered.Document != nil || lowered.Status != "held" || !strings.Contains(lowered.Reason, "compound XCCDF check semantics") {
		t.Fatalf("lowered=%#v", lowered)
	}
}

func TestLowerRuleClassifiesMixedRefsByComponentName(t *testing.T) {
	pkg, benchmark, rule := rpminfoFixture()
	// Some SCAP 1.4 sources place OCIL refs under an OVAL parent <check>.
	// The parent system must not turn those OCIL alternatives into OVAL
	// Definitions or trigger a false compound-check hold.
	rule.CheckRefs = []source.CheckRef{
		{System: "http://oval.mitre.org/XMLSchema/oval-definitions-5", Selector: "", Name: "oval:example:def:1"},
		{System: "http://oval.mitre.org/XMLSchema/oval-definitions-5", Selector: "hybrid", Name: "ocil:example:questionnaire:1"},
		{System: "http://scap.nist.gov/schema/ocil/2", Selector: "manual", Name: "ocil:example:questionnaire:2"},
		// A duplicate source ref must not create a duplicate native choice.
		{System: "http://scap.nist.gov/schema/ocil/2", Selector: "manual", Name: "ocil:example:questionnaire:2"},
	}
	lowered := LowerRule(pkg, benchmark, rule, source.IndexOVAL(pkg), rpminfoMapping())
	if lowered.Document == nil || lowered.Status != "converted_with_hold" || len(lowered.Documents) != 4 {
		t.Fatalf("lowered=%#v", lowered)
	}
	if strings.Contains(lowered.Reason, "compound XCCDF") {
		t.Fatalf("false compound hold: %q", lowered.Reason)
	}
	ruleDoc := lowered.Documents[len(lowered.Documents)-1].Document["rule"].(map[string]any)
	choices := ruleDoc["assessment_choices"].(map[string]any)
	if _, ok := choices["manual"]; !ok || ruleDoc["default_assessment_choice"] != "source" {
		t.Fatalf("choices=%#v", choices)
	}
	if len(choices) != 3 {
		t.Fatalf("duplicate/non-OVAL choices=%#v", choices)
	}
	for _, name := range []string{"manual", "manual-2"} {
		id := choices[name].(map[string]any)["assessment"].(string)
		found := false
		for _, doc := range lowered.Documents {
			if doc.Kind != "manual-assessment" || doc.Document["assessment"].(map[string]any)["id"] != id {
				continue
			}
			refs := doc.Document["assessment"].(map[string]any)["references"].([]any)
			if len(refs) != 1 {
				t.Fatalf("choice %s refs=%#v", name, refs)
			}
			found = true
		}
		if !found {
			t.Fatalf("choice %s assessment %s missing", name, id)
		}
	}
}

func TestManualAlternativesBindProcedureToExactCheckReference(t *testing.T) {
	pkg, benchmark, rule := rpminfoFixture()
	rule.CheckRefs = []source.CheckRef{
		{System: "http://scap.nist.gov/schema/ocil/2", Selector: "manual", Name: "ocil:example:questionnaire:one", Href: "one.xml"},
		{System: "http://scap.nist.gov/schema/ocil/2", Selector: "manual", Name: "ocil:example:questionnaire:two", Href: "two.xml"},
	}
	rule.SourceTree = &source.Node{Name: "Rule", Children: []*source.Node{
		{Name: "check", Attributes: []source.Attribute{{Name: "system", Value: "http://scap.nist.gov/schema/ocil/2"}, {Name: "selector", Value: "manual"}}, Children: []*source.Node{
			{Name: "check-content-ref", Attributes: []source.Attribute{{Name: "name", Value: "ocil:example:questionnaire:one"}, {Name: "href", Value: "one.xml"}}},
			{Name: "check-content", Text: "Procedure one"},
		}},
		{Name: "check", Attributes: []source.Attribute{{Name: "system", Value: "http://scap.nist.gov/schema/ocil/2"}, {Name: "selector", Value: "manual"}}, Children: []*source.Node{
			{Name: "check-content-ref", Attributes: []source.Attribute{{Name: "name", Value: "ocil:example:questionnaire:two"}, {Name: "href", Value: "two.xml"}}},
			{Name: "check-content", Text: "Procedure two"},
		}},
	}}
	lowered := LowerRule(pkg, benchmark, rule, source.IndexOVAL(pkg), rpminfoMapping())
	if len(lowered.Documents) != 3 {
		t.Fatalf("documents=%d lowered=%#v", len(lowered.Documents), lowered)
	}
	for _, want := range []string{"Procedure one", "Procedure two"} {
		found := false
		for _, doc := range lowered.Documents {
			if doc.Kind != "manual-assessment" {
				continue
			}
			assessment := doc.Document["assessment"].(map[string]any)
			if assessment["procedure"] == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("procedure %q not bound to its exact reference", want)
		}
	}
}

func TestLowerRuleRetainsOCILAlternativeWhenOVALIsDefault(t *testing.T) {
	pkg, benchmark, rule := rpminfoFixture()
	rule.CheckRefs = append(rule.CheckRefs, source.CheckRef{System: "http://scap.nist.gov/schema/ocil/2", Name: "ocil:example:questionnaire:1"})
	lowered := LowerRule(pkg, benchmark, rule, source.IndexOVAL(pkg), rpminfoMapping())
	if lowered.Document == nil || len(lowered.Documents) != 3 {
		t.Fatalf("lowered=%#v", lowered)
	}
	ruleDoc := lowered.Documents[len(lowered.Documents)-1].Document["rule"].(map[string]any)
	choices := ruleDoc["assessment_choices"].(map[string]any)
	if _, ok := choices["manual"]; !ok || ruleDoc["default_assessment_choice"] != "source" {
		t.Fatalf("choices=%#v", choices)
	}
	if !strings.Contains(lowered.Reason, "non-OVAL") {
		t.Fatalf("reason=%q", lowered.Reason)
	}
}

func TestNativeProfilesFlattenInheritanceAndPreserveRefinements(t *testing.T) {
	benchmark := source.Benchmark{ID: "bench", Values: []source.Value{{ID: "value-mode"}}, Rules: []source.Rule{{ID: "rule-a", CheckRefs: []source.CheckRef{{Selector: "automated"}}}, {ID: "rule-b"}, {ID: "rule-c"}}, SourceTree: &source.Node{Name: "Benchmark", Children: []*source.Node{
		{Name: "Group", Attributes: []source.Attribute{{Name: "id", Value: "group-a"}}, Children: []*source.Node{
			{Name: "Rule", Attributes: []source.Attribute{{Name: "id", Value: "rule-a"}}},
			{Name: "Rule", Attributes: []source.Attribute{{Name: "id", Value: "rule-b"}}},
		}},
		{Name: "Group", Attributes: []source.Attribute{{Name: "id", Value: "group-b"}}, Children: []*source.Node{
			{Name: "Rule", Attributes: []source.Attribute{{Name: "id", Value: "rule-c"}}},
		}},
		{Name: "Profile", Attributes: []source.Attribute{{Name: "id", Value: "baseline"}}, Children: []*source.Node{
			{Name: "select", Attributes: []source.Attribute{{Name: "idref", Value: "group-a"}, {Name: "selected", Value: "false"}}},
			{Name: "select", Attributes: []source.Attribute{{Name: "idref", Value: "rule-c"}, {Name: "selected", Value: "false"}}},
		}},
		{Name: "Profile", Attributes: []source.Attribute{{Name: "id", Value: "specialized"}, {Name: "extends", Value: "baseline"}}, Children: []*source.Node{
			{Name: "select", Attributes: []source.Attribute{{Name: "idref", Value: "group-a"}, {Name: "selected", Value: "true"}}},
			{Name: "select", Attributes: []source.Attribute{{Name: "idref", Value: "rule-b"}, {Name: "selected", Value: "false"}}},
			{Name: "refine-rule", Attributes: []source.Attribute{{Name: "idref", Value: "rule-a"}, {Name: "selector", Value: "automated"}, {Name: "severity", Value: "high"}}},
			{Name: "set-value", Attributes: []source.Attribute{{Name: "idref", Value: "value-mode"}, {Name: "selector", Value: "active"}}},
		}},
	}}}
	nativeIDs := map[string]string{"rule-a": "native-a", "rule-b": "native-b", "rule-c": "native-c"}
	profiles, err := resolveNativeProfiles(benchmark, nativeIDs)
	if err != nil {
		t.Fatal(err)
	}
	if len(profiles) != 2 {
		t.Fatalf("profiles=%#v", profiles)
	}
	baseline := profiles[0].(map[string]any)
	if got := baseline["disabled_rules"]; !reflect.DeepEqual(got, []any{"native-a", "native-b", "native-c"}) {
		t.Fatalf("baseline disabled=%#v", got)
	}
	specialized := profiles[1].(map[string]any)
	if got := specialized["disabled_rules"]; !reflect.DeepEqual(got, []any{"native-b", "native-c"}) {
		t.Fatalf("specialized disabled=%#v", got)
	}
	params := specialized["parameters"].(map[string]any)
	if len(params["source_refine_rules"].([]any)) != 1 || len(params["source_set_values"].([]any)) != 1 {
		t.Fatalf("refinement provenance=%#v", params)
	}
	if params["effective_refine_rule_check_selectors"].(map[string]any)["rule-a"] != "automated" {
		t.Fatalf("refine-rule selector was not resolved: %#v", params)
	}
	override := params["effective_value_overrides"].(map[string]any)["value-mode"].(map[string]any)
	if override["source_value"] != "" {
		t.Fatalf("unexpected source value=%#v", override)
	}
}

func TestNativeProfilesRejectInheritanceAndSelectorHolds(t *testing.T) {
	benchmark := source.Benchmark{ID: "bench", Rules: []source.Rule{{ID: "rule-a"}}, SourceTree: &source.Node{Name: "Benchmark", Children: []*source.Node{
		{Name: "Rule", Attributes: []source.Attribute{{Name: "id", Value: "rule-a"}}},
		{Name: "Profile", Attributes: []source.Attribute{{Name: "id", Value: "p"}, {Name: "extends", Value: "missing"}}},
	}}}
	if _, err := resolveNativeProfiles(benchmark, map[string]string{"rule-a": "native-a"}); err == nil || !strings.Contains(err.Error(), "extends missing Profile") {
		t.Fatalf("expected missing parent hold, got %v", err)
	}
	benchmark.SourceTree.Children[1].Attributes = []source.Attribute{{Name: "id", Value: "p"}, {Name: "extends", Value: "p"}}
	if _, err := resolveNativeProfiles(benchmark, map[string]string{"rule-a": "native-a"}); err == nil || !strings.Contains(err.Error(), "inheritance cycle") {
		t.Fatalf("expected cycle hold, got %v", err)
	}
}

func TestNativeProfilesHonorAuthoredRuleDefaultSelection(t *testing.T) {
	benchmark := source.Benchmark{ID: "bench", Rules: []source.Rule{{ID: "rule-a", Selected: "false"}}, SourceTree: &source.Node{Name: "Benchmark", Children: []*source.Node{
		{Name: "Rule", Attributes: []source.Attribute{{Name: "id", Value: "rule-a"}, {Name: "selected", Value: "false"}}},
		{Name: "Profile", Attributes: []source.Attribute{{Name: "id", Value: "default"}}},
	}}}
	profiles, err := resolveNativeProfiles(benchmark, map[string]string{"rule-a": "native-a"})
	if err != nil {
		t.Fatal(err)
	}
	if got := profiles[0].(map[string]any)["disabled_rules"]; !reflect.DeepEqual(got, []any{"native-a"}) {
		t.Fatalf("authored Rule selected=false was lost: %#v", got)
	}
}

func TestNativeProfilesRejectUnresolvedRefineRuleSelector(t *testing.T) {
	benchmark := source.Benchmark{ID: "bench", Rules: []source.Rule{{ID: "rule-a", CheckRefs: []source.CheckRef{{Selector: "automated"}}}}, SourceTree: &source.Node{Name: "Benchmark", Children: []*source.Node{
		{Name: "Rule", Attributes: []source.Attribute{{Name: "id", Value: "rule-a"}}},
		{Name: "Profile", Attributes: []source.Attribute{{Name: "id", Value: "p"}}, Children: []*source.Node{{Name: "refine-rule", Attributes: []source.Attribute{{Name: "idref", Value: "rule-a"}, {Name: "selector", Value: "manual"}}}}},
	}}}
	if _, err := resolveNativeProfiles(benchmark, map[string]string{"rule-a": "native-a"}); err == nil || !strings.Contains(err.Error(), "does not resolve to a Rule check") {
		t.Fatalf("expected refine-rule selector hold, got %v", err)
	}
}

func TestNormalizeStateOperationUsesTypedIPSetOperators(t *testing.T) {
	mapping := profile.Mapping{Native: profile.NativeMapping{StateValueEnums: map[string][]string{}}}
	cases := []struct {
		datatype string
		op       string
		want     string
	}{
		{"ipv4_address", "subset_of", "ipv4_subset_of"},
		{"ipv4_address", "superset_of", "ipv4_superset_of"},
		{"ipv6_address", "subset_of", "ipv6_subset_of"},
		{"ipv6_address", "superset_of", "ipv6_superset_of"},
		{"string", "subset_of", "subset_of"},
	}
	for _, tc := range cases {
		if got := normalizeStateOperation(mapping, "value", tc.op, tc.datatype); got != tc.want {
			t.Errorf("normalizeStateOperation(%q, %q)=%q, want %q", tc.datatype, tc.op, got, tc.want)
		}
	}
}

func TestLowerLocalLiteralUsesEnclosingDatatype(t *testing.T) {
	variable := &source.Node{
		Name:       "local_variable",
		Attributes: []source.Attribute{{Name: "id", Value: "oval:example:var:1"}, {Name: "datatype", Value: "int"}},
		Children:   []*source.Node{{Name: "literal_component", Text: "9"}},
	}
	got, err := (&variableLowerer{}).localExpression(variable)
	if err != nil {
		t.Fatal(err)
	}
	literal := got["literal"].(map[string]any)
	if literal["datatype"] != "integer" || literal["value"] != int64(9) {
		t.Fatalf("literal=%#v", literal)
	}
}

func TestLowerCriteriaPreservesNestedNegation(t *testing.T) {
	lowerer := &definitionLowerer{
		tests: map[string]loweredTest{"oval:example:tst:1": {ID: "native-test"}},
	}
	criteria := &source.Node{
		Name:       "criteria",
		Attributes: []source.Attribute{{Name: "operator", Value: "AND"}, {Name: "negate", Value: "true"}},
		Children:   []*source.Node{{Name: "criterion", Attributes: []source.Attribute{{Name: "test_ref", Value: "oval:example:tst:1"}}}},
	}
	got, err := lowerer.lowerCriteria(criteria)
	if err != nil {
		t.Fatal(err)
	}
	not, ok := got["not"].(map[string]any)
	if !ok || not["test"] != "native-test" {
		t.Fatalf("nested negation=%#v", got)
	}
}

func TestLowerObjectPreservesProfiledNilSelector(t *testing.T) {
	mapping := unixFileTraversalMapping()
	mapping.Native.NullableSelectors = []string{"filename"}
	object := &source.Node{Name: "file_object", Children: []*source.Node{
		{Name: "path", Text: "/usr/lib"},
		{Name: "filename", Attributes: []source.Attribute{{Name: "xsi:nil", Value: "true"}}},
	}}
	got, err := lowerObjectWithResolver(object, mapping, source.OVALIndex{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if value, ok := got["filename"]; !ok || value != nil {
		t.Fatalf("profiled xsi:nil selector was not represented as explicit null: %#v", got)
	}
}

func TestLowerObjectLeavesUnprofiledNilSelectorAbsent(t *testing.T) {
	mapping := unixFileTraversalMapping()
	object := &source.Node{Name: "file_object", Children: []*source.Node{
		{Name: "path", Text: "/usr/lib"},
		{Name: "filename", Attributes: []source.Attribute{{Name: "xsi:nil", Value: "true"}}},
	}}
	got, err := lowerObjectWithResolver(object, mapping, source.OVALIndex{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got["filename"]; ok {
		t.Fatalf("unprofiled xsi:nil selector was invented: %#v", got)
	}
}

func TestNormalizeStateOperationUsesSourceDatatype(t *testing.T) {
	mapping := profile.Mapping{}
	cases := map[string]string{
		"float":   "float_greater_than_or_equal",
		"version": "version_less_than",
		"ipv4":    "ipv4_subset_of",
		"string":  "greater_than_or_equal",
	}
	for datatype, want := range cases {
		if got := normalizeStateOperation(mapping, "value", map[string]string{
			"float": "greater_than_or_equal", "version": "less_than",
			"ipv4": "subset_of", "string": "greater_than_or_equal",
		}[datatype], datatype); got != want {
			t.Errorf("datatype %q: got %q, want %q", datatype, got, want)
		}
	}
}

func TestLowerCollectionParameterWithoutOperationProfileIsDirectOperand(t *testing.T) {
	mapping := profile.Mapping{
		Capability: "windows.wmi.query",
		Native: profile.NativeMapping{
			CollectionParameters: map[string]profile.Parameter{
				"namespace": {Type: "string", Required: true},
				"query":     {Type: "string", Required: true},
			},
			CollectionParameterSourceMap: map[string]string{
				"namespace": "namespace",
				"query":     "wql",
			},
		},
		MigrationCrosswalk: profile.MigrationCrosswalk{Object: map[string]string{
			"namespace": "object.namespace",
			"wql":       "object.query",
		}},
	}
	object := &source.Node{Name: "wmi57_object", Children: []*source.Node{
		{Name: "namespace", Text: `root\\cimv2`},
		{Name: "wql", Text: "SELECT Name FROM Win32_OperatingSystem"},
	}}
	got, err := lowerObjectWithResolver(object, mapping, source.OVALIndex{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got["namespace"] != `root\\cimv2` || got["query"] != "SELECT Name FROM Win32_OperatingSystem" {
		t.Fatalf("direct collection operands=%#v", got)
	}
	if _, ok := got["namespace"].(map[string]any); ok {
		t.Fatalf("namespace was lowered as a comparison predicate: %#v", got)
	}
}

func TestLowerCollectionParameterAcceptsCanonicalSourceToNativeMapping(t *testing.T) {
	mapping := profile.Mapping{
		Capability: "windows.wmi.query",
		Native: profile.NativeMapping{
			CollectionParameters: map[string]profile.Parameter{
				"namespace": {Type: "string", Required: true},
				"query":     {Type: "string", Required: true},
			},
			// Canonical schema mapping files use source field -> native field.
			CollectionParameterSourceMap: map[string]string{
				"namespace": "namespace",
				"wql":       "query",
			},
		},
		MigrationCrosswalk: profile.MigrationCrosswalk{Object: map[string]string{
			"namespace": "object.namespace",
			"wql":       "object.query",
		}},
	}
	object := &source.Node{Name: "wmi57_object", Children: []*source.Node{
		{Name: "namespace", Text: `root\\cimv2`},
		{Name: "wql", Text: "SELECT Name FROM Win32_OperatingSystem"},
	}}
	got, err := lowerObjectWithResolver(object, mapping, source.OVALIndex{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got["query"] != "SELECT Name FROM Win32_OperatingSystem" {
		t.Fatalf("canonical source-to-native mapping produced %#v", got)
	}
}

func TestLowerCollectionParameterWithoutOperationProfileRejectsNonEquals(t *testing.T) {
	mapping := profile.Mapping{
		Capability: "windows.wmi.query",
		Native: profile.NativeMapping{
			CollectionParameters:         map[string]profile.Parameter{"namespace": {Type: "string"}},
			CollectionParameterSourceMap: map[string]string{"namespace": "namespace"},
		},
		MigrationCrosswalk: profile.MigrationCrosswalk{Object: map[string]string{"namespace": "object.namespace"}},
	}
	object := &source.Node{Name: "wmi57_object", Children: []*source.Node{{
		Name: "namespace", Text: `root\\.*`, Attributes: []source.Attribute{{Name: "operation", Value: "pattern match"}},
	}}}
	if _, err := lowerObjectWithResolver(object, mapping, source.OVALIndex{}, nil); err == nil || !strings.Contains(err.Error(), "no profiled source operations") {
		t.Fatalf("err=%v", err)
	}
}

func TestMaterializeFilesystemDefaultIgnoresHierarchyTraversal(t *testing.T) {
	variables := &variableLowerer{sourceDefaults: &source.OVALSchemaDefaults{
		UniqueAttributeDefaults: map[string]string{"recurse_file_system": "all"},
	}}
	out := map[string]any{}
	mapping := profile.Mapping{Capability: "windows.registry", Native: profile.NativeMapping{
		TraversalDefinition: "hierarchy_traversal",
	}}
	if err := materializeObjectSchemaDefaults(mapping, out, variables); err != nil {
		t.Fatal(err)
	}
	if _, ok := out["filesystem"]; ok {
		t.Fatalf("filesystem default invented for hierarchy capability: %#v", out)
	}
}

func TestLowerCollectionParameterPatternUsesProfiledLiteralOperation(t *testing.T) {
	mapping := profile.Mapping{
		Capability: "independent.shellcommand",
		Native: profile.NativeMapping{
			SelectorMap:                         map[string]string{"pattern": "pattern"},
			CollectionParameters:                map[string]profile.Parameter{"pattern": {Type: "string"}},
			CollectionParameterSourceMap:        map[string]string{"pattern": "pattern"},
			CollectionParameterSourceOperations: map[string][]string{"pattern": {"equals", "pattern match"}},
		},
		MigrationCrosswalk: profile.MigrationCrosswalk{},
	}
	object := &source.Node{Name: "shellcommand_object", Children: []*source.Node{
		{Name: "pattern", Text: `^ok\\s+$`, Attributes: []source.Attribute{{Name: "operation", Value: "pattern_match"}}},
	}}
	got, err := lowerObjectWithResolver(object, mapping, source.OVALIndex{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	predicate := got["pattern"].(map[string]any)
	if predicate["equals"] != `^ok\\s+$` {
		t.Fatalf("collection pattern=%#v; expected literal equals", predicate)
	}
	if _, exists := predicate["matches_regex"]; exists {
		t.Fatalf("collection pattern was lowered as a predicate regex: %#v", predicate)
	}
}

func TestVariableObjectComponentCarriesCapabilityIdentity(t *testing.T) {
	mapping := profile.Mapping{
		Capability: "independent.textfilecontent",
		Source:     profile.SourceMapping{Object: "textfilecontent_object"},
		Native: profile.NativeMapping{
			SelectorMap:   map[string]string{"full_path": "full_path"},
			StateFieldMap: map[string]string{"subexpression": "subexpression"},
		},
		MigrationCrosswalk: profile.MigrationCrosswalk{},
	}
	object := &source.Node{Name: "textfilecontent_object", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:obj:1"}}, Children: []*source.Node{{Name: "full_path", Text: "/etc/example"}}}
	root := &source.Node{Name: "oval_definitions", Children: []*source.Node{object}}
	variables := &variableLowerer{index: source.IndexOVAL(source.Package{SourceTree: root}), mappings: map[string]profile.Mapping{"independent.textfilecontent": mapping}}
	node := &source.Node{Name: "object_component", Attributes: []source.Attribute{{Name: "object_ref", Value: "oval:example:obj:1"}, {Name: "item_field", Value: "subexpression"}}}
	got, err := variables.objectComponentExpression(node)
	if err != nil {
		t.Fatal(err)
	}
	objectValue := got["values"].(map[string]any)["object"].(map[string]any)
	if objectValue["capability"] != "independent.textfilecontent" {
		t.Fatalf("variable Object capability=%#v", objectValue["capability"])
	}
}

func TestLowerCollectionParameterVariableUsesDirectExecutionOperand(t *testing.T) {
	mapping := profile.Mapping{
		Capability: "independent.shellcommand",
		Source:     profile.SourceMapping{Object: "shellcommand_object"},
		Native: profile.NativeMapping{
			SelectorMap: map[string]string{"command": "command"},
			CollectionParameters: map[string]profile.Parameter{
				"command": {Type: "string", Required: true, AllowVariable: true},
			},
			CollectionParameterSourceMap:        map[string]string{"command": "command"},
			CollectionParameterSourceOperations: map[string][]string{"command": {"equals"}},
		},
	}
	root := &source.Node{Name: "oval_definitions", Children: []*source.Node{
		{Name: "shellcommand_object", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:obj:1"}}, Children: []*source.Node{{
			Name: "command", Attributes: []source.Attribute{{Name: "var_ref", Value: "oval:example:var:1"}},
		}}},
		{Name: "constant_variable", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:var:1"}, {Name: "datatype", Value: "string"}}, Children: []*source.Node{{Name: "value", Text: "printf test"}}},
	}}
	variables := &variableLowerer{index: source.IndexOVAL(source.Package{SourceTree: root}), mappings: map[string]profile.Mapping{mapping.Capability: mapping}, declarations: map[string]any{}, resolving: map[string]bool{}}
	got, err := lowerObjectWithResolver(root.Children[0], mapping, variables.index, variables)
	if err != nil {
		t.Fatal(err)
	}
	command, ok := got["command"].(map[string]any)
	if !ok || command["variable"] != variables.nativeName("oval:example:var:1") {
		t.Fatalf("command selector=%#v; want direct Variable reference", got["command"])
	}
}

func TestLowerCollectionParameterPatternVariableRemainsPredicate(t *testing.T) {
	mapping := profile.Mapping{
		Capability: "independent.shellcommand",
		Source:     profile.SourceMapping{Object: "shellcommand_object"},
		Native: profile.NativeMapping{
			SelectorMap: map[string]string{"pattern": "pattern"},
			CollectionParameters: map[string]profile.Parameter{
				"pattern": {Type: "string", AllowVariable: true},
			},
			CollectionParameterSourceMap:        map[string]string{"pattern": "pattern"},
			CollectionParameterSourceOperations: map[string][]string{"pattern": {"pattern match"}},
		},
	}
	root := &source.Node{Name: "oval_definitions", Children: []*source.Node{
		{Name: "shellcommand_object", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:obj:1"}}, Children: []*source.Node{{
			Name: "pattern", Attributes: []source.Attribute{{Name: "operation", Value: "pattern match"}, {Name: "var_ref", Value: "oval:example:var:1"}},
		}}},
		{Name: "constant_variable", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:var:1"}, {Name: "datatype", Value: "string"}}, Children: []*source.Node{{Name: "value", Text: `^ok$`}}},
	}}
	variables := &variableLowerer{index: source.IndexOVAL(source.Package{SourceTree: root}), mappings: map[string]profile.Mapping{mapping.Capability: mapping}, declarations: map[string]any{}, resolving: map[string]bool{}}
	got, err := lowerObjectWithResolver(root.Children[0], mapping, variables.index, variables)
	if err != nil {
		t.Fatal(err)
	}
	pattern := got["pattern"].(map[string]any)
	if _, direct := pattern["variable"]; direct || pattern["matches_regex"].(map[string]any)["variable"] == nil {
		t.Fatalf("pattern selector=%#v; want predicate Variable reference", pattern)
	}
}

func TestLocalIntegerVariableAddsOnlyExplicitStringConversion(t *testing.T) {
	mapping := profile.Mapping{
		Capability: "independent.textfilecontent",
		Source:     profile.SourceMapping{Object: "textfilecontent_object"},
		Native: profile.NativeMapping{
			StateFieldMap:  map[string]string{"subexpression": "subexpression"},
			FieldDatatypes: map[string][]string{"subexpression": {"string", "integer"}},
		},
	}
	root := &source.Node{Name: "oval_definitions", Children: []*source.Node{
		{Name: "textfilecontent_object", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:obj:1"}}},
	}}
	v := &variableLowerer{index: source.IndexOVAL(source.Package{SourceTree: root}), mappings: map[string]profile.Mapping{mapping.Capability: mapping}}
	local := &source.Node{Name: "local_variable", Attributes: []source.Attribute{{Name: "datatype", Value: "int"}}, Children: []*source.Node{{
		Name: "object_component", Attributes: []source.Attribute{{Name: "object_ref", Value: "oval:example:obj:1"}, {Name: "item_field", Value: "subexpression"}},
	}}}
	got, err := v.localExpression(local)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got["to_integer"]; !ok {
		t.Fatalf("integer lexical expression=%#v; want explicit to_integer", got)
	}
}

func TestLocalIntegerCountVariableIsNotImplicitlyCast(t *testing.T) {
	mapping := profile.Mapping{
		Capability: "unix.password",
		Source:     profile.SourceMapping{Object: "password_object"},
		Native: profile.NativeMapping{
			StateFieldMap:  map[string]string{"user_id": "user_id"},
			FieldDatatypes: map[string][]string{"user_id": {"integer"}},
		},
	}
	root := &source.Node{Name: "oval_definitions", Children: []*source.Node{
		{Name: "password_object", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:obj:1"}}},
	}}
	v := &variableLowerer{index: source.IndexOVAL(source.Package{SourceTree: root}), mappings: map[string]profile.Mapping{mapping.Capability: mapping}}
	local := &source.Node{Name: "local_variable", Attributes: []source.Attribute{{Name: "datatype", Value: "int"}}, Children: []*source.Node{{
		Name: "count", Children: []*source.Node{{Name: "object_component", Attributes: []source.Attribute{{Name: "object_ref", Value: "oval:example:obj:1"}, {Name: "item_field", Value: "user_id"}}}},
	}}}
	got, err := v.localExpression(local)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got["to_integer"]; ok {
		t.Fatalf("typed count was incorrectly cast: %#v", got)
	}
}

func TestLowerObjectMaterializesPinnedOVALFilesystemDefault(t *testing.T) {
	mapping := profile.Mapping{
		Capability: "independent.textfilecontent",
		// The textfilecontent mapping identifies its filesystem scope through
		// the pinned source-behavior crosswalk; it need not duplicate that fact
		// in the optional traversal convenience flags.
		Native:             profile.NativeMapping{},
		MigrationCrosswalk: profile.MigrationCrosswalk{Traversal: map[string]string{"recurse_file_system.all": "all"}},
	}
	variables := &variableLowerer{sourceDefaults: &source.OVALSchemaDefaults{UniqueAttributeDefaults: map[string]string{"recurse_file_system": "all"}}}
	object := &source.Node{Name: "textfilecontent_object"}
	got, err := lowerObjectWithResolver(object, mapping, source.OVALIndex{}, variables)
	if err != nil {
		t.Fatal(err)
	}
	if got["filesystem"] != "all" {
		t.Fatalf("filesystem default=%#v; want source-schema default", got["filesystem"])
	}
}

func TestLowerNullableCollectionParameterPreservesNull(t *testing.T) {
	mapping := profile.Mapping{
		Capability: "windows.cmdlet",
		Native: profile.NativeMapping{
			CollectionParameters: map[string]profile.Parameter{
				"module_id": {Type: "string", Required: true, Nullable: true},
			},
		},
		MigrationCrosswalk: profile.MigrationCrosswalk{Object: map[string]string{
			"module_id": "object.module_id",
		}},
	}
	object := &source.Node{Name: "cmdlet_object", Children: []*source.Node{{
		Name: "module_id", Attributes: []source.Attribute{{Name: "xsi:nil", Value: "true"}},
	}}}
	if !source.IsNil(object.Children[0]) {
		t.Fatal("test node was not recognized as nil")
	}
	if !nullableSelector(mapping, "module_id", "module_id") {
		t.Fatalf("mapping nullable parameter was not recognized: %#v", mapping.Native.CollectionParameters)
	}
	got, err := lowerObjectWithResolver(object, mapping, source.OVALIndex{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if value, ok := got["module_id"]; !ok || value != nil {
		t.Fatalf("nullable collection parameter=%#v", got)
	}
}

func TestDatatypeCompatibilityDoesNotGateNativeTypedValue(t *testing.T) {
	mapping := registryDwordTestMapping()
	value := &source.Node{Name: "value", Text: "255", Attributes: []source.Attribute{{Name: "datatype", Value: "int"}, {Name: "operation", Value: "equals"}}}
	state, variables := registryDwordTestState(value, nil)
	got, err := lowerStateWithResolverModeContext(state, mapping, variables, false, compatibilityContext{StateOperator: "and", TestExistence: "all_exist"})
	if err != nil {
		t.Fatalf("native typed value was incorrectly gated by string adapter: %v", err)
	}
	if got["value"].(map[string]any)["equals"] != int64(255) {
		t.Fatalf("native typed value=%#v", got)
	}
}

func TestLowerCollectionParameterRecordPreservesFields(t *testing.T) {
	mapping := profile.Mapping{
		Capability: "windows.cmdlet",
		Native: profile.NativeMapping{
			CollectionParameters: map[string]profile.Parameter{
				"parameters": {SchemaRef: "object_record", Required: true},
			},
			CollectionParameterSourceMap: map[string]string{"parameters": "parameters"},
		},
		MigrationCrosswalk: profile.MigrationCrosswalk{Object: map[string]string{
			"parameters": "object.parameters",
		}},
	}
	object := &source.Node{Name: "cmdlet_object", Children: []*source.Node{{
		Name: "parameters", Attributes: []source.Attribute{{Name: "datatype", Value: "record"}}, Children: []*source.Node{
			{Name: "field", Text: "Win32_UserAccount", Attributes: []source.Attribute{{Name: "name", Value: "class"}}},
			{Name: "field", Text: "PasswordRequired=False", Attributes: []source.Attribute{{Name: "name", Value: "filter"}}},
		},
	}}}
	got, err := lowerObjectWithResolver(object, mapping, source.OVALIndex{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"fields": map[string]any{
		"class":  map[string]any{"equals": "Win32_UserAccount", "selection_match": "every"},
		"filter": map[string]any{"equals": "PasswordRequired=False", "selection_match": "every"},
	}}
	if !reflect.DeepEqual(got["parameters"], want) {
		t.Fatalf("record parameter=%#v, want %#v", got["parameters"], want)
	}
}

func TestLowerCollectionParameterRecordRejectsDuplicateFields(t *testing.T) {
	mapping := profile.Mapping{
		Capability: "windows.cmdlet",
		Native: profile.NativeMapping{
			CollectionParameters:         map[string]profile.Parameter{"parameters": {SchemaRef: "object_record"}},
			CollectionParameterSourceMap: map[string]string{"parameters": "parameters"},
		},
		MigrationCrosswalk: profile.MigrationCrosswalk{Object: map[string]string{"parameters": "object.parameters"}},
	}
	object := &source.Node{Name: "cmdlet_object", Children: []*source.Node{{
		Name: "parameters", Attributes: []source.Attribute{{Name: "datatype", Value: "record"}}, Children: []*source.Node{
			{Name: "field", Text: "one", Attributes: []source.Attribute{{Name: "name", Value: "x"}}},
			{Name: "field", Text: "two", Attributes: []source.Attribute{{Name: "name", Value: "x"}}},
		},
	}}}
	if _, err := lowerObjectWithResolver(object, mapping, source.OVALIndex{}, nil); err == nil || !strings.Contains(err.Error(), "occurs more than once") {
		t.Fatalf("duplicate record field was accepted: %v", err)
	}
}

func TestVariableReferenceForMapsCapabilityEnumValues(t *testing.T) {
	const variableID = "oval:example:var:hashes"
	root := &source.Node{Name: "oval_definitions", Children: []*source.Node{{
		Name: "constant_variable", Attributes: []source.Attribute{{Name: "id", Value: variableID}, {Name: "datatype", Value: "string"}},
		Children: []*source.Node{{Name: "value", Text: "SHA-224"}, {Name: "value", Text: "SHA-256"}},
	}}}
	v := &variableLowerer{index: source.IndexOVAL(source.Package{SourceTree: root}), declarations: map[string]any{}, resolving: map[string]bool{}}
	mapping := profile.Mapping{Native: profile.NativeMapping{
		SelectorMap:            map[string]string{"hash_type": "algorithm"},
		SelectorValueCrosswalk: map[string]string{"hash_type": "hash_algorithm"},
		SelectorValueEnums:     map[string][]string{"algorithm": {"sha224", "sha256"}},
	}, MigrationCrosswalk: profile.MigrationCrosswalk{ValueMaps: map[string]map[string]string{
		"hash_algorithm": {"SHA-224": "sha224", "SHA-256": "sha256"},
	}}}
	if _, err := v.referenceFor(variableID, mapping, "hash_type"); err != nil {
		t.Fatal(err)
	}
	name := v.nativeName(variableID)
	expression := v.declarations[name].(map[string]any)["expression"].(map[string]any)
	literal := expression["literal"].(map[string]any)
	got := literal["value"].([]any)
	if len(got) != 2 || got[0] != "sha224" || got[1] != "sha256" {
		t.Fatalf("mapped variable values = %#v", got)
	}
}

func TestVariableReferenceForMapsDirectLocalEnumValueWithoutMutatingSource(t *testing.T) {
	const variableID = "oval:example:var:hive"
	root := &source.Node{Name: "oval_definitions", Children: []*source.Node{{
		Name: "local_variable", Attributes: []source.Attribute{{Name: "id", Value: variableID}, {Name: "datatype", Value: "string"}},
		Children: []*source.Node{{Name: "literal_component", Text: "HKEY_LOCAL_MACHINE"}},
	}}}
	v := &variableLowerer{index: source.IndexOVAL(source.Package{SourceTree: root}), declarations: map[string]any{}, resolving: map[string]bool{}}
	mapping := profile.Mapping{Capability: "windows.registry", Native: profile.NativeMapping{
		SelectorMap:            map[string]string{"hive": "hive"},
		SelectorValueCrosswalk: map[string]string{"hive": "hive"},
		SelectorValueEnums:     map[string][]string{"hive": {"local_machine", "current_user"}},
	}, MigrationCrosswalk: profile.MigrationCrosswalk{ValueMaps: map[string]map[string]string{
		"hive": {"HKEY_LOCAL_MACHINE": "local_machine", "HKEY_CURRENT_USER": "current_user"},
	}}}
	got, err := v.referenceFor(variableID, mapping, "hive")
	if err != nil {
		t.Fatal(err)
	}
	translated, ok := got["variable"].(string)
	if !ok || translated == v.nativeName(variableID) {
		t.Fatalf("referenceFor returned original/non-variable reference: %#v", got)
	}
	original := v.declarations[v.nativeName(variableID)].(map[string]any)
	originalValue := original["expression"].(map[string]any)["literal"].(map[string]any)["value"]
	if originalValue != "HKEY_LOCAL_MACHINE" {
		t.Fatalf("source Variable declaration was mutated: %#v", original)
	}
	copyDeclaration, ok := v.declarations[translated].(map[string]any)
	if !ok {
		t.Fatalf("translated declaration missing: %#v", v.declarations)
	}
	copyValue := copyDeclaration["expression"].(map[string]any)["literal"].(map[string]any)["value"]
	if copyValue != "local_machine" {
		t.Fatalf("translated local Variable value=%#v, want local_machine", copyValue)
	}
}

func TestLowerStateRecordPreservesStructuredWMIFields(t *testing.T) {
	state := &source.Node{Name: "wmi57_state", Children: []*source.Node{{
		Name: "result", Attributes: []source.Attribute{{Name: "datatype", Value: "record"}, {Name: "entity_check", Value: "at least one"}}, Children: []*source.Node{
			{Name: "field", Text: "0", Attributes: []source.Attribute{{Name: "name", Value: "processid"}, {Name: "datatype", Value: "int"}, {Name: "operation", Value: "greater than or equal"}}},
			{Name: "field", Text: ".*", Attributes: []source.Attribute{{Name: "name", Value: "description"}, {Name: "operation", Value: "pattern match"}}},
		},
	}}}
	mapping := profile.Mapping{Capability: "windows.wmi.query", Native: profile.NativeMapping{StateFieldMap: map[string]string{"result": "result"}}, MigrationCrosswalk: profile.MigrationCrosswalk{
		Operation: map[string]string{"greater than or equal": "greater_than_or_equal", "pattern match": "matches_regex", "equals": "equals"},
		Check:     map[string]string{"at least one": "one_or_more", "all": "every"},
	}}
	got, err := lowerStateWithResolverMode(state, mapping, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	result := got["result"].(map[string]any)["record"].(map[string]any)
	if result["records_matching"] != "one_or_more" {
		t.Fatalf("record cardinality = %#v", result)
	}
	fields := result["fields"].(map[string]any)
	if fields["processid"].(map[string]any)["greater_than_or_equal"] != int64(0) && fields["processid"].(map[string]any)["greater_than_or_equal"] != 0 {
		t.Fatalf("processid predicate = %#v", fields["processid"])
	}
	if fields["description"].(map[string]any)["matches_regex"] != ".*" {
		t.Fatalf("description predicate = %#v", fields["description"])
	}
}

func TestLowerLegacyWMIProjectsSelectedScalarIntoRecord(t *testing.T) {
	mapping := profile.Mapping{
		Capability: "windows.wmi.query",
		Source:     profile.SourceMapping{Test: "wmi57_test", Object: "wmi57_object", State: "wmi57_state"},
		Native: profile.NativeMapping{
			CollectionParameters: map[string]profile.Parameter{
				"namespace": {Type: "string", Required: true},
				"query":     {Type: "string", Required: true},
			},
			CollectionParameterSourceMap: map[string]string{"namespace": "namespace", "wql": "query"},
			StateFieldMap:                map[string]string{"result": "result"},
			FieldDatatypes:               map[string][]string{"result": {"record"}},
		},
		MigrationCrosswalk: profile.MigrationCrosswalk{
			Object:    map[string]string{"namespace": "object.namespace", "wql": "object.query"},
			Operation: map[string]string{"pattern match": "matches_regex", "equals": "equals"},
			Check:     map[string]string{"at least one": "one_or_more", "all": "every"},
			Existence: map[string]string{"at_least_one_exists": "one_or_more"},
		},
	}
	const testID = "oval:example:tst:wmi"
	root := &source.Node{Name: "oval_definitions", Children: []*source.Node{
		{Name: "wmi57_test", Attributes: []source.Attribute{{Name: "id", Value: testID}, {Name: "check", Value: "at least one"}, {Name: "check_existence", Value: "at_least_one_exists"}}, Children: []*source.Node{
			{Name: "object", Attributes: []source.Attribute{{Name: "object_ref", Value: "oval:example:obj:wmi"}}},
			{Name: "state", Attributes: []source.Attribute{{Name: "state_ref", Value: "oval:example:ste:wmi"}}},
		}},
		{Name: "wmi57_object", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:obj:wmi"}}, Children: []*source.Node{
			{Name: "namespace", Text: `root\\cimv2`},
			{Name: "wql", Text: "SELECT Name FROM Win32_LogicalDisk WHERE DriveType=3"},
		}},
		{Name: "wmi57_state", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:ste:wmi"}}, Children: []*source.Node{
			{Name: "result", Text: `^C:\\$`, Attributes: []source.Attribute{{Name: "datatype", Value: "string"}, {Name: "operation", Value: "pattern match"}, {Name: "entity_check", Value: "at least one"}}},
		}},
	}}
	index := source.IndexOVAL(source.Package{SourceTree: root})
	lowered, err := lowerSourceTest(index.Tests[testID], index, map[string]profile.Mapping{mapping.Capability: mapping}, nil)
	if err != nil {
		t.Fatal(err)
	}
	fields := lowered.Document["require"].(map[string]any)["fields"].(map[string]any)
	result := fields["result"].(map[string]any)["record"].(map[string]any)
	if result["records_found"] != "one_or_more" || result["records_matching"] != "one_or_more" {
		t.Fatalf("record cardinality=%#v", result)
	}
	projected := result["fields"].(map[string]any)
	name := projected["Name"].(map[string]any)
	if name["matches_regex"] != `^C:\\$` {
		t.Fatalf("selected-field predicate=%#v", name)
	}
	if got := index.States["oval:example:ste:wmi"].Children[0].Attributes[0].Value; got != "string" {
		t.Fatalf("source State mutated, datatype=%q", got)
	}
}

func TestLegacyWMISelectedFieldRejectsNonSingleProjection(t *testing.T) {
	for _, query := range []string{"SELECT Name, Size FROM Win32_LogicalDisk", "SELECT * FROM Win32_LogicalDisk", "SELECT Name AS Disk FROM Win32_LogicalDisk"} {
		if field, ok := legacyWMISelectedField(query); ok {
			t.Fatalf("query %q projected %q", query, field)
		}
	}
	if field, ok := legacyWMISelectedField(" select  Name from Win32_LogicalDisk "); !ok || field != "Name" {
		t.Fatalf("single projection field=%q ok=%v", field, ok)
	}
}

func TestLowerObjectRecordSplitsCmdletSelectPropertyList(t *testing.T) {
	node := &source.Node{Name: "select", Children: []*source.Node{{
		Name: "field", Text: " FullName, LastWriteTime ", Attributes: []source.Attribute{{Name: "name", Value: "property"}},
	}}}
	got, err := lowerObjectRecord(node, "select", nil)
	if err != nil {
		t.Fatal(err)
	}
	fields := got["fields"].(map[string]any)
	property := fields["property"].(map[string]any)
	want := []any{"FullName", "LastWriteTime"}
	if !reflect.DeepEqual(property["equals"], want) {
		t.Fatalf("property list=%#v, want %#v", property["equals"], want)
	}
	if property["value_match"] != "every" || property["selection_match"] != "every" {
		t.Fatalf("property cardinality=%#v", property)
	}
}

func TestLowerObjectRecordRejectsEmptyCmdletSelectProperty(t *testing.T) {
	node := &source.Node{Name: "select", Children: []*source.Node{{
		Name: "field", Text: "Name,,Enabled", Attributes: []source.Attribute{{Name: "name", Value: "property"}},
	}}}
	if _, err := lowerObjectRecord(node, "select", nil); err == nil || !strings.Contains(err.Error(), "empty or wildcard") {
		t.Fatalf("empty property list error=%v", err)
	}
}

func TestLowerObjectRecordPreservesVariableDatatype(t *testing.T) {
	const variableID = "oval:example:var:cmdlet-path"
	root := &source.Node{Name: "oval_definitions", Children: []*source.Node{{
		Name: "local_variable", Attributes: []source.Attribute{{Name: "id", Value: variableID}, {Name: "datatype", Value: "string"}},
		Children: []*source.Node{{Name: "literal_component", Text: `C:\Windows\*.exe`}},
	}}}
	variables := &variableLowerer{
		index:        source.IndexOVAL(source.Package{SourceTree: root}),
		declarations: map[string]any{}, resolving: map[string]bool{},
	}
	node := &source.Node{Name: "parameters", Children: []*source.Node{{
		Name: "field", Attributes: []source.Attribute{{Name: "name", Value: "path"}, {Name: "var_ref", Value: variableID}},
	}}}
	got, err := lowerObjectRecord(node, "parameters", variables)
	if err != nil {
		t.Fatal(err)
	}
	field := got["fields"].(map[string]any)["path"].(map[string]any)
	if field["datatype"] != "string" {
		t.Fatalf("variable datatype=%#v, want string", field["datatype"])
	}
	wantReference := map[string]any{"variable": variables.nativeName(variableID)}
	if !reflect.DeepEqual(field["equals"], wantReference) {
		t.Fatalf("variable reference=%#v, want %#v", field["equals"], wantReference)
	}
}

func TestLowerFixedResultObjectlessTestUsesCanonicalUnknownMapping(t *testing.T) {
	const testID = "oval:example:tst:unknown"
	mapping := profile.Mapping{
		Capability: "independent.unknown",
		Source:     profile.SourceMapping{Namespace: "http://oval.mitre.org/XMLSchema/oval-definitions-5#independent", Test: "unknown_test"},
		Native: profile.NativeMapping{
			FixedResult: "unknown",
			TestSource:  &profile.TestSource{Kind: "none"},
		},
	}
	root := &source.Node{Name: "oval_definitions", Children: []*source.Node{{
		Name:       "unknown_test",
		Namespace:  "http://oval.mitre.org/XMLSchema/oval-definitions-5#independent",
		Attributes: []source.Attribute{{Name: "id", Value: testID}, {Name: "check_existence", Value: "at_least_one_exists"}},
	}}}
	index := source.IndexOVAL(source.Package{SourceTree: root})
	lowered, err := lowerSourceTest(index.Tests[testID], index, map[string]profile.Mapping{mapping.Capability: mapping}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if lowered.Document["capability"] != mapping.Capability {
		t.Fatalf("capability=%#v", lowered.Document)
	}
	if _, ok := lowered.Document["object"]; ok {
		t.Fatalf("objectless source test emitted object=%#v", lowered.Document)
	}
	require, ok := lowered.Document["require"].(map[string]any)
	if !ok || require["item_requirement"].(map[string]any)["items_found"] != "one_or_more" {
		t.Fatalf("require=%#v", lowered.Document["require"])
	}
	if lowered.NativeIDs[testID] != lowered.ID {
		t.Fatalf("native IDs=%#v", lowered.NativeIDs)
	}
}

func TestLowerFixedResultMappingRejectsUnsupportedResult(t *testing.T) {
	mapping := profile.Mapping{
		Capability: "independent.synthetic",
		Source:     profile.SourceMapping{Test: "synthetic_test"},
		Native:     profile.NativeMapping{FixedResult: "true", TestSource: &profile.TestSource{Kind: "none"}},
	}
	root := &source.Node{Name: "oval_definitions", Children: []*source.Node{{
		Name: "synthetic_test", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:tst:synthetic"}},
	}}}
	index := source.IndexOVAL(source.Package{SourceTree: root})
	if _, err := lowerSourceTest(index.Tests["oval:example:tst:synthetic"], index, map[string]profile.Mapping{mapping.Capability: mapping}, nil); err == nil || !strings.Contains(err.Error(), "unsupported fixed result") {
		t.Fatalf("err=%v", err)
	}
}

func TestLowerFixedResultMappingRejectsUnexpectedObject(t *testing.T) {
	mapping := profile.Mapping{
		Capability: "independent.unknown",
		Source:     profile.SourceMapping{Test: "unknown_test"},
		Native:     profile.NativeMapping{FixedResult: "unknown", TestSource: &profile.TestSource{Kind: "none"}},
	}
	root := &source.Node{Name: "oval_definitions", Children: []*source.Node{{
		Name: "unknown_test", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:tst:unknown"}}, Children: []*source.Node{{
			Name: "object", Attributes: []source.Attribute{{Name: "object_ref", Value: "oval:example:obj:1"}},
		}},
	}}}
	index := source.IndexOVAL(source.Package{SourceTree: root})
	if _, err := lowerSourceTest(index.Tests["oval:example:tst:unknown"], index, map[string]profile.Mapping{mapping.Capability: mapping}, nil); err == nil || !strings.Contains(err.Error(), "conflicts with source Object/State") {
		t.Fatalf("err=%v", err)
	}
}

func TestLowerObjectComponentDirectVariableObjectUsesVariableReference(t *testing.T) {
	const (
		objectID   = "oval:example:obj:variable"
		variableID = "oval:example:var:values"
	)
	root := &source.Node{Name: "oval_definitions", Children: []*source.Node{
		{Name: "variable_object", Attributes: []source.Attribute{{Name: "id", Value: objectID}}, Children: []*source.Node{{Name: "var_ref", Text: variableID}}},
		{Name: "constant_variable", Attributes: []source.Attribute{{Name: "id", Value: variableID}, {Name: "datatype", Value: "string"}}, Children: []*source.Node{{Name: "value", Text: "one"}, {Name: "value", Text: "two"}}},
	}}
	variables := &variableLowerer{index: source.IndexOVAL(source.Package{SourceTree: root}), mappings: map[string]profile.Mapping{}, declarations: map[string]any{}, resolving: map[string]bool{}}
	expression, err := variables.objectComponentExpression(&source.Node{Name: "object_component", Attributes: []source.Attribute{{Name: "object_ref", Value: objectID}, {Name: "item_field", Value: "value"}}})
	if err != nil {
		t.Fatal(err)
	}
	name := stableNativeID("variable", variableID, "-variable")
	if want := map[string]any{"variable": name}; !reflect.DeepEqual(expression, want) {
		t.Fatalf("expression=%#v, want %#v", expression, want)
	}
	declaration, ok := variables.declarations[name].(map[string]any)
	if !ok || declaration["kind"] != "constant" {
		t.Fatalf("declaration=%#v", variables.declarations)
	}
}

func TestLowerVariableExpressionFunctions(t *testing.T) {
	v := &variableLowerer{}
	escaped, err := v.expression(&source.Node{Name: "escape_regex", Children: []*source.Node{{
		Name: "literal_component", Text: "a.b", Attributes: []source.Attribute{{Name: "datatype", Value: "string"}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	wantEscaped := map[string]any{"escape_regex": map[string]any{"value": map[string]any{
		"literal": map[string]any{"datatype": "string", "value": "a.b"},
	}}}
	if !reflect.DeepEqual(escaped, wantEscaped) {
		t.Fatalf("escape_regex=%#v, want %#v", escaped, wantEscaped)
	}
	globbed, err := v.expression(&source.Node{Name: "glob_to_regex", Attributes: []source.Attribute{{Name: "glob_noescape", Value: "true"}}, Children: []*source.Node{{
		Name: "literal_component", Text: "*.txt", Attributes: []source.Attribute{{Name: "datatype", Value: "string"}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	wantGlobbed := map[string]any{"glob_to_regex": map[string]any{
		"glob_noescape": true,
		"value":         map[string]any{"literal": map[string]any{"datatype": "string", "value": "*.txt"}},
	}}
	if !reflect.DeepEqual(globbed, wantGlobbed) {
		t.Fatalf("glob_to_regex=%#v, want %#v", globbed, wantGlobbed)
	}
	if _, err := v.expression(&source.Node{Name: "glob_to_regex", Attributes: []source.Attribute{{Name: "glob_noescape", Value: "invalid"}}, Children: []*source.Node{{Name: "literal_component", Text: "*"}}}); err == nil {
		t.Fatal("invalid glob_noescape was accepted")
	}
}

func TestLowerStaticVariableObjectSetsPreservePopulation(t *testing.T) {
	const (
		left         = "oval:example:obj:left"
		right        = "oval:example:obj:right"
		union        = "oval:example:obj:union"
		intersection = "oval:example:obj:intersection"
	)
	root := &source.Node{Name: "oval_definitions", Children: []*source.Node{
		{Name: "variable_object", Attributes: []source.Attribute{{Name: "id", Value: left}}, Children: []*source.Node{{Name: "var_ref", Text: "oval:example:var:left"}}},
		{Name: "variable_object", Attributes: []source.Attribute{{Name: "id", Value: right}}, Children: []*source.Node{{Name: "var_ref", Text: "oval:example:var:right"}}},
		{Name: "variable_object", Attributes: []source.Attribute{{Name: "id", Value: union}}, Children: []*source.Node{{Name: "set", Attributes: []source.Attribute{{Name: "set_operator", Value: "UNION"}}, Children: []*source.Node{
			{Name: "object_reference", Text: left}, {Name: "object_reference", Text: right},
		}}}},
		{Name: "variable_object", Attributes: []source.Attribute{{Name: "id", Value: intersection}}, Children: []*source.Node{{Name: "set", Attributes: []source.Attribute{{Name: "set_operator", Value: "INTERSECTION"}}, Children: []*source.Node{
			{Name: "object_reference", Text: left}, {Name: "object_reference", Text: right},
		}}}},
		{Name: "constant_variable", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:var:left"}, {Name: "datatype", Value: "int"}}, Children: []*source.Node{{Name: "value", Text: "1"}, {Name: "value", Text: "2"}}},
		{Name: "constant_variable", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:var:right"}, {Name: "datatype", Value: "int"}}, Children: []*source.Node{{Name: "value", Text: "2"}, {Name: "value", Text: "3"}}},
	}}
	v := &variableLowerer{index: source.IndexOVAL(source.Package{SourceTree: root}), declarations: map[string]any{}, resolving: map[string]bool{}}
	unionName, err := v.lowerVariableObject(v.index.Objects[union])
	if err != nil {
		t.Fatal(err)
	}
	intersectionName, err := v.lowerVariableObject(v.index.Objects[intersection])
	if err != nil {
		t.Fatal(err)
	}
	unionDecl := v.declarations[unionName].(map[string]any)["expression"].(map[string]any)["literal"].(map[string]any)
	if !reflect.DeepEqual(unionDecl["value"], []any{int64(1), int64(2), int64(3)}) || unionDecl["datatype"] != "integer" {
		t.Fatalf("union declaration=%#v", unionDecl)
	}
	intersectionDecl := v.declarations[intersectionName].(map[string]any)["expression"].(map[string]any)["literal"].(map[string]any)
	if !reflect.DeepEqual(intersectionDecl["value"], []any{int64(2)}) || intersectionDecl["datatype"] != "integer" {
		t.Fatalf("intersection declaration=%#v", intersectionDecl)
	}
}

func TestLowerStaticVariableObjectSetRejectsDynamicAndFilteredShapes(t *testing.T) {
	root := &source.Node{Name: "oval_definitions", Children: []*source.Node{
		{Name: "variable_object", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:obj:dynamic"}}, Children: []*source.Node{{Name: "set", Attributes: []source.Attribute{{Name: "set_operator", Value: "UNION"}}, Children: []*source.Node{{Name: "object_reference", Text: "oval:example:obj:left"}}}}},
		{Name: "variable_object", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:obj:left"}}, Children: []*source.Node{{Name: "var_ref", Text: "oval:example:var:local"}}},
		{Name: "local_variable", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:var:local"}, {Name: "datatype", Value: "string"}}, Children: []*source.Node{{Name: "literal_component", Text: "dynamic"}}},
	}}
	v := &variableLowerer{index: source.IndexOVAL(source.Package{SourceTree: root}), declarations: map[string]any{}, resolving: map[string]bool{}}
	if _, err := v.lowerVariableObject(v.index.Objects["oval:example:obj:dynamic"]); err == nil || !strings.Contains(err.Error(), "nonconstant") {
		t.Fatalf("dynamic Variable Object Set err=%v", err)
	}
	filtered := &source.Node{Name: "variable_object", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:obj:filtered"}}, Children: []*source.Node{{Name: "set", Attributes: []source.Attribute{{Name: "set_operator", Value: "UNION"}}, Children: []*source.Node{{Name: "filter", Text: "oval:example:ste:filter"}}}}}
	v.index.Objects["oval:example:obj:filtered"] = filtered
	if _, err := v.lowerVariableObject(filtered); err == nil || !strings.Contains(err.Error(), "filters") {
		t.Fatalf("filtered Variable Object Set err=%v", err)
	}
}

func TestLowerObjectComponentStaticVariableObjectSet(t *testing.T) {
	root := &source.Node{Name: "oval_definitions", Children: []*source.Node{
		{Name: "variable_object", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:obj:union"}}, Children: []*source.Node{{Name: "set", Attributes: []source.Attribute{{Name: "set_operator", Value: "UNION"}}, Children: []*source.Node{
			{Name: "object_reference", Text: "oval:example:obj:left"}, {Name: "object_reference", Text: "oval:example:obj:right"},
		}}}},
		{Name: "variable_object", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:obj:left"}}, Children: []*source.Node{{Name: "var_ref", Text: "oval:example:var:left"}}},
		{Name: "variable_object", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:obj:right"}}, Children: []*source.Node{{Name: "var_ref", Text: "oval:example:var:right"}}},
		{Name: "constant_variable", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:var:left"}, {Name: "datatype", Value: "string"}}, Children: []*source.Node{{Name: "value", Text: "left"}}},
		{Name: "constant_variable", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:var:right"}, {Name: "datatype", Value: "string"}}, Children: []*source.Node{{Name: "value", Text: "right"}}},
	}}
	v := &variableLowerer{index: source.IndexOVAL(source.Package{SourceTree: root}), declarations: map[string]any{}, resolving: map[string]bool{}}
	expression, err := v.objectComponentExpression(&source.Node{Name: "object_component", Attributes: []source.Attribute{{Name: "object_ref", Value: "oval:example:obj:union"}, {Name: "item_field", Value: "value"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := expression["variable"]; !ok {
		t.Fatalf("expression=%#v", expression)
	}
}

func TestLowerObjectComponentRejectsVariableObjectSetAndNonValueField(t *testing.T) {
	const objectID = "oval:example:obj:variable"
	cases := []struct {
		name     string
		field    string
		children []*source.Node
	}{
		{name: "set", field: "value", children: []*source.Node{{Name: "set", Attributes: []source.Attribute{{Name: "set_operator", Value: "UNION"}}}}},
		{name: "non-value field", field: "name", children: []*source.Node{{Name: "var_ref", Text: "oval:example:var:values"}}},
		{name: "multiple var refs", field: "value", children: []*source.Node{{Name: "var_ref", Text: "oval:example:var:one"}, {Name: "var_ref", Text: "oval:example:var:two"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := &source.Node{Name: "oval_definitions", Children: []*source.Node{{Name: "variable_object", Attributes: []source.Attribute{{Name: "id", Value: objectID}}, Children: tc.children}}}
			variables := &variableLowerer{index: source.IndexOVAL(source.Package{SourceTree: root}), mappings: map[string]profile.Mapping{}, declarations: map[string]any{}, resolving: map[string]bool{}}
			_, err := variables.objectComponentExpression(&source.Node{Name: "object_component", Attributes: []source.Attribute{{Name: "object_ref", Value: objectID}, {Name: "item_field", Value: tc.field}}})
			if err == nil {
				t.Fatal("expected source shape to remain held")
			}
		})
	}
}

func TestLowerVariableObjectGroupsSupportsStaticIntersection(t *testing.T) {
	root := &source.Node{Name: "oval_definitions", Children: []*source.Node{
		{Name: "constant_variable", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:var:left"}, {Name: "datatype", Value: "integer"}}, Children: []*source.Node{{Name: "value", Text: "1"}, {Name: "value", Text: "2"}}},
		{Name: "constant_variable", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:var:right"}, {Name: "datatype", Value: "integer"}}, Children: []*source.Node{{Name: "value", Text: "2"}, {Name: "value", Text: "3"}}},
		{Name: "variable_object", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:obj:left"}}, Children: []*source.Node{{Name: "var_ref", Text: "oval:example:var:left"}}},
		{Name: "variable_object", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:obj:right"}}, Children: []*source.Node{{Name: "var_ref", Text: "oval:example:var:right"}}},
		{Name: "variable_object", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:obj:intersection"}}, Children: []*source.Node{{Name: "set", Attributes: []source.Attribute{{Name: "set_operator", Value: "INTERSECTION"}}, Children: []*source.Node{{Name: "object_reference", Text: "oval:example:obj:left"}, {Name: "object_reference", Text: "oval:example:obj:right"}}}}},
	}}
	v := &variableLowerer{index: source.IndexOVAL(source.Package{SourceTree: root}), declarations: map[string]any{}, resolving: map[string]bool{}}
	groups, err := v.lowerVariableObjectGroups(root.Children[4])
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 1 {
		t.Fatalf("intersection groups=%#v, want one flattened finite population", groups)
	}
	decl, ok := v.declarations[groups[0]].(map[string]any)
	if !ok {
		t.Fatalf("declaration=%#v", v.declarations)
	}
	expression := decl["expression"].(map[string]any)
	literal := expression["literal"].(map[string]any)
	values := literal["value"].([]any)
	if len(values) != 1 || values[0] != int64(2) {
		t.Fatalf("intersection values=%#v, want [2]", values)
	}
}

func TestLowerStatePreservesFieldNoneExistenceWithoutEmptyComparison(t *testing.T) {
	mapping := profile.Mapping{
		Capability: "independent.textfilecontent",
		Native: profile.NativeMapping{
			StateFieldMap: map[string]string{"text": "text"},
		},
		MigrationCrosswalk: profile.MigrationCrosswalk{},
	}
	state := &source.Node{Name: "textfilecontent54_state", Children: []*source.Node{{
		Name: "text", Attributes: []source.Attribute{{Name: "check_existence", Value: "none_exist"}},
	}}}
	got, err := lowerStateWithResolverMode(state, mapping, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	predicate, ok := got["text"].(map[string]any)
	if !ok || predicate["values_found"] != "none" {
		t.Fatalf("field absence was not preserved: %#v", got)
	}
	if _, exists := predicate["equals"]; exists {
		t.Fatalf("field absence was incorrectly lowered as empty equality: %#v", predicate)
	}
}

func TestLowerVariableSourceUsesDeclaredIntegerDatatype(t *testing.T) {
	mapping := profile.Mapping{
		Capability: "variable.value",
		Source:     profile.SourceMapping{Namespace: "", Test: "variable_test", Object: "variable_object", State: "variable_state"},
		Native: profile.NativeMapping{
			TestSource:    &profile.TestSource{Kind: "variable", Field: "variable"},
			StateFieldMap: map[string]string{"value": "value"},
		},
	}
	root := &source.Node{Name: "oval_definitions", Children: []*source.Node{
		{Name: "variable_test", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:tst:variable"}, {Name: "check_existence", Value: "at_least_one_exists"}}, Children: []*source.Node{
			{Name: "object", Attributes: []source.Attribute{{Name: "object_ref", Value: "oval:example:obj:variable"}}},
			{Name: "state", Attributes: []source.Attribute{{Name: "state_ref", Value: "oval:example:ste:variable"}}},
		}},
		{Name: "variable_object", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:obj:variable"}}, Children: []*source.Node{{Name: "var_ref", Text: "oval:example:var:variable"}}},
		{Name: "variable_state", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:ste:variable"}}, Children: []*source.Node{{Name: "value", Text: "0", Attributes: []source.Attribute{{Name: "operation", Value: "equals"}}}}},
		{Name: "local_variable", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:var:variable"}, {Name: "datatype", Value: "int"}}, Children: []*source.Node{{Name: "literal_component", Text: "0"}}},
	}}
	index := source.IndexOVAL(source.Package{SourceTree: root})
	variables := &variableLowerer{index: index, mappings: map[string]profile.Mapping{"variable.value": mapping}, declarations: map[string]any{}, resolving: map[string]bool{}}
	lowered, err := lowerSourceTest(index.Tests["oval:example:tst:variable"], index, variables.mappings, variables)
	if err != nil {
		t.Fatal(err)
	}
	require := lowered.Document["require"].(map[string]any)
	fields := require["fields"].(map[string]any)
	value := fields["value"].(map[string]any)["equals"]
	if value != int64(0) {
		t.Fatalf("variable state comparison=%#v (%T), want typed integer 0", value, value)
	}
}

func TestLowerVariableTimeDifferenceUsesIntegerResultDatatype(t *testing.T) {
	mapping := profile.Mapping{
		Capability: "variable.value",
		Source:     profile.SourceMapping{Namespace: "", Test: "variable_test", Object: "variable_object", State: "variable_state"},
		Native: profile.NativeMapping{
			TestSource:    &profile.TestSource{Kind: "variable", Field: "variable"},
			StateFieldMap: map[string]string{"value": "value"},
		},
	}
	root := &source.Node{Name: "oval_definitions", Children: []*source.Node{
		{Name: "variable_test", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:tst:time"}, {Name: "check_existence", Value: "at_least_one_exists"}}, Children: []*source.Node{
			{Name: "object", Attributes: []source.Attribute{{Name: "object_ref", Value: "oval:example:obj:time"}}},
			{Name: "state", Attributes: []source.Attribute{{Name: "state_ref", Value: "oval:example:ste:time"}}},
		}},
		{Name: "variable_object", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:obj:time"}}, Children: []*source.Node{{Name: "var_ref", Text: "oval:example:var:time"}}},
		{Name: "variable_state", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:ste:time"}}, Children: []*source.Node{{Name: "value", Text: "157852800", Attributes: []source.Attribute{{Name: "operation", Value: "equals"}}}}},
		{Name: "local_variable", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:var:time"}, {Name: "datatype", Value: "string"}}, Children: []*source.Node{{Name: "time_difference", Children: []*source.Node{{Name: "literal_component", Text: "2009-02-04"}, {Name: "literal_component", Text: "2004-02-04"}}}}},
	}}
	index := source.IndexOVAL(source.Package{SourceTree: root})
	variables := &variableLowerer{index: index, mappings: map[string]profile.Mapping{"variable.value": mapping}, declarations: map[string]any{}, resolving: map[string]bool{}}
	lowered, err := lowerSourceTest(index.Tests["oval:example:tst:time"], index, variables.mappings, variables)
	if err != nil {
		t.Fatal(err)
	}
	value := lowered.Document["require"].(map[string]any)["fields"].(map[string]any)["value"].(map[string]any)["equals"]
	if value != int64(157852800) {
		t.Fatalf("time_difference comparison=%#v (%T), want integer 157852800", value, value)
	}
}

func TestLowerStateAnyExistenceEmitsCompleteFieldCardinality(t *testing.T) {
	mapping := profile.Mapping{
		Capability:         "independent.shellcommand",
		Native:             profile.NativeMapping{StateFieldMap: map[string]string{"subexpression": "subexpression"}},
		MigrationCrosswalk: profile.MigrationCrosswalk{},
	}
	state := &source.Node{Name: "shellcommand_state", Children: []*source.Node{{
		Name: "subexpression", Text: "2", Attributes: []source.Attribute{{Name: "datatype", Value: "int"}, {Name: "check_existence", Value: "any_exist"}, {Name: "operation", Value: "not equal"}},
	}}}
	got, err := lowerStateWithResolverMode(state, mapping, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	predicate := got["subexpression"].(map[string]any)
	if predicate["values_found"] != "zero_or_more" || predicate["values_matching"] != "every" {
		t.Fatalf("incomplete any_exist cardinality: %#v", predicate)
	}
}

func TestLowerCriteriaPreservesExtendDefinitionNegate(t *testing.T) {
	mapping := profile.Mapping{
		Capability: "independent.unknown",
		Source:     profile.SourceMapping{Test: "unknown_test"},
		Native: profile.NativeMapping{
			FixedResult: "unknown",
			TestSource:  &profile.TestSource{Kind: "none"},
		},
	}
	root := &source.Node{Name: "oval_definitions", Children: []*source.Node{
		{Name: "definition", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:def:base"}}, Children: []*source.Node{
			{Name: "criteria", Attributes: []source.Attribute{{Name: "operator", Value: "AND"}}, Children: []*source.Node{{Name: "criterion", Attributes: []source.Attribute{{Name: "test_ref", Value: "oval:example:tst:unknown"}}}}},
		}},
		{Name: "definition", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:def:derived"}}, Children: []*source.Node{
			{Name: "criteria", Attributes: []source.Attribute{{Name: "operator", Value: "AND"}}, Children: []*source.Node{{Name: "extend_definition", Attributes: []source.Attribute{{Name: "definition_ref", Value: "oval:example:def:base"}, {Name: "negate", Value: "true"}}}}},
		}},
		{Name: "unknown_test", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:tst:unknown"}}},
	}}
	index := source.IndexOVAL(source.Package{SourceTree: root})
	lowerer := &definitionLowerer{
		index: index, mappings: map[string]profile.Mapping{"independent.unknown": mapping},
		assessmentID: "assessment-test", tests: map[string]loweredTest{}, nativeIDs: map[string]string{}, definitions: map[string]bool{},
		variables: &variableLowerer{index: index, mappings: map[string]profile.Mapping{"independent.unknown": mapping}, declarations: map[string]any{}, resolving: map[string]bool{}},
	}
	expression, err := lowerer.lowerDefinition("oval:example:def:derived")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := expression["not"]; !ok {
		t.Fatalf("extend_definition negate was dropped: %#v", expression)
	}
}

func sqlSQLEXTMapping() map[string]profile.Mapping {
	return map[string]profile.Mapping{"independent.sql": {
		Capability: "independent.sql",
		Source: profile.SourceMapping{
			Namespace: "http://oval.mitre.org/XMLSchema/oval-definitions-5#independent",
			Test:      "sql512_test", Object: "sql512_object", State: "sql512_state",
		},
		Native: profile.NativeMapping{
			StateFieldMap:  map[string]string{"engine": "engine", "version": "version", "instance": "instance", "database": "database", "sql": "sql", "result": "result"},
			FieldDatatypes: map[string][]string{"result": {"record"}},
		},
		MigrationCrosswalk: profile.MigrationCrosswalk{Object: map[string]string{
			"engine": "object.engine", "version": "object.version", "instance": "object.instance", "database": "object.database", "sql": "object.sql",
		}},
	}}
}

func sqlextSQLFixture(context string, database *source.Node) (source.OVALIndex, *source.Node) {
	objectChildren := []*source.Node{
		{Name: "behaviors", Attributes: []source.Attribute{{Name: "context", Value: context}}},
		{Name: "engine", Text: "sqlserver"},
		{Name: "version", Text: "2022", Attributes: []source.Attribute{{Name: "operation", Value: "pattern match"}}},
		{Name: "instance", Text: ".*", Attributes: []source.Attribute{{Name: "operation", Value: "pattern match"}}},
		database,
		{Name: "sql", Text: "SELECT name FROM sys.databases"},
	}
	state := &source.Node{Name: "sqlext_state", Namespace: "http://oval.mitre.org/XMLSchema/oval-definitions-5#independent", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:ste:1"}}, Children: []*source.Node{
		{Name: "result", Children: []*source.Node{{Name: "field", Text: "CompassSql512", Attributes: []source.Attribute{{Name: "name", Value: "name"}}}}},
	}}
	object := &source.Node{Name: "sqlext_object", Namespace: "http://oval.mitre.org/XMLSchema/oval-definitions-5#independent", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:obj:1"}}, Children: objectChildren}
	test := &source.Node{Name: "sqlext_test", Namespace: "http://oval.mitre.org/XMLSchema/oval-definitions-5#independent", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:tst:1"}, {Name: "check", Value: "all"}}, Children: []*source.Node{
		{Name: "object", Attributes: []source.Attribute{{Name: "object_ref", Value: "oval:example:obj:1"}}},
		{Name: "state", Attributes: []source.Attribute{{Name: "state_ref", Value: "oval:example:ste:1"}}},
	}}
	root := &source.Node{Name: "oval_definitions", Children: []*source.Node{test, object, state}}
	return source.IndexOVAL(source.Package{SourceTree: root}), test
}

func TestSQLEXTMapsToCanonicalSQLAndInfersSchemaRecord(t *testing.T) {
	index, test := sqlextSQLFixture("database", &source.Node{Name: "database", Text: ".*", Attributes: []source.Attribute{{Name: "operation", Value: "pattern match"}}})
	lowered, err := lowerSourceTest(test, index, sqlSQLEXTMapping(), nil)
	if err != nil {
		t.Fatalf("lowerSourceTest: %v", err)
	}
	if lowered.Document == nil || lowered.Document["capability"] != "independent.sql" {
		t.Fatalf("lowered=%#v", lowered)
	}
	object := lowered.Document["object"].(map[string]any)
	if _, ok := object["database"].(map[string]any)["matches_regex"]; !ok {
		t.Fatalf("database selector=%#v", object["database"])
	}
	fields := lowered.Document["require"].(map[string]any)["fields"].(map[string]any)
	result := fields["result"].(map[string]any)["record"].(map[string]any)
	if result["fields"].(map[string]any)["name"].(map[string]any)["equals"] != "CompassSql512" {
		t.Fatalf("result record=%#v", result)
	}
}

func TestLegacyWMISourceFamilyAliasesTestNames(t *testing.T) {
	mapping := profile.Mapping{
		Capability: "windows.wmi.query",
		Source:     profile.SourceMapping{Namespace: "http://oval.mitre.org/XMLSchema/oval-definitions-5#windows", Test: "wmi57_test", Object: "wmi57_object", State: "wmi57_state"},
		MigrationCrosswalk: profile.MigrationCrosswalk{ValueMaps: map[string]map[string]string{
			"capability": {"wmi": "migration_error_deprecated"},
		}},
	}
	test := &source.Node{Name: "wmi_test", Namespace: mapping.Source.Namespace}
	got, ok := mappingForTest(test, map[string]profile.Mapping{mapping.Capability: mapping})
	if !ok || got.Source.Test != "wmi_test" || got.Source.Object != "wmi_object" || got.Source.State != "wmi_state" {
		t.Fatalf("legacy WMI mapping ok=%v source=%+v", ok, got.Source)
	}
}

func TestLegacyWMIObjectComponentProjectsSelectedField(t *testing.T) {
	mapping := profile.Mapping{
		Capability: "windows.wmi.query",
		Source:     profile.SourceMapping{Namespace: "http://oval.mitre.org/XMLSchema/oval-definitions-5#windows", Object: "wmi57_object"},
		Native: profile.NativeMapping{
			CollectionParameters: map[string]profile.Parameter{
				"namespace": {Type: "string", Required: true},
				"query":     {Type: "string", Required: true},
			},
			CollectionParameterSourceMap: map[string]string{"namespace": "namespace", "wql": "query"},
			StateFieldMap:                map[string]string{"result": "result"},
			FieldDatatypes:               map[string][]string{"result": {"record"}},
		},
		MigrationCrosswalk: profile.MigrationCrosswalk{ValueMaps: map[string]map[string]string{"capability": {"wmi": "migration_error_deprecated"}}, Object: map[string]string{"namespace": "object.namespace", "wql": "object.query"}},
	}
	const objectID = "oval:example:obj:wmi-component"
	root := &source.Node{Name: "oval_definitions", Children: []*source.Node{{
		Name: "wmi_object", Namespace: "http://oval.mitre.org/XMLSchema/oval-definitions-5#windows", Attributes: []source.Attribute{{Name: "id", Value: objectID}}, Children: []*source.Node{
			{Name: "namespace", Text: `root\\cimv2`},
			{Name: "wql", Text: "SELECT SystemDrive FROM Win32_OperatingSystem"},
		},
	}}}
	index := source.IndexOVAL(source.Package{SourceTree: root})
	variables := &variableLowerer{index: index, mappings: map[string]profile.Mapping{mapping.Capability: mapping}}
	got, err := variables.objectComponentExpression(&source.Node{Name: "object_component", Attributes: []source.Attribute{{Name: "object_ref", Value: objectID}, {Name: "item_field", Value: "result"}}})
	if err != nil {
		t.Fatal(err)
	}
	values := got["values"].(map[string]any)
	if values["field"] != "result" || values["record_field"] != "SystemDrive" {
		t.Fatalf("legacy WMI projection=%#v", values)
	}
}

func TestSQLRecordFieldProjectionIsPreserved(t *testing.T) {
	index, _ := sqlextSQLFixture("database", &source.Node{Name: "database", Text: "CompassSql512"})
	variables := &variableLowerer{index: index, mappings: sqlSQLEXTMapping(), external: map[string]externalBinding{}, inputs: map[string]any{}, inputBindings: map[string]string{}, declarations: map[string]any{}, resolving: map[string]bool{}}
	node := &source.Node{Name: "object_component", Attributes: []source.Attribute{{Name: "object_ref", Value: "oval:example:obj:1"}, {Name: "item_field", Value: "result"}, {Name: "record_field", Value: "name"}}}
	got, err := variables.objectComponentExpression(node)
	if err != nil {
		t.Fatalf("record projection: %v", err)
	}
	values := got["values"].(map[string]any)
	if values["field"] != "result" || values["record_field"] != "name" {
		t.Fatalf("projection=%#v", values)
	}
}

func TestSQLEXTContextAndDatabaseSelectorAreBothPreserved(t *testing.T) {
	index, test := sqlextSQLFixture("instance", &source.Node{Name: "database", Text: "CompassSql512"})
	lowered, err := lowerSourceTest(test, index, sqlSQLEXTMapping(), nil)
	if err != nil {
		t.Fatalf("context metadata must not reject the authored database selector: %v", err)
	}
	object := lowered.Document["object"].(map[string]any)
	if object["database"] == nil {
		t.Fatalf("database selector was dropped: %#v", object)
	}
}

func TestVariableExpressionLowersSplitWithoutChangingSourceText(t *testing.T) {
	v := &variableLowerer{}
	node := &source.Node{Name: "split", Attributes: []source.Attribute{{Name: "delimiter", Value: ","}}, Children: []*source.Node{
		{Name: "literal_component", Attributes: []source.Attribute{{Name: "datatype", Value: "string"}}, Text: "a,,b,"},
	}}
	got, err := v.expression(node)
	if err != nil {
		t.Fatalf("lower split expression: %v", err)
	}
	want := map[string]any{"split": map[string]any{
		"delimiter": ",",
		"value":     map[string]any{"literal": map[string]any{"datatype": "string", "value": "a,,b,"}},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("split expression=%#v, want %#v", got, want)
	}
	if node.Children[0].Text != "a,,b," {
		t.Fatalf("split lowering mutated source literal: %q", node.Children[0].Text)
	}
}

func TestSQLServerVersionSelectorTranslation(t *testing.T) {
	tests := []struct {
		name      string
		raw       string
		operation string
		want      string
		changed   bool
	}{
		{name: "single equals", raw: "2022", operation: "equals", want: `^16\.`, changed: true},
		{name: "signed corpus alternatives", raw: "2016|2017|2019|2022", operation: "equals", want: `^(?:13\.|14\.|15\.|16\.)`, changed: true},
		{name: "pattern alternatives", raw: "2016|2022", operation: "pattern match", want: `^(?:13\.|16\.)`, changed: true},
		{name: "native wildcard", raw: ".*", operation: "pattern match", want: ".*", changed: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, op, changed, err := translateSQLServerVersionSelector(tt.raw, tt.operation)
			if err != nil {
				t.Fatalf("translate: %v", err)
			}
			if got != tt.want || changed != tt.changed || (changed && op != "pattern match") {
				t.Fatalf("got value=%q operation=%q changed=%v", got, op, changed)
			}
			if changed {
				if _, err := regexp.Compile(got); err != nil {
					t.Fatalf("translated regex does not compile: %v", err)
				}
			}
		})
	}
	t.Run("repeated escape from shared variable is canonicalized", func(t *testing.T) {
		got, op, changed, err := translateSQLServerVersionSelector(`^(?:13\\.|14\\.|15\\.|16\\.)`, "pattern match")
		if err != nil || got != `^(?:13\.|14\.|15\.|16\.)` || op != "pattern match" || !changed {
			t.Fatalf("got value=%q operation=%q changed=%v err=%v", got, op, changed, err)
		}
	})
	for _, tt := range []struct {
		name, raw, operation string
	}{
		{name: "unsupported year", raw: "2025", operation: "equals"},
		{name: "not equal has no native inverse regex", raw: "2022", operation: "not equal"},
		{name: "empty alternative", raw: "2016|", operation: "pattern match"},
		{name: "anchored source is ambiguous", raw: "^(2022)$", operation: "pattern match"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, _, _, err := translateSQLServerVersionSelector(tt.raw, tt.operation); err == nil {
				t.Fatalf("accepted unsupported selector %q/%q", tt.raw, tt.operation)
			}
		})
	}
}

func TestSQLServerVersionVariableTranslationRequiresSQLServerAndVersionOnlyUse(t *testing.T) {
	engineID := "oval:example:engine"
	versionID := "oval:example:version"
	object := &source.Node{Name: "sqlext_object", Namespace: "http://oval.mitre.org/XMLSchema/oval-definitions-5#independent", Attributes: []source.Attribute{{Name: "id", Value: "oval:example:obj"}}, Children: []*source.Node{
		{Name: "engine", Attributes: []source.Attribute{{Name: "var_ref", Value: engineID}}},
		{Name: "version", Attributes: []source.Attribute{{Name: "var_ref", Value: versionID}, {Name: "operation", Value: "pattern match"}}},
		{Name: "instance", Text: ".*", Attributes: []source.Attribute{{Name: "operation", Value: "pattern match"}}},
		{Name: "database", Text: ".*", Attributes: []source.Attribute{{Name: "operation", Value: "pattern match"}}},
		{Name: "sql", Text: "SELECT 1"},
	}}
	index := source.IndexOVAL(source.Package{SourceTree: &source.Node{Name: "oval_definitions", Children: []*source.Node{
		object,
		{Name: "constant_variable", Attributes: []source.Attribute{{Name: "id", Value: engineID}, {Name: "datatype", Value: "string"}}, Children: []*source.Node{{Name: "value", Text: "sqlserver"}}},
		{Name: "constant_variable", Attributes: []source.Attribute{{Name: "id", Value: versionID}, {Name: "datatype", Value: "string"}}, Children: []*source.Node{{Name: "value", Text: "2016|2017|2019|2022"}}},
	}}})
	legacyMapping := sqlSQLEXTMapping()["independent.sql"]
	legacyMapping.Source.Test = "sqlext_test"
	legacyMapping.Source.Object = "sqlext_object"
	legacyMapping.Source.State = "sqlext_state"
	legacyMappings := map[string]profile.Mapping{"independent.sql": legacyMapping}
	variables := &variableLowerer{index: index, mappings: legacyMappings, external: map[string]externalBinding{}, inputs: map[string]any{}, inputBindings: map[string]string{}, declarations: map[string]any{}, resolving: map[string]bool{}}
	got, err := lowerObjectWithResolver(object, legacyMapping, index, variables)
	if err != nil {
		t.Fatalf("lower SQL variable object: %v", err)
	}
	version := got["version"].(map[string]any)
	if version["matches_regex"] == nil {
		t.Fatalf("version predicate=%#v", version)
	}
	declaration := variables.declarations[variables.nativeName(versionID)].(map[string]any)
	value := declaration["expression"].(map[string]any)["literal"].(map[string]any)["value"]
	if value != `^(?:13\.|14\.|15\.|16\.)` {
		t.Fatalf("translated Variable value=%#v", value)
	}

	badEngine := *object
	badChildren := append([]*source.Node(nil), object.Children...)
	badChildren[0] = &source.Node{Name: "engine", Text: "oracle"}
	badEngine.Children = badChildren
	badIndex := source.IndexOVAL(source.Package{SourceTree: &source.Node{Name: "oval_definitions", Children: []*source.Node{&badEngine, index.Variables[engineID], index.Variables[versionID]}}})
	if _, err := lowerObjectWithResolver(&badEngine, legacyMapping, badIndex, variables); err == nil {
		t.Fatal("accepted version translation without proven SQL Server engine")
	}
}

func TestSQLServerVersionVariableTranslationIsIdempotentAcrossSharedObjects(t *testing.T) {
	engineID := "oval:example:engine"
	versionID := "oval:example:version"
	makeObject := func(id string) *source.Node {
		return &source.Node{Name: "sqlext_object", Namespace: "http://oval.mitre.org/XMLSchema/oval-definitions-5#independent", Attributes: []source.Attribute{{Name: "id", Value: id}}, Children: []*source.Node{
			{Name: "engine", Attributes: []source.Attribute{{Name: "var_ref", Value: engineID}}},
			{Name: "version", Attributes: []source.Attribute{{Name: "var_ref", Value: versionID}, {Name: "operation", Value: "pattern match"}}},
			{Name: "instance", Text: ".*", Attributes: []source.Attribute{{Name: "operation", Value: "pattern match"}}},
			{Name: "database", Text: ".*", Attributes: []source.Attribute{{Name: "operation", Value: "pattern match"}}},
			{Name: "sql", Text: "SELECT 1"},
		}}
	}
	first, second := makeObject("oval:example:obj:1"), makeObject("oval:example:obj:2")
	engine := &source.Node{Name: "constant_variable", Attributes: []source.Attribute{{Name: "id", Value: engineID}, {Name: "datatype", Value: "string"}}, Children: []*source.Node{{Name: "value", Text: "sqlserver"}}}
	version := &source.Node{Name: "constant_variable", Attributes: []source.Attribute{{Name: "id", Value: versionID}, {Name: "datatype", Value: "string"}}, Children: []*source.Node{{Name: "value", Text: "2016|2017|2019|2022"}}}
	index := source.IndexOVAL(source.Package{SourceTree: &source.Node{Name: "oval_definitions", Children: []*source.Node{first, second, engine, version}}})
	mapping := sqlSQLEXTMapping()["independent.sql"]
	mapping.Source.Test, mapping.Source.Object, mapping.Source.State = "sqlext_test", "sqlext_object", "sqlext_state"
	mapping.Native.SelectorMap = map[string]string{"engine": "engine", "version": "version", "instance": "instance", "database": "database", "sql": "sql"}
	variables := &variableLowerer{index: index, sourceDefaults: &source.OVALSchemaDefaults{UniqueAttributeDefaults: map[string]string{}}, mappings: sqlSQLEXTMapping(), external: map[string]externalBinding{}, inputs: map[string]any{}, inputBindings: map[string]string{}, declarations: map[string]any{}, resolving: map[string]bool{}}
	if _, err := lowerObjectWithResolver(first, mapping, index, variables); err != nil {
		t.Fatalf("first shared SQL object: %v", err)
	}
	if _, err := lowerObjectWithResolver(second, mapping, index, variables); err != nil {
		t.Fatalf("second shared SQL object: %v", err)
	}
}

func TestCanonicalSQL512VersionSelectorIsNotTranslated(t *testing.T) {
	mapping := sqlSQLEXTMapping()["independent.sql"]
	mapping.Source.Test = "sql512_test"
	mapping.Source.Object = "sql512_object"
	mapping.Source.State = "sql512_state"
	object := &source.Node{
		Name:      "sql512_object",
		Namespace: "http://oval.mitre.org/XMLSchema/oval-definitions-5#independent",
		Children: []*source.Node{
			{Name: "engine", Text: "sqlserver"},
			{Name: "version", Text: "2022", Attributes: []source.Attribute{{Name: "operation", Value: "equals"}}},
			{Name: "instance", Text: "SQLEXPRESS22", Attributes: []source.Attribute{{Name: "operation", Value: "equals"}}},
			{Name: "database", Text: "master", Attributes: []source.Attribute{{Name: "operation", Value: "equals"}}},
			{Name: "sql", Text: "SELECT 1 AS one"},
		},
	}
	index := source.IndexOVAL(source.Package{SourceTree: &source.Node{Name: "oval_definitions", Children: []*source.Node{object}}})
	got, err := lowerObjectWithResolver(object, mapping, index, nil)
	if err != nil {
		t.Fatalf("lower canonical sql512 object: %v", err)
	}
	version, ok := got["version"].(map[string]any)
	if !ok {
		t.Fatalf("version selector=%#v", got["version"])
	}
	if version["equals"] != "2022" || version["matches_regex"] != nil {
		t.Fatalf("canonical sql512 version selector was translated: %#v", version)
	}
}
