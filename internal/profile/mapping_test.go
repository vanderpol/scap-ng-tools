package profile

import (
	"encoding/json"
	"testing"
)

func TestMigrationCrosswalkRetainsCapabilityValueMaps(t *testing.T) {
	var mapping Mapping
	if err := json.Unmarshal([]byte(`{
		"capability":"windows.registry",
		"migration_crosswalk": {
			"hive": {"HKEY_LOCAL_MACHINE":"local_machine"},
			"null_semantics": {"key_null":"select_hive_itself"},
			"nested_metadata": {"key": {"nested":"value"}}
		}
	}`), &mapping); err != nil {
		t.Fatal(err)
	}
	if got := mapping.MigrationCrosswalk.ValueMaps["hive"]["HKEY_LOCAL_MACHINE"]; got != "local_machine" {
		t.Fatalf("hive crosswalk=%q", got)
	}
	if _, ok := mapping.MigrationCrosswalk.ValueMaps["nested_metadata"]; ok {
		t.Fatal("nested metadata was incorrectly treated as a value crosswalk")
	}
}

func TestDatatypeCompatibilityIsDeclarativeAndValidated(t *testing.T) {
	var mapping Mapping
	if err := json.Unmarshal([]byte(`{
		"capability":"example.registry",
		"native": {
			"state_field_map":{"type":"type","value":"value"},
			"field_datatypes":{"value":["string","integer"]},
			"datatype_compatibility":[{
				"field":"value","source_datatypes":["string"],"native_datatype":"integer",
				"guard_field":"type","guard_values":["dword"],"operations":["equals"],
				"parser":"canonical_unsigned_decimal","bits":32,
                "state_operators":["and"],"test_existence":["at_least_one_exists"],
                "guard_entity_checks":["all"],"guard_existence":["at_least_one_exists"],"guard_var_checks":["all"],
                "value_entity_checks":["all"],"value_existence":["at_least_one_exists"],"literal_variable_checks":["all"]
			}]
		}
	}`), &mapping); err != nil {
		t.Fatal(err)
	}
	if err := mapping.ValidateDatatypeCompatibility(); err != nil {
		t.Fatal(err)
	}
	if got := mapping.Native.DatatypeCompatibility[0].Bits; got != 32 {
		t.Fatalf("bits=%d", got)
	}
}

func TestDatatypeCompatibilityRejectsImplicitlyInvalidProfile(t *testing.T) {
	mapping := Mapping{Native: NativeMapping{
		StateFieldMap:  map[string]string{"type": "type", "value": "value"},
		FieldDatatypes: map[string][]string{"value": {"string"}},
		DatatypeCompatibility: []DatatypeCompatibility{{
			Field: "value", SourceDatatypes: []string{"string"}, NativeDatatype: "integer",
			GuardField: "type", GuardValues: []string{"dword"}, Operations: []string{"equals"},
			Parser: "canonical_unsigned_decimal", Bits: 32,
		}},
	}}
	if err := mapping.ValidateDatatypeCompatibility(); err == nil {
		t.Fatal("invalid native datatype compatibility was accepted")
	}
}

func TestEffectiveCompatibilityProfileDigestIsDeterministic(t *testing.T) {
	rule := DatatypeCompatibility{Field: "value", SourceDatatypes: []string{"string"}, NativeDatatype: "integer", GuardField: "type", GuardValues: []string{"dword"}, Operations: []string{"equals"}, Parser: "canonical_unsigned_decimal", Bits: 32, StateOperators: []string{"and"}, TestExistence: []string{"at_least_one_exists"}, GuardEntityChecks: []string{"all"}, GuardExistence: []string{"at_least_one_exists"}, GuardVarChecks: []string{"all"}, ValueEntityChecks: []string{"all"}, ValueExistence: []string{"at_least_one_exists"}, LiteralVariableChecks: []string{"all"}}
	a, err := compatibilityProfileDigest(map[string][]DatatypeCompatibility{"example": {rule}}, map[string]Mapping{"example": {Native: NativeMapping{DatatypeCompatibility: []DatatypeCompatibility{rule}}}})
	if err != nil || len(a) != 64 {
		t.Fatalf("digest=%q err=%v", a, err)
	}
	b, err := compatibilityProfileDigest(map[string][]DatatypeCompatibility{"example": {rule}}, map[string]Mapping{"example": {Native: NativeMapping{DatatypeCompatibility: []DatatypeCompatibility{rule}}}})
	if err != nil || a != b {
		t.Fatalf("digest was not deterministic: %q %q err=%v", a, b, err)
	}
}

func TestCollectionParameterContractRetainsSchemaRefAndNullable(t *testing.T) {
	var mapping Mapping
	if err := json.Unmarshal([]byte(`{
		"capability":"windows.cmdlet",
		"native":{"collection_parameters":{
			"parameters":{"schema_ref":"object_record","required":true,"nullable":true},
			"module_id":{"type":"string","required":true,"nullable":true}
		}}
	}`), &mapping); err != nil {
		t.Fatal(err)
	}
	parameters := mapping.Native.CollectionParameters["parameters"]
	if parameters.SchemaRef != "object_record" || !parameters.Required || !parameters.Nullable {
		t.Fatalf("schema-ref parameter=%#v", parameters)
	}
	moduleID := mapping.Native.CollectionParameters["module_id"]
	if moduleID.Type != "string" || !moduleID.Required || !moduleID.Nullable {
		t.Fatalf("nullable parameter=%#v", moduleID)
	}
}

func TestNormalizeCollectionParameterSourceMapAcceptsHistoricalSourceToTargetShape(t *testing.T) {
	var mapping Mapping
	if err := json.Unmarshal([]byte(`{
		"capability":"windows.wmi.query",
		"native": {
			"collection_parameters": {
				"namespace":{"type":"string"},
				"query":{"type":"string"}
			},
			"collection_parameter_source_map": {
				"namespace":"namespace",
				"wql":"query"
			}
		}
	}`), &mapping); err != nil {
		t.Fatal(err)
	}
	if err := mapping.NormalizeCollectionParameterSourceMap(); err != nil {
		t.Fatal(err)
	}
	if got := mapping.Native.CollectionParameterSourceMap["query"]; got != "wql" {
		t.Fatalf("query source field = %q, want wql", got)
	}
	if got := mapping.Native.CollectionParameterSourceMap["namespace"]; got != "namespace" {
		t.Fatalf("namespace source field = %q, want namespace", got)
	}
}

func TestNormalizeCollectionParameterSourceMapRejectsUndeclaredSides(t *testing.T) {
	mapping := Mapping{Native: NativeMapping{
		CollectionParameters:         map[string]Parameter{"query": {Type: "string"}},
		CollectionParameterSourceMap: map[string]string{"wql": "missing"},
	}}
	if err := mapping.NormalizeCollectionParameterSourceMap(); err == nil {
		t.Fatal("mapping with two undeclared sides was accepted")
	}
}
