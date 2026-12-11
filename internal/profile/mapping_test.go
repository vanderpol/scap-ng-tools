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
				"parser":"canonical_unsigned_decimal","bits":32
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
