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
