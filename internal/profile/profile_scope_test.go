package profile

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

const (
	completeFamily  = "dc650646a24e727e68de242027cca3058683accc531f07bf6ace217609755b24"
	executionFamily = "56d6e0ace6032a505bdcf61f9140436a1f480d696f7441237c2864ada4ade7d6"
)

func TestLoadKeepsCompleteAndExecutionSchemaScopesDistinct(t *testing.T) {
	root := os.Getenv("SCAP_NG_SCHEMA_ROOT")
	if root == "" {
		t.Skip("SCAP_NG_SCHEMA_ROOT required for exact canonical profile validation")
	}
	if info, err := os.Stat(filepath.Join(root, "schema")); err == nil && info.IsDir() {
		root = filepath.Join(root, "schema")
	}
	pinPath := filepath.Join("..", "..", "canonical-schema-pin.json")
	loaded, err := Load(root, pinPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Identity.SchemaFamilySHA != completeFamily || loaded.Identity.FlatSchemaFamilySHA != completeFamily {
		t.Fatalf("complete family provenance = %#v", loaded.Identity)
	}
	if loaded.Identity.AssessmentExecutionFamilySHA != executionFamily ||
		loaded.Identity.AssessmentExecutionClosureSHA != executionFamily {
		t.Fatalf("execution scope provenance = %#v", loaded.Identity)
	}
	if loaded.Identity.SchemaFamilySHA == loaded.Identity.AssessmentExecutionFamilySHA {
		t.Fatal("complete schema family and Assessment execution closure must not be interchangeable")
	}
}

func TestLoadRejectsCompleteFamilyDigestInExecutionPin(t *testing.T) {
	root := os.Getenv("SCAP_NG_SCHEMA_ROOT")
	if root == "" {
		t.Skip("SCAP_NG_SCHEMA_ROOT required for exact canonical profile validation")
	}
	if info, err := os.Stat(filepath.Join(root, "schema")); err == nil && info.IsDir() {
		root = filepath.Join(root, "schema")
	}
	pinPath := filepath.Join("..", "..", "canonical-schema-pin.json")
	original, err := os.ReadFile(pinPath)
	if err != nil {
		t.Fatal(err)
	}
	var pin map[string]any
	if err := json.Unmarshal(original, &pin); err != nil {
		t.Fatal(err)
	}
	execution, ok := pin["assessment_execution"].(map[string]any)
	if !ok {
		t.Fatal("pin lacks assessment_execution scope")
	}
	execution["family_sha256"] = completeFamily
	execution["closure_sha256"] = completeFamily
	tmp := filepath.Join(t.TempDir(), "pin.json")
	mutated, err := json.Marshal(pin)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tmp, mutated, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(root, tmp); err == nil {
		t.Fatal("expected execution-scope digest substitution to be rejected")
	}
}
