package profile

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

const (
	completeFamily  = "04bffe4d5eefd7a2f6b01ae46ee999a0235621913437f7bb045f22bc8433c58a"
	executionFamily = "c1da5406d31da69f925a621a7d9c323951a7a1367fccc73a4a22fd14a61c0406"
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
