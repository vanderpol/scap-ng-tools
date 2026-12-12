package validate

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	jsonschema "github.com/santhosh-tekuri/jsonschema/v6"
)

// NativeValidator compiles the pinned local schema graph once and validates
// native documents without consulting the network. Relative refs and the
// canonical scap-ng.dev $id URLs are both registered against local files.
type NativeValidator struct {
	assessment    *jsonschema.Schema
	rule          *jsonschema.Schema
	benchmark     *jsonschema.Schema
	applicability *jsonschema.Schema
}

func LoadNative(schemaRoot string) (*NativeValidator, error) {
	compiler := jsonschema.NewCompiler()
	base := "https://scap-ng.dev/schema/v0.4.1/"
	var resources []string
	err := filepath.Walk(schemaRoot, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || strings.ToLower(filepath.Ext(path)) != ".json" {
			return nil
		}
		resources = append(resources, path)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk schema resources: %w", err)
	}
	for _, path := range resources {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read schema resource %s: %w", path, err)
		}
		var document any
		if err := json.Unmarshal(data, &document); err != nil {
			return nil, fmt.Errorf("parse schema resource %s: %w", path, err)
		}
		object, _ := document.(map[string]any)
		resourceURL := base + filepath.Base(path)
		if id, ok := object["$id"].(string); ok && id != "" {
			resourceURL = id
		}
		if err := compiler.AddResource(resourceURL, document); err != nil {
			return nil, fmt.Errorf("register schema resource %s: %w", path, err)
		}
		// A relative ref may resolve to a filename URL even when the target
		// schema has a canonical $id. Register that alias too.
		alias := base + filepath.Base(path)
		if alias != resourceURL {
			if err := compiler.AddResource(alias, document); err != nil {
				return nil, fmt.Errorf("register schema alias %s: %w", path, err)
			}
		}
		// Keep file URLs available for schemas that explicitly use them.
		if fileURL, err := url.PathUnescape("file://" + filepath.ToSlash(path)); err == nil {
			_ = compiler.AddResource(fileURL, document)
		}
	}
	assessment, err := compiler.Compile(base + "assessment.schema.json")
	if err != nil {
		return nil, fmt.Errorf("compile assessment schema offline: %w", err)
	}
	rule, err := compiler.Compile(base + "rule.schema.json")
	if err != nil {
		return nil, fmt.Errorf("compile rule schema offline: %w", err)
	}
	benchmark, err := compiler.Compile(base + "benchmark.schema.json")
	if err != nil {
		return nil, fmt.Errorf("compile benchmark schema offline: %w", err)
	}
	applicability, err := compiler.Compile(base + "applicability.schema.json")
	if err != nil {
		return nil, fmt.Errorf("compile applicability schema offline: %w", err)
	}
	return &NativeValidator{assessment: assessment, rule: rule, benchmark: benchmark, applicability: applicability}, nil
}

func (v *NativeValidator) Validate(document map[string]any) error {
	if v == nil || v.assessment == nil {
		return fmt.Errorf("native schema validator is not initialized")
	}
	if err := v.assessment.Validate(document); err != nil {
		return err
	}
	return nil
}

func (v *NativeValidator) ValidateKind(kind string, document map[string]any) error {
	switch kind {
	case "rule":
		if v == nil || v.rule == nil {
			return fmt.Errorf("native Rule schema validator is not initialized")
		}
		return v.rule.Validate(document)
	case "benchmark":
		if v == nil || v.benchmark == nil {
			return fmt.Errorf("native Benchmark schema validator is not initialized")
		}
		return v.benchmark.Validate(document)
	case "applicability":
		if v == nil || v.applicability == nil {
			return fmt.Errorf("native applicability schema validator is not initialized")
		}
		return v.applicability.Validate(document)
	default:
		return v.Validate(document)
	}
}
