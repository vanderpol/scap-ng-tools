package convert

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// marshalNativeYAML emits the same native document data as the JSON writer.
// YAML is a presentation/authoring serialization boundary only: it does not
// add defaults, reorder semantic arrays, or repair schema-invalid values.
func marshalNativeYAML(value any) ([]byte, error) {
	// Marshal through JSON first so YAML observes the same json tags and
	// omitempty behavior as the authoritative native JSON writer. Marshaling
	// Go structs directly would retain empty fields omitted from JSON.
	jsonData, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var jsonValue any
	if err := json.Unmarshal(jsonData, &jsonValue); err != nil {
		return nil, err
	}
	// yaml.v3's block-scalar emitter drops a leading blank line from some
	// nested strings (for example a SQL query beginning with "\n"). That
	// changes authored data when the JSON and YAML presentation files are
	// both discovered by the package compiler. Force only those strings into
	// an explicit quoted scalar; all other values retain normal YAML output.
	data, err := yaml.Marshal(preserveYAMLLeadingNewlines(jsonValue))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		data = append(data, '\n')
	}
	return data, nil
}

// preserveYAMLLeadingNewlines returns a JSON-shaped value in which strings
// whose first byte is a newline are explicit YAML scalar nodes. yaml.v3 does
// not round-trip that leading newline through an indented block scalar.
func preserveYAMLLeadingNewlines(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, item := range typed {
			out[key] = preserveYAMLLeadingNewlines(item)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = preserveYAMLLeadingNewlines(item)
		}
		return out
	case string:
		if strings.HasPrefix(typed, "\n") {
			return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: typed, Style: yaml.DoubleQuotedStyle}
		}
	}
	return value
}

func writeNativeDocumentPair(dir string, native NativeDocument) error {
	jsonPath := filepath.Join(dir, filepath.Base(native.Path))
	if err := writeJSONFile(jsonPath, native.Document); err != nil {
		return err
	}
	yamlData, err := marshalNativeYAML(native.Document)
	if err != nil {
		return fmt.Errorf("marshal native YAML %s: %w", native.Path, err)
	}
	yamlPath := strings.TrimSuffix(jsonPath, filepath.Ext(jsonPath)) + ".yaml"
	if err := writeBytesFile(yamlPath, yamlData); err != nil {
		return fmt.Errorf("write native YAML %s: %w", native.Path, err)
	}
	return nil
}

func writeBytesFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".scapng-write-")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, path)
}

// yamlJSONValue is used only by tests and diagnostics to prove that YAML and
// JSON carry the same data model. YAML tags/anchors are intentionally not
// interpreted as converter semantics.
func yamlJSONValue(data []byte) (any, error) {
	var value any
	if err := yaml.Unmarshal(data, &value); err != nil {
		return nil, err
	}
	return normalizeYAMLValue(value), nil
}

func normalizeYAMLValue(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, item := range typed {
			out[key] = normalizeYAMLValue(item)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(typed))
		for key, item := range typed {
			out[fmt.Sprint(key)] = normalizeYAMLValue(item)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = normalizeYAMLValue(item)
		}
		return out
	case int:
		return float64(typed)
	case int8:
		return float64(typed)
	case int16:
		return float64(typed)
	case int32:
		return float64(typed)
	case int64:
		return float64(typed)
	case uint:
		return float64(typed)
	case uint8:
		return float64(typed)
	case uint16:
		return float64(typed)
	case uint32:
		return float64(typed)
	case uint64:
		return float64(typed)
	default:
		return value
	}
}

func canonicalJSONValue(value any) ([]byte, error) {
	return json.Marshal(value)
}
