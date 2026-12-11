package profile

import "encoding/json"

// Mapping is the schema-owned source-to-native capability contract.  The
// converter consumes this data; it does not maintain a second capability
// registry in Go.
type Mapping struct {
	Format                 string             `json:"format"`
	SpecificationVersion   string             `json:"specification_version"`
	Capability             string             `json:"capability"`
	Source                 SourceMapping      `json:"source"`
	Native                 NativeMapping      `json:"native"`
	MigrationCrosswalk     MigrationCrosswalk `json:"migration_crosswalk"`
	SemanticValidatorRules []SemanticRule     `json:"semantic_validator_rules,omitempty"`
}

type SourceMapping struct {
	Language  string `json:"language"`
	Namespace string `json:"namespace"`
	Test      string `json:"test"`
	Object    string `json:"object"`
	State     string `json:"state"`
}

type NativeMapping struct {
	SelectorMap                  map[string]string    `json:"selector_map"`
	ObjectSelectorAlternatives   [][]string           `json:"object_selector_alternatives"`
	CollectionParameters         map[string]Parameter `json:"collection_parameters"`
	CollectionParameterSourceMap map[string]string    `json:"collection_parameter_source_map"`
	StateFieldMap                map[string]string    `json:"state_field_map"`
	FieldDatatypes               map[string][]string  `json:"field_datatypes"`
	UsesFileTraversal            bool                 `json:"uses_file_traversal"`
	TraversalDefinition          string               `json:"traversal_definition"`
	PostAlignmentReady           bool                 `json:"post_alignment_ready"`
	TestSource                   *TestSource          `json:"test_source"`
	SelectorValueCrosswalk       map[string]string    `json:"selector_value_crosswalk"`
	StateValueCrosswalk          map[string]string    `json:"state_value_crosswalk"`
	SelectorValueEnums           map[string][]string  `json:"selector_value_enums"`
	StateValueEnums              map[string][]string  `json:"state_value_enums"`
}

type TestSource struct {
	Kind  string `json:"kind"`
	Field string `json:"field"`
}

type Parameter struct {
	Type        string `json:"type"`
	Required    bool   `json:"required"`
	Description string `json:"description,omitempty"`
}

type SemanticRule struct {
	ID   string `json:"id"`
	Rule string `json:"rule"`
}

type MigrationCrosswalk struct {
	Object               map[string]string `json:"object"`
	State                map[string]string `json:"state"`
	Behaviors            map[string]string `json:"behaviors"`
	Traversal            map[string]string `json:"traversal"`
	Operation            map[string]string `json:"operation"`
	Check                map[string]string `json:"check"`
	Existence            map[string]string `json:"existence"`
	Datatype             map[string]string `json:"datatype"`
	Deprecated           map[string]string `json:"deprecated"`
	MaterializedDefaults map[string]any    `json:"materialized_defaults"`
	// ValueMaps captures schema-owned source enum/value crosswalks whose keys
	// are capability-specific (for example hive or registry_type). The
	// converter must consume these maps rather than hard-code source tokens.
	ValueMaps map[string]map[string]string `json:"-"`
}

// UnmarshalJSON retains arbitrary string-to-string value crosswalks in the
// migration contract. The canonical mappings intentionally use capability-
// specific names, so a fixed Go field list would silently discard new schema
// vocabulary. Non-string/object metadata remains available through the typed
// fields above and is not treated as a value map.
func (m *MigrationCrosswalk) UnmarshalJSON(data []byte) error {
	type plain MigrationCrosswalk
	var decoded plain
	if err := json.Unmarshal(data, &decoded); err != nil {
		return err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	valueMaps := make(map[string]map[string]string)
	for key, item := range raw {
		var values map[string]string
		if err := json.Unmarshal(item, &values); err == nil && values != nil {
			valueMaps[key] = values
		}
	}
	*m = MigrationCrosswalk(decoded)
	m.ValueMaps = valueMaps
	return nil
}
