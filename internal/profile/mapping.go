package profile

import (
	"encoding/json"
	"fmt"
	"strings"
)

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
	SelectorMap                         map[string]string       `json:"selector_map"`
	ObjectSelectorAlternatives          [][]string              `json:"object_selector_alternatives"`
	CollectionParameters                map[string]Parameter    `json:"collection_parameters"`
	CollectionParameterSourceMap        map[string]string       `json:"collection_parameter_source_map"`
	CollectionParameterSourceOperations map[string][]string     `json:"collection_parameter_source_operations"`
	NullableSelectors                   []string                `json:"nullable_selectors"`
	StateFieldMap                       map[string]string       `json:"state_field_map"`
	FieldDatatypes                      map[string][]string     `json:"field_datatypes"`
	UsesFileTraversal                   bool                    `json:"uses_file_traversal"`
	TraversalDefinition                 string                  `json:"traversal_definition"`
	PostAlignmentReady                  bool                    `json:"post_alignment_ready"`
	TestSource                          *TestSource             `json:"test_source"`
	FixedResult                         string                  `json:"fixed_result,omitempty"`
	SelectorValueCrosswalk              map[string]string       `json:"selector_value_crosswalk"`
	StateValueCrosswalk                 map[string]string       `json:"state_value_crosswalk"`
	SelectorValueEnums                  map[string][]string     `json:"selector_value_enums"`
	StateValueEnums                     map[string][]string     `json:"state_value_enums"`
	DatatypeCompatibility               []DatatypeCompatibility `json:"datatype_compatibility"`
}

// DatatypeCompatibility declares one source-to-native comparison adaptation.
// It is not a general-purpose cast: a source datatype, a statically proven
// guard value, an allowed operation and a bounded lexical parser must all
// match before the adapter is applied.
type DatatypeCompatibility struct {
	Field           string   `json:"field"`
	SourceDatatypes []string `json:"source_datatypes"`
	NativeDatatype  string   `json:"native_datatype"`
	GuardField      string   `json:"guard_field"`
	GuardValues     []string `json:"guard_values"`
	Operations      []string `json:"operations"`
	Parser          string   `json:"parser"`
	Bits            int      `json:"bits,omitempty"`
	// These source-cardinality contracts are mandatory for a compatibility
	// rule. An omitted list proves nothing; the adapter must hold rather than
	// invent OVAL defaults when the profile does not state the boundary.
	StateOperators        []string `json:"state_operators"`
	TestExistence         []string `json:"test_existence"`
	GuardEntityChecks     []string `json:"guard_entity_checks"`
	GuardExistence        []string `json:"guard_existence"`
	GuardVarChecks        []string `json:"guard_var_checks"`
	ValueEntityChecks     []string `json:"value_entity_checks"`
	ValueExistence        []string `json:"value_existence"`
	LiteralVariableChecks []string `json:"literal_variable_checks"`
}

// NormalizeCollectionParameterSourceMap accepts the canonical target-to-source
// contract and the historical source-to-target spelling found in older mapping
// files. The lowerer consumes target-to-source entries. This normalization is
// capability-generic: it is driven only by the declared collection-parameter
// names, never by a Rule, source ID, or authored query.
func (m *Mapping) NormalizeCollectionParameterSourceMap() error {
	if m == nil || len(m.Native.CollectionParameterSourceMap) == 0 {
		return nil
	}
	normalized := make(map[string]string, len(m.Native.CollectionParameterSourceMap))
	for left, right := range m.Native.CollectionParameterSourceMap {
		_, leftIsTarget := m.Native.CollectionParameters[left]
		_, rightIsTarget := m.Native.CollectionParameters[right]
		target, source := left, right
		switch {
		case leftIsTarget && !rightIsTarget:
			// Already target -> source.
		case !leftIsTarget && rightIsTarget:
			// Historical source -> target spelling.
			target, source = right, left
		case leftIsTarget && rightIsTarget:
			// Symmetric names (for example namespace -> namespace) are
			// unambiguous and retain their existing representation.
		case !leftIsTarget && !rightIsTarget:
			return fmt.Errorf("collection parameter source map entry %q -> %q names neither side as a declared collection parameter", left, right)
		}
		if prior, exists := normalized[target]; exists && prior != source {
			return fmt.Errorf("collection parameter %q has conflicting source fields %q and %q", target, prior, source)
		}
		normalized[target] = source
	}
	m.Native.CollectionParameterSourceMap = normalized
	return nil
}

func (m Mapping) ValidateDatatypeCompatibility() error {
	for i, rule := range m.Native.DatatypeCompatibility {
		if strings.TrimSpace(rule.Field) == "" || strings.TrimSpace(rule.GuardField) == "" {
			return fmt.Errorf("rule %d requires field and guard_field", i)
		}
		if len(rule.SourceDatatypes) == 0 || strings.TrimSpace(rule.NativeDatatype) == "" {
			return fmt.Errorf("rule %d requires source_datatypes and native_datatype", i)
		}
		allowed := m.Native.FieldDatatypes[rule.Field]
		if !containsFold(allowed, rule.NativeDatatype) {
			return fmt.Errorf("rule %d native datatype %q is not allowed for field %q", i, rule.NativeDatatype, rule.Field)
		}
		if mappedStateFieldForProfile(m, rule.GuardField) == "" {
			return fmt.Errorf("rule %d guard field %q is not mapped by the capability", i, rule.GuardField)
		}
		if len(rule.GuardValues) == 0 || len(rule.Operations) == 0 {
			return fmt.Errorf("rule %d requires guard_values and operations", i)
		}
		for name, values := range map[string][]string{
			"state_operators": rule.StateOperators, "test_existence": rule.TestExistence,
			"guard_entity_checks": rule.GuardEntityChecks, "guard_existence": rule.GuardExistence,
			"guard_var_checks": rule.GuardVarChecks, "value_entity_checks": rule.ValueEntityChecks,
			"value_existence": rule.ValueExistence, "literal_variable_checks": rule.LiteralVariableChecks,
		} {
			if len(values) == 0 {
				return fmt.Errorf("rule %d requires explicit %s contract", i, name)
			}
		}
		switch rule.Parser {
		case "canonical_unsigned_decimal":
			if rule.Bits < 1 || rule.Bits > 64 {
				return fmt.Errorf("rule %d unsigned parser bits must be in [1,64]", i)
			}
		default:
			return fmt.Errorf("rule %d uses unsupported parser %q", i, rule.Parser)
		}
	}
	return nil
}

func mappedStateFieldForProfile(m Mapping, sourceName string) string {
	if target := m.Native.StateFieldMap[sourceName]; target != "" {
		return target
	}
	target := m.MigrationCrosswalk.State[sourceName]
	if strings.HasPrefix(target, "state.") {
		return strings.TrimPrefix(target, "state.")
	}
	if strings.Contains(target, ".") {
		return ""
	}
	return target
}

func containsFold(values []string, wanted string) bool {
	for _, value := range values {
		if strings.EqualFold(value, wanted) {
			return true
		}
	}
	return false
}

type TestSource struct {
	Kind  string `json:"kind"`
	Field string `json:"field"`
}

type Parameter struct {
	Type          string `json:"type"`
	SchemaRef     string `json:"schema_ref,omitempty"`
	Required      bool   `json:"required"`
	Nullable      bool   `json:"nullable"`
	AllowVariable bool   `json:"allow_variable"`
	Description   string `json:"description,omitempty"`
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
