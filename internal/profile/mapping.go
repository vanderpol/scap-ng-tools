package profile

// Mapping is the schema-owned source-to-native capability contract.  The
// converter consumes this data; it does not maintain a second capability
// registry in Go.
type Mapping struct {
	Format                 string         `json:"format"`
	SpecificationVersion   string         `json:"specification_version"`
	Capability             string         `json:"capability"`
	Source                 SourceMapping  `json:"source"`
	Native                 NativeMapping  `json:"native"`
	SemanticValidatorRules []SemanticRule `json:"semantic_validator_rules,omitempty"`
}

type SourceMapping struct {
	Language  string `json:"language"`
	Namespace string `json:"namespace"`
	Test      string `json:"test"`
	Object    string `json:"object"`
	State     string `json:"state"`
}

type NativeMapping struct {
	SelectorMap                map[string]string    `json:"selector_map"`
	ObjectSelectorAlternatives [][]string           `json:"object_selector_alternatives"`
	CollectionParameters       map[string]Parameter `json:"collection_parameters"`
	StateFieldMap              map[string]string    `json:"state_field_map"`
	FieldDatatypes             map[string][]string  `json:"field_datatypes"`
	PostAlignmentReady         bool                 `json:"post_alignment_ready"`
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
