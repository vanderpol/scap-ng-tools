// Package yamlutil contains presentation-only safeguards for generated YAML.
package yamlutil

import (
	"strings"

	"gopkg.in/yaml.v3"
)

// MarshalJSONModel emits a block-style YAML representation of a JSON data
// model. JSON is used as the intermediate model so YAML and JSON output retain
// identical object members, array order, scalar types, and string contents.
//
// yaml.v3 may emit literal block scalars containing tab characters at the
// beginning of content lines. YAML parsers reject those tabs as indentation,
// even when they were intended to be scalar content. Such strings are emitted
// as double-quoted scalars instead, where \t and \n preserve their exact
// contents without weakening YAML parsing.
func MarshalJSONModel(jsonData []byte) ([]byte, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(jsonData, &document); err != nil {
		return nil, err
	}
	markSafeStyles(&document)
	return yaml.Marshal(&document)
}

func markSafeStyles(node *yaml.Node) {
	if node == nil {
		return
	}
	node.Style = 0
	if node.Kind == yaml.ScalarNode && node.Tag == "!!str" && strings.ContainsRune(node.Value, '\t') {
		node.Style = yaml.DoubleQuotedStyle
	}
	for _, child := range node.Content {
		markSafeStyles(child)
	}
}
