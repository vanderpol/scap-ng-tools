package source

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

type Attribute struct {
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
	Value     string `json:"value"`
}

type Text struct {
	Value    string `json:"value"`
	Language string `json:"language,omitempty"`
}

type CheckRef struct {
	System   string `json:"system,omitempty"`
	Selector string `json:"selector,omitempty"`
	Name     string `json:"name,omitempty"`
	Href     string `json:"href,omitempty"`
	IDRef    string `json:"idref,omitempty"`
}

type Node struct {
	Name       string      `json:"name"`
	Namespace  string      `json:"namespace,omitempty"`
	Attributes []Attribute `json:"attributes,omitempty"`
	Text       string      `json:"text,omitempty"`
	Children   []*Node     `json:"children,omitempty"`
}

type Status struct {
	Value      string      `json:"value"`
	Date       string      `json:"date,omitempty"`
	Attributes []Attribute `json:"attributes,omitempty"`
}

type SourceEntity struct {
	XMLName      string `json:"xml_name"`
	Namespace    string `json:"namespace,omitempty"`
	ID           string `json:"id"`
	Version      string `json:"version,omitempty"`
	VersionValue string `json:"version_value,omitempty"`
	SourcePath   string `json:"source_path"`
}

type DocumentInfo struct {
	XMLName    string      `json:"xml_name"`
	Namespace  string      `json:"namespace,omitempty"`
	Attributes []Attribute `json:"attributes,omitempty"`
}

type Rule struct {
	ID           string      `json:"id"`
	Version      string      `json:"version,omitempty"`
	VersionValue string      `json:"version_value,omitempty"`
	Role         string      `json:"role,omitempty"`
	Severity     string      `json:"severity,omitempty"`
	Weight       string      `json:"weight,omitempty"`
	Selected     string      `json:"selected,omitempty"`
	Attributes   []Attribute `json:"attributes,omitempty"`
	Titles       []Text      `json:"titles,omitempty"`
	CheckRefs    []CheckRef  `json:"check_refs,omitempty"`
	Requires     []string    `json:"requires,omitempty"`
	Conflicts    []string    `json:"conflicts,omitempty"`
	SourceTree   *Node       `json:"source_tree,omitempty"`
	SourcePath   string      `json:"source_path"`
}

type Group struct {
	ID         string   `json:"id"`
	Version    string   `json:"version,omitempty"`
	Title      string   `json:"title,omitempty"`
	RuleIDs    []string `json:"rule_ids,omitempty"`
	Requires   []string `json:"requires,omitempty"`
	Conflicts  []string `json:"conflicts,omitempty"`
	SourceTree *Node    `json:"source_tree,omitempty"`
}

type Profile struct {
	ID              string   `json:"id"`
	Version         string   `json:"version,omitempty"`
	Title           string   `json:"title,omitempty"`
	SelectedRuleIDs []string `json:"selected_rule_ids,omitempty"`
	SourceTree      *Node    `json:"source_tree,omitempty"`
}

type Value struct {
	ID         string `json:"id"`
	Version    string `json:"version,omitempty"`
	Type       string `json:"type,omitempty"`
	Title      string `json:"title,omitempty"`
	SourceTree *Node  `json:"source_tree,omitempty"`
}

type Benchmark struct {
	ID           string    `json:"id"`
	Version      string    `json:"version,omitempty"`
	VersionValue string    `json:"version_value,omitempty"`
	Style        string    `json:"style,omitempty"`
	Resolved     string    `json:"resolved,omitempty"`
	Titles       []Text    `json:"titles,omitempty"`
	Statuses     []Status  `json:"statuses,omitempty"`
	Metadata     []*Node   `json:"metadata,omitempty"`
	FrontMatter  []*Node   `json:"front_matter,omitempty"`
	RearMatter   []*Node   `json:"rear_matter,omitempty"`
	Notices      []*Node   `json:"notices,omitempty"`
	References   []*Node   `json:"references,omitempty"`
	Platforms    []*Node   `json:"platforms,omitempty"`
	Rules        []Rule    `json:"rules"`
	Groups       []Group   `json:"groups"`
	Profiles     []Profile `json:"profiles"`
	Values       []Value   `json:"values"`
	SourceTree   *Node     `json:"source_tree,omitempty"`
}

type EntityLink struct {
	SourceKind         string  `json:"source_kind"`
	SourceXMLName      string  `json:"source_xml_name,omitempty"`
	SourceNamespace    string  `json:"source_namespace,omitempty"`
	SourceID           string  `json:"source_id"`
	SourceVersion      string  `json:"source_version,omitempty"`
	SourceVersionValue string  `json:"source_version_value,omitempty"`
	NativeKind         string  `json:"native_kind"`
	NativeID           *string `json:"native_id"`
	Status             string  `json:"status"`
	SourcePath         string  `json:"source_path"`
	SourceSHA256       string  `json:"source_sha256"`
	SourceBenchmark    string  `json:"source_benchmark"`
}

type SourceComponent struct {
	Path     string `json:"path"`
	SHA256   string `json:"sha256"`
	Present  bool   `json:"present"`
	Embedded bool   `json:"embedded,omitempty"`
	XMLName  string `json:"xml_name,omitempty"`
}

type Package struct {
	SourcePath       string            `json:"source_path"`
	SourceSHA256     string            `json:"source_sha256"`
	SourceDocument   DocumentInfo      `json:"source_document"`
	SourceTree       *Node             `json:"source_tree,omitempty"`
	SourceComponents []SourceComponent `json:"source_components,omitempty"`
	XMLSHA256        string            `json:"xml_sha256"`
	XMLMembers       []string          `json:"xml_members"`
	Benchmarks       []Benchmark       `json:"benchmarks"`
	SourceEntities   []SourceEntity    `json:"source_entities"`
}

// CanonicalNodeSHA256 hashes the parsed source AST using deterministic JSON.
// It is deliberately distinct from Package.SourceSHA256/XMLSHA256: it is an
// identity/provenance hash for one source node, not a claim about the original
// XML byte slice or semantic equivalence.
func CanonicalNodeSHA256(node *Node) string {
	if node == nil {
		return ""
	}
	data, err := json.Marshal(node)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// IsOVALDefinitions reports whether a parsed package is a standalone OVAL
// definitions document rather than an XCCDF Benchmark or SCAP datastream.
func IsOVALDefinitions(pkg Package) bool {
	return isOVALDefinitionsDocument(pkg.SourceDocument)
}
