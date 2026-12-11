package source

import "time"

type Attribute struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}
type Text struct {
	Value    string `json:"value"`
	Language string `json:"language,omitempty"`
}
type CheckRef struct {
	System string `json:"system,omitempty"`
	Name   string `json:"name,omitempty"`
	Href   string `json:"href,omitempty"`
	IDRef  string `json:"idref,omitempty"`
}

type Rule struct {
	ID         string      `json:"id"`
	Version    string      `json:"version,omitempty"`
	Role       string      `json:"role,omitempty"`
	Severity   string      `json:"severity,omitempty"`
	Weight     string      `json:"weight,omitempty"`
	Selected   string      `json:"selected,omitempty"`
	Attributes []Attribute `json:"attributes,omitempty"`
	Titles     []Text      `json:"titles,omitempty"`
	CheckRefs  []CheckRef  `json:"check_refs,omitempty"`
	SourcePath string      `json:"source_path"`
}

type Group struct {
	ID      string   `json:"id"`
	Version string   `json:"version,omitempty"`
	Title   string   `json:"title,omitempty"`
	RuleIDs []string `json:"rule_ids,omitempty"`
}
type Profile struct {
	ID              string   `json:"id"`
	Version         string   `json:"version,omitempty"`
	Title           string   `json:"title,omitempty"`
	SelectedRuleIDs []string `json:"selected_rule_ids,omitempty"`
}
type Value struct {
	ID      string `json:"id"`
	Version string `json:"version,omitempty"`
	Type    string `json:"type,omitempty"`
	Title   string `json:"title,omitempty"`
}

type Benchmark struct {
	ID       string    `json:"id"`
	Version  string    `json:"version,omitempty"`
	Style    string    `json:"style,omitempty"`
	Resolved string    `json:"resolved,omitempty"`
	Titles   []Text    `json:"titles,omitempty"`
	Rules    []Rule    `json:"rules"`
	Groups   []Group   `json:"groups"`
	Profiles []Profile `json:"profiles"`
	Values   []Value   `json:"values"`
}

type Package struct {
	SourcePath   string      `json:"source_path"`
	SourceSHA256 string      `json:"source_sha256"`
	XMLSHA256    string      `json:"xml_sha256"`
	XMLMembers   []string    `json:"xml_members"`
	Benchmarks   []Benchmark `json:"benchmarks"`
	ParsedAt     time.Time   `json:"parsed_at"`
}
