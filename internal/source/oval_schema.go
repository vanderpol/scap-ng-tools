package source

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
)

// OVALSchemaDefaults contains defaults that are unambiguous across the pinned
// OVAL schema family plus source deprecation annotations. Ambiguous lexical
// defaults are deliberately not exposed to the converter, preventing a global
// default from being applied to the wrong source type.
type OVALSchemaDefaults struct {
	Root                    string            `json:"root"`
	GitCommit               string            `json:"git_commit"`
	UniqueAttributeDefaults map[string]string `json:"unique_attribute_defaults"`
	DeprecatedConstructs    map[string]bool   `json:"deprecated_constructs,omitempty"`
}

// LoadOVALSchemaDefaults reads defaults from an exact OVAL schema checkout.
// The converter does not infer defaults from mapping prose or benchmark data.
func LoadOVALSchemaDefaults(root, expectedCommit string) (OVALSchemaDefaults, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return OVALSchemaDefaults{}, err
	}
	st, err := os.Stat(root)
	if err != nil || !st.IsDir() {
		return OVALSchemaDefaults{}, fmt.Errorf("OVAL schema root is not a directory: %s", root)
	}
	commitBytes, err := exec.Command("git", "-C", root, "rev-parse", "HEAD").Output()
	if err != nil {
		return OVALSchemaDefaults{}, fmt.Errorf("read OVAL schema checkout commit: %w", err)
	}
	commit := string(trimSpace(commitBytes))
	if expectedCommit != "" && commit != expectedCommit {
		return OVALSchemaDefaults{}, fmt.Errorf("OVAL schema commit mismatch: got %s want %s", commit, expectedCommit)
	}
	occurrences := map[string]map[string]bool{}
	deprecatedConstructs := map[string]bool{}
	err = filepath.WalkDir(filepath.Join(root, "oval-schemas"), func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || filepath.Ext(path) != ".xsd" {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read OVAL schema %s: %w", path, err)
		}
		if err := parseOVALSchemaMetadata(data, occurrences, deprecatedConstructs); err != nil {
			return fmt.Errorf("parse OVAL schema %s: %w", path, err)
		}
		return nil
	})
	if err != nil {
		return OVALSchemaDefaults{}, fmt.Errorf("walk OVAL schemas: %w", err)
	}
	defaults := make(map[string]string)
	keys := make([]string, 0, len(occurrences))
	for name := range occurrences {
		keys = append(keys, name)
	}
	sort.Strings(keys)
	for _, name := range keys {
		values := occurrences[name]
		if len(values) == 1 {
			for value := range values {
				defaults[name] = value
			}
		}
	}
	return OVALSchemaDefaults{Root: root, GitCommit: commit, UniqueAttributeDefaults: defaults, DeprecatedConstructs: deprecatedConstructs}, nil
}

// schemaFrame tracks the nearest XSD declaration while reading annotation
// metadata. OVAL deprecation annotations apply to their containing xsd:element
// or xsd:attribute; the local declaration name is sufficient for source-hold
// classification because source diagnostics preserve the QName local token.
type schemaFrame struct {
	local string
	name  string
}

func parseOVALSchemaMetadata(data []byte, occurrences map[string]map[string]bool, deprecated map[string]bool) error {
	decoder := xml.NewDecoder(bytes.NewReader(data))
	stack := []schemaFrame{}
	for {
		tok, err := decoder.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		switch value := tok.(type) {
		case xml.StartElement:
			frame := schemaFrame{local: value.Name.Local}
			for _, attr := range value.Attr {
				if attr.Name.Local == "name" {
					frame.name = attr.Value
				}
			}
			if value.Name.Local == "deprecated_info" {
				for i := len(stack) - 1; i >= 0; i-- {
					if stack[i].local == "element" || stack[i].local == "attribute" {
						if stack[i].name != "" {
							deprecated[stack[i].name] = true
						}
						break
					}
				}
			}
			if value.Name.Local == "attribute" {
				name, defaultValue := frame.name, ""
				for _, attr := range value.Attr {
					if attr.Name.Local == "default" {
						defaultValue = attr.Value
					}
				}
				if name != "" && defaultValue != "" {
					if occurrences[name] == nil {
						occurrences[name] = map[string]bool{}
					}
					occurrences[name][defaultValue] = true
				}
			}
			stack = append(stack, frame)
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
}

func trimSpace(data []byte) []byte {
	start, end := 0, len(data)
	for start < end && (data[start] == ' ' || data[start] == '\n' || data[start] == '\r' || data[start] == '\t') {
		start++
	}
	for end > start && (data[end-1] == ' ' || data[end-1] == '\n' || data[end-1] == '\r' || data[end-1] == '\t') {
		end--
	}
	return data[start:end]
}
