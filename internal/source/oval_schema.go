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

// OVALSchemaDefaults contains only defaults that are unambiguous across the
// pinned OVAL schema family. Ambiguous lexical defaults are deliberately not
// exposed to the converter, preventing a global default from being applied to
// the wrong source type.
type OVALSchemaDefaults struct {
	Root                    string            `json:"root"`
	GitCommit               string            `json:"git_commit"`
	UniqueAttributeDefaults map[string]string `json:"unique_attribute_defaults"`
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
		decoder := xml.NewDecoder(bytes.NewReader(data))
		for {
			tok, err := decoder.Token()
			if err == io.EOF {
				break
			}
			if err != nil {
				return fmt.Errorf("parse OVAL schema %s: %w", path, err)
			}
			start, ok := tok.(xml.StartElement)
			if !ok || start.Name.Local != "attribute" {
				continue
			}
			name, value := "", ""
			for _, attr := range start.Attr {
				switch attr.Name.Local {
				case "name":
					name = attr.Value
				case "default":
					value = attr.Value
				}
			}
			if name != "" && value != "" {
				if occurrences[name] == nil {
					occurrences[name] = map[string]bool{}
				}
				occurrences[name][value] = true
			}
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
	return OVALSchemaDefaults{Root: root, GitCommit: commit, UniqueAttributeDefaults: defaults}, nil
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
