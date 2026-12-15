package convert

import (
	"fmt"
	"sort"
)

// validateReferenceClosure checks package-level references that JSON Schema
// intentionally cannot check across documents. It is fail-closed: a document
// set with a missing applicability catalog/condition or Assessment target is
// not eligible for emission as a package.
func validateReferenceClosure(documents []NativeDocument) error {
	catalogs := map[string]bool{}
	conditions := map[string]bool{}
	assessments := map[string]bool{}
	for _, document := range documents {
		if root, ok := document.Document["assessment"].(map[string]any); ok {
			if id, ok := root["id"].(string); ok && id != "" {
				assessments[id] = true
			}
		}
		if root, ok := document.Document["applicability"].(map[string]any); ok {
			if id, ok := root["id"].(string); ok && id != "" {
				catalogs[id] = true
			}
			if raw, ok := root["conditions"].(map[string]any); ok {
				for id := range raw {
					conditions[id] = true
				}
			}
		}
	}
	for _, document := range documents {
		if root, ok := document.Document["benchmark"].(map[string]any); ok {
			if id, ok := root["applicability_catalog"].(string); ok && id != "" && !catalogs[id] {
				return fmt.Errorf("Benchmark references missing applicability catalog %q", id)
			}
		}
		if err := walkPackageReferences(document.Document, "", catalogs, conditions, assessments); err != nil {
			return fmt.Errorf("%s: %w", document.Path, err)
		}
	}
	return nil
}

func walkPackageReferences(value any, path string, catalogs, conditions, assessments map[string]bool) error {
	switch typed := value.(type) {
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			child := typed[key]
			switch key {
			case "condition":
				if id, ok := child.(string); ok && id != "" && !conditions[id] {
					return fmt.Errorf("missing applicability condition %q at %s", id, path)
				}
			case "assessment":
				// The top-level assessment document is an object; only string
				// occurrences are cross-document Assessment references.
				if id, ok := child.(string); ok && id != "" && !assessments[id] {
					return fmt.Errorf("missing Assessment reference %q at %s", id, path)
				}
			}
			childPath := path + "/" + key
			if err := walkPackageReferences(child, childPath, catalogs, conditions, assessments); err != nil {
				return err
			}
		}
	case []any:
		for i, child := range typed {
			if err := walkPackageReferences(child, fmt.Sprintf("%s/%d", path, i), catalogs, conditions, assessments); err != nil {
				return err
			}
		}
	}
	return nil
}
