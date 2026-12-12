package main

// This file contains the deliberately small set of qualified native
// transformations.  It is not a policy optimizer: every rewrite here is
// either an identity under the 0.4.1 language or an exact graph identity.
// Unproven Boolean/cardinality rewrites remain absent.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/vanderpol/scap-ng-tools/internal/profile"
)

type transformReport struct {
	simplifiedDocuments         int
	assessmentsDeduplicated     int
	referencesRewritten         int
	removed                     map[string]bool
	rewritten                   map[string]bool
	bytes                       map[string][]byte
	simplified                  map[string]bool
	scope                       string
	sharedAssessments           int
	authoringAssessmentFiles    int
	authoringLogicalAssessments int
	authoringDuplicateAvoided   int
	nearDuplicateGroups         int
	parameterizableGroups       int
	nearDuplicateReview         []authoringNearDuplicate
	ruleCandidates              []authoringRuleCandidate
	cacheHits                   int
	cacheMisses                 int
	sharedPaths                 []string
	sharedBytes                 map[string][]byte
	sharedProvenance            []authoringProvenanceRecord
	authoringAliases            []authoringAlias
	sharedIDs                   map[string]bool
	authoringClosureValidated   bool
	authoringProfile            profile.Identity
}

// applyQualifiedNormalizations applies only transformations with an
// independent identity proof:
//   - one-child applicability all_of/any_of is the child itself;
//   - Assessment documents with byte-identical executable and metadata bodies
//     modulo their local id are one graph node, with all references rewritten.
//
// The first rule is valid for every evaluation outcome because all_of and
// any_of over one operand are identity functions, including unknown/error
// outcomes.  It intentionally does not touch and/or/one/xor requirements:
// those carry OVAL cardinality and incomplete-collection semantics and need a
// separate RI-backed proof.
func applyQualifiedNormalizations(jobs []job, validator interface {
	ValidateKind(string, map[string]any) error
}, staging string) (transformReport, error) {
	out := transformReport{
		removed:     map[string]bool{},
		rewritten:   map[string]bool{},
		bytes:       map[string][]byte{},
		simplified:  map[string]bool{},
		scope:       "package",
		sharedBytes: map[string][]byte{},
		sharedIDs:   map[string]bool{},
	}
	docs := make(map[string]map[string]any, len(jobs))
	for _, item := range jobs {
		raw, err := os.ReadFile(item.path)
		if err != nil {
			return out, fmt.Errorf("read %s: %w", item.rel, err)
		}
		doc, err := parseNativeDocument(raw, item.path)
		if err != nil {
			return out, fmt.Errorf("parse %s: %w", item.rel, err)
		}
		changed := simplifyApplicabilityDocument(doc)
		if changed {
			out.rewritten[item.rel] = true
			out.simplified[item.rel] = true
		}
		docs[item.rel] = doc
	}

	// Assessment identity is package-local.  Do not merge across package
	// boundaries: package isolation is part of the native content contract.
	byPackage := map[string][]job{}
	for _, item := range jobs {
		byPackage[packageKey(item.rel)] = append(byPackage[packageKey(item.rel)], item)
	}
	for _, packageJobs := range byPackage {
		byFingerprint := map[string][]assessmentCandidate{}
		assessmentIDs := map[string]string{}
		for _, item := range packageJobs {
			if item.kind != "assessment" {
				continue
			}
			root, ok := docs[item.rel]["assessment"].(map[string]any)
			if !ok {
				continue
			}
			id, ok := root["id"].(string)
			if !ok || id == "" {
				continue
			}
			fingerprint, err := assessmentFingerprint(root)
			if err != nil {
				return out, fmt.Errorf("fingerprint %s: %w", item.rel, err)
			}
			if previous, exists := assessmentIDs[id]; exists && previous != fingerprint {
				return out, fmt.Errorf("Assessment ID %q has conflicting document bodies in package %s", id, packageKey(item.rel))
			}
			assessmentIDs[id] = fingerprint
			byFingerprint[fingerprint] = append(byFingerprint[fingerprint], assessmentCandidate{item: item, id: id})
		}
		fingerprints := make([]string, 0, len(byFingerprint))
		for fingerprint := range byFingerprint {
			fingerprints = append(fingerprints, fingerprint)
		}
		sort.Strings(fingerprints)
		for _, fingerprint := range fingerprints {
			candidates := byFingerprint[fingerprint]
			// A JSON/YAML pair is two serializations of one Assessment and is
			// retained.  Deduplication is between distinct Assessment IDs, not
			// between authoring representations of the same ID.
			byID := map[string][]assessmentCandidate{}
			for _, candidate := range candidates {
				byID[candidate.id] = append(byID[candidate.id], candidate)
			}
			if len(byID) < 2 {
				continue
			}
			ids := make([]string, 0, len(byID))
			for id := range byID {
				ids = append(ids, id)
			}
			sort.Slice(ids, func(i, j int) bool {
				return byID[ids[i]][0].item.rel < byID[ids[j]][0].item.rel
			})
			canonicalID := ids[0]
			aliases := map[string]string{}
			for _, duplicateID := range ids[1:] {
				aliases[duplicateID] = canonicalID
				for _, duplicate := range byID[duplicateID] {
					out.removed[duplicate.item.rel] = true
				}
				out.assessmentsDeduplicated++
			}
			for _, item := range packageJobs {
				if out.removed[item.rel] {
					continue
				}
				count := rewriteAssessmentReferences(docs[item.rel], aliases)
				if count > 0 {
					out.referencesRewritten += count
					out.rewritten[item.rel] = true
				}
			}
		}
	}

	// Validate and materialize only changed documents.  The initial pass has
	// already validated every source document; this second validation is the
	// fail-closed boundary after mutation.
	for _, item := range jobs {
		if out.removed[item.rel] {
			if staging != "" {
				if err := os.Remove(filepath.Join(staging, filepath.FromSlash(item.rel))); err != nil && !os.IsNotExist(err) {
					return out, fmt.Errorf("remove deduplicated %s: %w", item.rel, err)
				}
			}
			continue
		}
		if !out.rewritten[item.rel] {
			continue
		}
		canonical, err := marshalNativeDocument(docs[item.rel], item.path)
		if err != nil {
			return out, fmt.Errorf("serialize transformed %s: %w", item.rel, err)
		}
		if err := validator.ValidateKind(item.kind, docs[item.rel]); err != nil {
			return out, fmt.Errorf("post-transform schema validation %s: %w", item.rel, err)
		}
		out.bytes[item.rel] = canonical
		if staging != "" {
			target := filepath.Join(staging, filepath.FromSlash(item.rel))
			if err := os.WriteFile(target, canonical, 0o644); err != nil {
				return out, fmt.Errorf("write transformed %s: %w", item.rel, err)
			}
		}
	}
	out.simplifiedDocuments = len(out.simplified)
	return out, nil
}

type assessmentCandidate struct {
	item job
	id   string
}

func assessmentFingerprint(root map[string]any) (string, error) {
	clone := make(map[string]any, len(root))
	for key, value := range root {
		if key != "id" {
			clone[key] = value
		}
	}
	data, err := json.Marshal(clone)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func simplifyApplicabilityDocument(document map[string]any) bool {
	changed := false
	var walk func(any) any
	walk = func(value any) any {
		switch typed := value.(type) {
		case map[string]any:
			for key, child := range typed {
				if key == "applicability" {
					simplified, didChange := simplifyApplicabilityExpression(child)
					if didChange {
						changed = true
					}
					typed[key] = simplified
				} else {
					typed[key] = walk(child)
				}
			}
		case []any:
			for index, child := range typed {
				typed[index] = walk(child)
			}
		}
		return value
	}
	walk(document)
	return changed
}

func simplifyApplicabilityExpression(value any) (any, bool) {
	object, ok := value.(map[string]any)
	if !ok {
		return value, false
	}
	changed := false
	for key, child := range object {
		switch key {
		case "all_of", "any_of":
			children, ok := child.([]any)
			if !ok {
				continue
			}
			for index := range children {
				simplified, childChanged := simplifyApplicabilityExpression(children[index])
				children[index] = simplified
				changed = changed || childChanged
			}
			if len(children) == 1 && len(object) == 1 {
				return children[0], true
			}
			object[key] = children
		case "not":
			simplified, childChanged := simplifyApplicabilityExpression(child)
			object[key] = simplified
			changed = changed || childChanged
		}
	}
	return object, changed
}

func rewriteAssessmentReferences(value any, aliases map[string]string) int {
	count := 0
	var walk func(any)
	walk = func(current any) {
		switch typed := current.(type) {
		case map[string]any:
			for key, child := range typed {
				if key == "assessment" {
					if id, ok := child.(string); ok {
						if replacement, exists := aliases[id]; exists {
							typed[key] = replacement
							count++
							continue
						}
					}
				}
				walk(child)
			}
		case []any:
			for _, child := range typed {
				walk(child)
			}
		}
	}
	walk(value)
	return count
}

func applyTransformationsToResults(results []fileResult, transformations transformReport) {
	for index := range results {
		item := &results[index]
		if transformations.removed[item.job.rel] {
			item.emitted = false
			item.outputHash = ""
			item.outputBytes = 0
			item.changed = true
			continue
		}
		if data, ok := transformations.bytes[item.job.rel]; ok {
			item.outputHash = hashBytes(data)
			item.outputBytes = len(data)
			item.changed = true
		}
	}
}

func stagedJobs(jobs []job, staging string, removed map[string]bool) []job {
	out := make([]job, 0, len(jobs))
	for _, item := range jobs {
		if removed[item.rel] {
			continue
		}
		item.path = filepath.Join(staging, filepath.FromSlash(item.rel))
		out = append(out, item)
	}
	return out
}

func packageKey(rel string) string {
	for _, part := range strings.Split(filepath.ToSlash(rel), "/") {
		if len(part) >= len("package-") && part[:len("package-")] == "package-" {
			return part
		}
	}
	return "single-input"
}

func sortedKeys(values map[string]bool) []string {
	keys := make([]string, 0, len(values))
	for key, value := range values {
		if value {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return keys
}
