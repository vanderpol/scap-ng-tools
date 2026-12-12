package main

// Authoring-repository normalization is intentionally a separate scope from
// package normalization.  It may share exact Assessments across Benchmark
// directories, but the compiler must later resolve those logical identities
// back into self-contained distribution packages.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/vanderpol/scap-ng-tools/internal/profile"
)

type authoringOptions struct {
	sharedLayout      string
	fingerprintCache  string
	advisory          string
	topNear           int
	maxRuleCandidates int
	profile           profile.Identity
}

type authoringCandidate struct {
	job         job
	id          string
	fingerprint string
	shape       string
	sha256      string
	packages    map[string]bool
}

type authoringConsumer struct {
	AssessmentID string `json:"assessment_id"`
	Kind         string `json:"consumer_kind"`
	Package      string `json:"package"`
	PackageKey   string `json:"package_key"`
	Path         string `json:"path"`
	JSONPath     string `json:"json_path"`
}

type authoringShared struct {
	ID          string
	Path        string
	Fingerprint string
	Sources     []authoringCandidate
	Consumers   []authoringConsumer
}

type fingerprintCacheFile struct {
	Format  string                           `json:"format"`
	Entries map[string]fingerprintCacheEntry `json:"entries"`
}

type fingerprintCacheEntry struct {
	SHA256 string `json:"file_sha256"`
	Exact  string `json:"exact"`
	Shape  string `json:"shape"`
}

func applyAuthoringNormalizations(jobs []job, validator interface {
	ValidateKind(string, map[string]any) error
}, staging string, options authoringOptions) (transformReport, error) {
	out := transformReport{
		authoringProfile: options.profile,
		removed:          map[string]bool{},
		rewritten:        map[string]bool{},
		bytes:            map[string][]byte{},
		simplified:       map[string]bool{},
		scope:            "authoring_repository",
		sharedIDs:        map[string]bool{},
		sharedBytes:      map[string][]byte{},
	}
	docs := make(map[string]map[string]any, len(jobs))
	packageBenchmarks := map[string]string{}
	for _, item := range jobs {
		raw, err := os.ReadFile(item.path)
		if err != nil {
			return out, fmt.Errorf("read %s: %w", item.rel, err)
		}
		doc, err := parseNativeDocument(raw, item.path)
		if err != nil {
			return out, fmt.Errorf("parse %s: %w", item.rel, err)
		}
		docs[item.rel] = doc
		if root, ok := doc["benchmark"].(map[string]any); ok {
			if id, ok := root["id"].(string); ok {
				packageBenchmarks[packageKey(item.rel)] = id
			}
		}
	}

	cache, cacheHits, cacheMisses, err := loadAuthoringFingerprintCache(options.fingerprintCache)
	if err != nil {
		return out, err
	}
	nextCache := map[string]fingerprintCacheEntry{}
	byID := map[string][]authoringCandidate{}
	byFingerprint := map[string][]authoringCandidate{}
	byShape := map[string][]authoringCandidate{}
	assessmentFileCount := 0
	for _, item := range jobs {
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
		raw, err := os.ReadFile(item.path)
		if err != nil {
			return out, err
		}
		fileDigest := hashBytes(raw)
		cached, found := cache[item.rel]
		var exact, shape string
		if found && cached.SHA256 == fileDigest && cached.Exact != "" && cached.Shape != "" {
			exact, shape = cached.Exact, cached.Shape
			cacheHits++
		} else {
			exact = semanticAssessmentFingerprint(root, false)
			shape = semanticAssessmentFingerprint(root, true)
			cacheMisses++
		}
		nextCache[item.rel] = fingerprintCacheEntry{SHA256: fileDigest, Exact: exact, Shape: shape}
		assessmentFileCount++
		candidate := authoringCandidate{job: item, id: id, fingerprint: exact, shape: shape, sha256: fileDigest, packages: map[string]bool{packageKey(item.rel): true}}
		byID[id] = append(byID[id], candidate)
		byFingerprint[exact] = append(byFingerprint[exact], candidate)
		byShape[shape] = append(byShape[shape], candidate)
	}
	out.cacheHits, out.cacheMisses = cacheHits, cacheMisses
	if options.fingerprintCache != "" {
		if err := writeAuthoringFingerprintCache(options.fingerprintCache, nextCache); err != nil {
			return out, err
		}
	}

	out.authoringAssessmentFiles = assessmentFileCount
	logicalInstances := map[string]bool{}
	for _, candidates := range byID {
		for _, candidate := range candidates {
			logicalInstances[packageKey(candidate.job.rel)+"|"+candidate.id] = true
		}
	}
	out.authoringLogicalAssessments = len(logicalInstances)

	// An Assessment ID is a graph identity. Different bodies under one ID are
	// never merged and are rejected rather than silently choosing one variant.
	for id, candidates := range byID {
		byPackageID := map[string]map[string]bool{}
		for _, candidate := range candidates {
			pkg := packageKey(candidate.job.rel)
			if byPackageID[pkg] == nil {
				byPackageID[pkg] = map[string]bool{}
			}
			byPackageID[pkg][candidate.fingerprint] = true
		}
		for pkg, fingerprints := range byPackageID {
			if len(fingerprints) > 1 {
				return out, fmt.Errorf("Assessment ID %q has %d conflicting semantic bodies in package %s", id, len(fingerprints), pkg)
			}
		}
	}

	// Gather all consumers before selecting groups. References are logical IDs
	// in current native documents; the JSON path remains in provenance.
	consumers := map[string][]authoringConsumer{}
	for _, item := range jobs {
		collectAuthoringConsumers(docs[item.rel], "", item, packageBenchmarks, consumers)
	}
	for _, candidates := range byFingerprint {
		for _, candidate := range candidates {
			for _, consumer := range consumers[candidate.id] {
				candidate.packages[consumer.Package] = true
			}
		}
	}

	shared := []authoringShared{}
	for fingerprint, candidates := range byFingerprint {
		ids := map[string]bool{}
		packages := map[string]bool{}
		for _, candidate := range candidates {
			ids[candidate.id] = true
			packages[packageKey(candidate.job.rel)] = true
			for _, consumer := range consumers[candidate.id] {
				if consumer.PackageKey != "" {
					packages[consumer.PackageKey] = true
				}
			}
		}
		// A same-ID JSON/YAML pair is one representation, not a duplicate.
		// Distinct Assessment IDs are eligible even when their consumers happen
		// to be in one Benchmark: repository normalization removes exact
		// duplicates at the authoring layer, while the compiler restores package
		// closure. A single ID with no cross-Benchmark consumer is not a merge.
		logicalKeys := map[string]bool{}
		for _, candidate := range candidates {
			logicalKeys[packageKey(candidate.job.rel)+"|"+candidate.id] = true
		}
		// JSON and YAML are two representations of one logical source. A
		// single logical source must never be promoted merely because its two
		// serializations or its remote consumers happen to produce a group.
		if len(logicalKeys) < 2 {
			continue
		}
		sort.Slice(candidates, func(i, j int) bool { return candidates[i].job.rel < candidates[j].job.rel })
		representative := candidates[0]
		assessment := docs[representative.job.rel]["assessment"].(map[string]any)
		groupConsumers := consumersForCandidates(candidates, consumers)
		benchmarkLabels := authoringBenchmarkLabels(packages, packageBenchmarks, groupConsumers)
		sharedID, sharedPath := authoringSharedIdentity(assessment, fingerprint, benchmarkLabels, options.sharedLayout, out.sharedIDs)
		out.sharedIDs[sharedID] = true
		shared = append(shared, authoringShared{ID: sharedID, Path: sharedPath, Fingerprint: fingerprint, Sources: candidates, Consumers: groupConsumers})
		for _, candidate := range candidates {
			out.authoringAliases = append(out.authoringAliases, authoringAlias{Package: packageKey(candidate.job.rel), From: candidate.id, To: sharedID})
			out.removed[candidate.job.rel] = true
		}
		out.sharedAssessments++
		logicalGroup := map[string]bool{}
		for _, candidate := range candidates {
			logicalGroup[packageKey(candidate.job.rel)+"|"+candidate.id] = true
		}
		if len(logicalGroup) > 1 {
			out.authoringDuplicateAvoided += len(logicalGroup) - 1
		}
	}
	sort.Slice(shared, func(i, j int) bool { return shared[i].Fingerprint < shared[j].Fingerprint })

	aliasesByPackage := map[string]map[string]string{}
	for _, alias := range out.authoringAliases {
		if alias.From != alias.To {
			if aliasesByPackage[alias.Package] == nil {
				aliasesByPackage[alias.Package] = map[string]string{}
			}
			aliasesByPackage[alias.Package][alias.From] = alias.To
		}
	}
	// A consumer can legally live in a Benchmark package that does not carry
	// its own local copy of the source Assessment. Rewrite that consumer only
	// when the source ID has one unambiguous semantic body. If the same ID has
	// conflicting bodies across packages, guessing would change policy; fail
	// closed rather than applying the last map entry nondeterministically.
	sourceFingerprint := map[string]string{}
	idFingerprints := map[string]map[string]bool{}
	for id, candidates := range byID {
		idFingerprints[id] = map[string]bool{}
		for _, candidate := range candidates {
			key := packageKey(candidate.job.rel) + "|" + id
			sourceFingerprint[key] = candidate.fingerprint
			idFingerprints[id][candidate.fingerprint] = true
		}
	}
	for _, group := range shared {
		for _, source := range group.Sources {
			for _, consumer := range consumers[source.id] {
				if consumer.PackageKey == "" {
					continue
				}
				local, hasLocal := sourceFingerprint[consumer.PackageKey+"|"+source.id]
				if hasLocal && local != group.Fingerprint {
					continue
				}
				if !hasLocal && len(idFingerprints[source.id]) != 1 {
					return out, fmt.Errorf("ambiguous cross-package Assessment reference %q in %s", source.id, consumer.Path)
				}
				if aliasesByPackage[consumer.PackageKey] == nil {
					aliasesByPackage[consumer.PackageKey] = map[string]string{}
				}
				aliasesByPackage[consumer.PackageKey][source.id] = group.ID
			}
		}
	}
	for _, item := range jobs {
		if out.removed[item.rel] {
			continue
		}
		count := rewriteAssessmentReferences(docs[item.rel], aliasesByPackage[packageKey(item.rel)])
		if count > 0 {
			out.referencesRewritten += count
			out.rewritten[item.rel] = true
		}
	}

	// Write one human-readable shared YAML Assessment per promoted exact group.
	// Its ID is stable from the semantic fingerprint and its provenance stays in
	// the manifest, not in executable Assessment metadata.
	for _, group := range shared {
		assessment := docs[group.Sources[0].job.rel]["assessment"].(map[string]any)
		clone := cloneMap(assessment)
		clone["id"] = group.ID
		clone["version"] = json.Number("1")
		labels := map[string]bool{}
		for _, source := range group.Sources {
			if label := packageBenchmarks[packageKey(source.job.rel)]; label != "" {
				labels[label] = true
			}
		}
		for _, consumer := range group.Consumers {
			if consumer.Package != "" {
				labels[consumer.Package] = true
			}
		}
		if title, ok := clone["assessment_title"].(string); ok && len(labels) > 1 {
			if neutral := neutralizeSharedTitle(title, labels); neutral != "" {
				clone["assessment_title"] = neutral
			}
		}
		rewriteAssessmentReferences(clone, aliasesByPackage[packageKey(group.Sources[0].job.rel)])
		if err := validator.ValidateKind("assessment", map[string]any{"assessment": clone}); err != nil {
			return out, fmt.Errorf("shared Assessment %s schema validation: %w", group.ID, err)
		}
		data, err := marshalNativeDocument(map[string]any{"assessment": clone}, group.Path)
		if err != nil {
			return out, fmt.Errorf("serialize shared Assessment %s: %w", group.ID, err)
		}
		out.sharedBytes[group.Path] = data
		out.sharedPaths = append(out.sharedPaths, group.Path)
		out.sharedProvenance = append(out.sharedProvenance, sharedProvenanceRecord(group, sourceRootForJobs(jobs), packageBenchmarks))
		if staging != "" {
			target := filepath.Join(staging, filepath.FromSlash(group.Path))
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return out, err
			}
			if err := os.WriteFile(target, data, 0o644); err != nil {
				return out, fmt.Errorf("write shared Assessment %s: %w", group.ID, err)
			}
		}
	}
	for _, item := range jobs {
		if out.removed[item.rel] {
			if staging != "" {
				if err := os.Remove(filepath.Join(staging, filepath.FromSlash(item.rel))); err != nil && !os.IsNotExist(err) {
					return out, fmt.Errorf("remove shared source Assessment %s: %w", item.rel, err)
				}
			}
			continue
		}
		if !out.rewritten[item.rel] {
			continue
		}
		data, err := marshalNativeDocument(docs[item.rel], item.path)
		if err != nil {
			return out, fmt.Errorf("serialize rewritten authoring document %s: %w", item.rel, err)
		}
		if err := validator.ValidateKind(item.kind, docs[item.rel]); err != nil {
			return out, fmt.Errorf("rewritten authoring document %s schema validation: %w", item.rel, err)
		}
		out.bytes[item.rel] = data
		if staging != "" {
			if err := os.WriteFile(filepath.Join(staging, filepath.FromSlash(item.rel)), data, 0o644); err != nil {
				return out, fmt.Errorf("write rewritten authoring document %s: %w", item.rel, err)
			}
		}
	}
	out.simplifiedDocuments = 0
	if options.advisory == "" || options.advisory == "all" || options.advisory == "assessments" {
		out.nearDuplicateReview = authoringNearDuplicates(byShape, docs, consumers, options.topNear)
		out.nearDuplicateGroups = len(out.nearDuplicateReview)
		for _, group := range out.nearDuplicateReview {
			if group.Parameterizable {
				out.parameterizableGroups++
			}
		}
	}
	if options.advisory == "" || options.advisory == "all" || options.advisory == "rules" {
		out.ruleCandidates = authoringRuleCandidates(jobs, docs, packageBenchmarks, options.maxRuleCandidates)
	}
	out.authoringClosureValidated = authoringModelClosure(docs, jobs, out.removed, shared)
	if !out.authoringClosureValidated {
		return out, fmt.Errorf("authoring Assessment reference closure failed after shared normalization")
	}
	if staging != "" {
		// Keep a previously published manifest byte-stable on a no-op run.
		// The manifest is durable provenance, not an editor-generated status
		// file; rewriting it with empty statistics would make normalization
		// non-idempotent even when every executable document is unchanged.
		manifestPath := filepath.Join(staging, "authoring-normalization-manifest.json")
		_, statErr := os.Stat(manifestPath)
		changed := out.sharedAssessments > 0 || out.referencesRewritten > 0 || len(out.removed) > 0 || len(out.rewritten) > 0
		if os.IsNotExist(statErr) || changed {
			if err := writeAuthoringManifest(staging, out); err != nil {
				return out, err
			}
		} else if statErr != nil {
			return out, fmt.Errorf("stat authoring manifest: %w", statErr)
		}
	}
	return out, nil
}

func sourceRootForJobs(jobs []job) string {
	if len(jobs) == 0 {
		return ""
	}
	return filepath.ToSlash(filepath.Dir(filepath.Dir(jobs[0].rel)))
}

func cloneMap(value map[string]any) map[string]any {
	data, _ := json.Marshal(value)
	var decoded any
	if err := decodeJSONNumbers(data, &decoded); err != nil {
		return map[string]any{}
	}
	clone, _ := decoded.(map[string]any)
	return clone
}

func semanticAssessmentFingerprint(root map[string]any, abstractLiterals bool) string {
	return hashBytes(mustJSON(normalizeAssessmentValue(root, true, abstractLiterals)))
}

func normalizeAssessmentValue(value any, root bool, abstractLiterals bool) any {
	switch typed := value.(type) {
	case map[string]any:
		out := map[string]any{}
		for key, child := range typed {
			if isRecursiveNonSemanticAssessmentKey(key) || (root && isRootNonSemanticAssessmentKey(key)) {
				continue
			}
			if abstractLiterals && key == "value" {
				if child == nil {
					out[key] = nil
				} else {
					out[key] = "<PARAM>"
				}
				continue
			}
			out[key] = normalizeAssessmentValue(child, false, abstractLiterals)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, child := range typed {
			out[i] = normalizeAssessmentValue(child, false, abstractLiterals)
		}
		return out
	default:
		return value
	}
}

func isRootNonSemanticAssessmentKey(key string) bool {
	switch key {
	case "id", "version", "assessment_title", "provenance", "migration_provenance", "reuse_provenance":
		return true
	}
	return false
}
func isRecursiveNonSemanticAssessmentKey(key string) bool {
	// Keep this allow-list aligned with the historical normalizer and the
	// 0.4.1 provenance contract. A broad source_* prefix would silently erase
	// fields such as source_check_ref and create unauthorized merges.
	switch key {
	case "source_id", "source_definition_id", "source_test_id", "source_object_id", "source_state_id", "source_variable_id":
		return true
	default:
		return false
	}
}
func mustJSON(value any) []byte {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	// Python's historical canonical_json uses ensure_ascii=False and does not
	// HTML-escape <, >, or &. Keep fingerprint bytes language-independent;
	// ordinary output serialization may still use the standard JSON encoder.
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		panic(err)
	}
	data := buffer.Bytes()
	return data[:len(data)-1] // remove Encoder's trailing newline
}

func loadAuthoringFingerprintCache(path string) (map[string]fingerprintCacheEntry, int, int, error) {
	if path == "" {
		return map[string]fingerprintCacheEntry{}, 0, 0, nil
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return map[string]fingerprintCacheEntry{}, 0, 0, nil
	}
	if err != nil {
		return nil, 0, 0, err
	}
	var cache fingerprintCacheFile
	if err := json.Unmarshal(data, &cache); err != nil {
		return nil, 0, 0, fmt.Errorf("parse fingerprint cache: %w", err)
	}
	if cache.Format != "scap-ng-tools/authoring-fingerprint-cache/1" && cache.Format != "scap-ng-normalizer-fingerprint-cache-0.1" {
		return map[string]fingerprintCacheEntry{}, 0, 0, nil
	}
	if cache.Entries == nil {
		cache.Entries = map[string]fingerprintCacheEntry{}
	}
	return cache.Entries, 0, 0, nil
}
func writeAuthoringFingerprintCache(path string, entries map[string]fingerprintCacheEntry) error {
	data, err := json.MarshalIndent(fingerprintCacheFile{Format: "scap-ng-normalizer-fingerprint-cache-0.1", Entries: entries}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

func collectAuthoringConsumers(value any, path string, item job, benchmarkIDs map[string]string, out map[string][]authoringConsumer) {
	pkg := packageKey(item.rel)
	consumerKind := item.kind
	if item.kind == "applicability" {
		consumerKind = "applicability"
	}
	var walk func(any, string)
	walk = func(current any, currentPath string) {
		switch typed := current.(type) {
		case map[string]any:
			for key, child := range typed {
				if key == "assessment" {
					if id, ok := child.(string); ok && id != "" {
						consumerPackage := benchmarkIDs[pkg]
						if consumerPackage == "" {
							consumerPackage = pkg
						}
						out[id] = append(out[id], authoringConsumer{AssessmentID: id, Kind: consumerKind, Package: consumerPackage, PackageKey: pkg, Path: item.rel, JSONPath: currentPath + "/assessment"})
					}
				}
				walk(child, currentPath+"/"+key)
			}
		case []any:
			for i, child := range typed {
				walk(child, fmt.Sprintf("%s/%d", currentPath, i))
			}
		}
	}
	walk(value, path)
}

func consumersForCandidates(candidates []authoringCandidate, consumers map[string][]authoringConsumer) []authoringConsumer {
	seen := map[string]bool{}
	out := []authoringConsumer{}
	for _, candidate := range candidates {
		for _, consumer := range consumers[candidate.id] {
			key := consumer.AssessmentID + "|" + consumer.Path + "|" + consumer.JSONPath
			if !seen[key] {
				seen[key] = true
				out = append(out, consumer)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].JSONPath < out[j].JSONPath
	})
	return out
}

func authoringBenchmarkLabels(packages map[string]bool, packageBenchmarks map[string]string, consumers []authoringConsumer) map[string]bool {
	labels := map[string]bool{}
	for pkg := range packages {
		if label := packageBenchmarks[pkg]; label != "" {
			labels[label] = true
		}
	}
	for _, consumer := range consumers {
		if consumer.Package != "" {
			labels[consumer.Package] = true
		}
	}
	return labels
}

// authoringSharedIdentity mirrors the historical repository normalizer's
// naming contract, but keeps the 0.4.1 schema's 64-byte identifier limit and
// uses the content fingerprint as the collision-proof identity suffix. Names
// and folders are navigation metadata only; they never determine equivalence.
func authoringSharedIdentity(assessment map[string]any, fingerprint string, benchmarkLabels map[string]bool, layout string, used map[string]bool) (string, string) {
	slug := sharedAssessmentBaseName(assessment, benchmarkLabels)
	prefix := "ng-shared-"
	maxSlug := 64 - len(prefix) - 1 - 8
	if maxSlug < 1 {
		maxSlug = 1
	}
	if len(slug) > maxSlug {
		slug = strings.TrimRight(slug[:maxSlug], "-")
	}
	id := prefix + slug + "-" + fingerprint[:8]
	for used[id] {
		id = prefix + slug + "-" + fingerprint[:8] + "-" + strconv.Itoa(len(used)+1)
		if len(id) > 64 {
			id = id[:64]
		}
	}
	folder := "shared/assessments"
	if layout == "os-subject" {
		family, subject := sharedAssessmentCategory(assessment, benchmarkLabels)
		folder += "/" + family + "/" + subject
	}
	suffix := ".assessment.yaml"
	if mode, _ := assessment["mode"].(string); mode == "manual" {
		suffix = ".manual.assessment.yaml"
	}
	return id, folder + "/" + slug + "-" + fingerprint[:8] + suffix
}

func authoringSlug(value string) string {
	parts := strings.FieldsFunc(strings.ToLower(value), func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'))
	})
	if len(parts) == 0 {
		return "shared-assessment"
	}
	slug := strings.Join(parts, "-")
	if len(slug) > 72 {
		slug = strings.TrimRight(slug[:72], "-")
	}
	return slug
}

func walkNativeCapabilities(value any, visit func(string)) {
	switch typed := value.(type) {
	case map[string]any:
		if cap, ok := typed["capability"].(string); ok {
			visit(cap)
		}
		for _, child := range typed {
			walkNativeCapabilities(child, visit)
		}
	case []any:
		for _, child := range typed {
			walkNativeCapabilities(child, visit)
		}
	}
}

func sharedAssessmentBaseName(assessment map[string]any, benchmarkLabels map[string]bool) string {
	tests, _ := assessment["tests"].(map[string]any)
	titles := []string{}
	for _, raw := range tests {
		if row, ok := raw.(map[string]any); ok {
			if title, ok := row["test_title"].(string); ok && strings.TrimSpace(title) != "" {
				titles = append(titles, strings.TrimSpace(title))
			}
		}
	}
	sort.Strings(titles)
	if len(titles) == 1 {
		return authoringSlug(neutralizeSharedTitle(titles[0], benchmarkLabels))
	}
	if title, ok := assessment["assessment_title"].(string); ok && strings.TrimSpace(title) != "" {
		return authoringSlug(neutralizeSharedTitle(title, benchmarkLabels))
	}
	if len(titles) > 0 {
		return authoringSlug(neutralizeSharedTitle(titles[0], benchmarkLabels))
	}
	capabilities := map[string]bool{}
	for _, registry := range []string{"tests", "objects", "states"} {
		if rows, ok := assessment[registry].(map[string]any); ok {
			for _, raw := range rows {
				if row, ok := raw.(map[string]any); ok {
					if cap, ok := row["capability"].(string); ok && strings.TrimSpace(cap) != "" {
						capabilities[strings.TrimSpace(cap)] = true
					}
				}
			}
		}
	}
	caps := make([]string, 0, len(capabilities))
	for cap := range capabilities {
		caps = append(caps, cap)
	}
	sort.Strings(caps)
	if len(caps) > 0 {
		return authoringSlug(strings.Join(caps, "-"))
	}
	return "shared-assessment"
}

func neutralizeSharedTitle(value string, benchmarkLabels map[string]bool) string {
	text := strings.TrimSpace(value)
	if len(benchmarkLabels) < 2 {
		return text
	}
	windows, linux := true, true
	for label := range benchmarkLabels {
		lower := strings.ToLower(label)
		if !strings.Contains(lower, "windows") {
			windows = false
		}
		if !(strings.Contains(lower, "linux") || strings.HasPrefix(lower, "rhel")) {
			linux = false
		}
	}
	if windows {
		text = regexp.MustCompile(`(?i)^\s*WN\d+-(?:[A-Z]{2}|\d{2})-\d+\s*[-:]?\s*`).ReplaceAllString(text, "")
		text = regexp.MustCompile(`(?i)\bWindows\s+Server\s+20\d{2}\b`).ReplaceAllString(text, "Windows")
		text = regexp.MustCompile(`(?i)\bWindows\s+(?:10|11)\b`).ReplaceAllString(text, "Windows")
	}
	if linux {
		text = regexp.MustCompile(`(?i)^\s*(?:OL\d{2}|RHEL-?\d{2})-\d{2}-\d+\s*[-:]?\s*`).ReplaceAllString(text, "")
		text = regexp.MustCompile(`(?i)\bRed\s+Hat\s+Enterprise\s+Linux\s+\d+\b`).ReplaceAllString(text, "Linux")
		text = regexp.MustCompile(`(?i)\bRHEL\s*\d+\b`).ReplaceAllString(text, "Linux")
		text = regexp.MustCompile(`(?i)\bOracle\s+Linux\s+\d+\b`).ReplaceAllString(text, "Linux")
		text = regexp.MustCompile(`(?i)\bOL\s*\d+\b`).ReplaceAllString(text, "Linux")
	}
	return strings.Join(strings.Fields(text), " ")
}

var sharedLayoutStopwords = map[string]bool{"a": true, "all": true, "an": true, "and": true, "are": true, "be": true, "configured": true, "for": true, "has": true, "have": true, "is": true, "local": true, "must": true, "of": true, "or": true, "should": true, "that": true, "the": true, "to": true, "with": true}
var sharedLayoutShortWords = map[string]string{"directories": "dirs", "directory": "dir", "permissions": "perms"}

func conciseSharedFilename(assessment map[string]any, benchmarkLabels map[string]bool) string {
	base := sharedAssessmentBaseName(assessment, benchmarkLabels)
	words := []string{}
	for _, word := range strings.Split(base, "-") {
		if replacement, ok := sharedLayoutShortWords[word]; ok {
			word = replacement
		}
		if !sharedLayoutStopwords[word] {
			words = append(words, word)
		}
	}
	if len(words) == 0 {
		words = strings.Split(base, "-")
	}
	if len(words) > 6 {
		words = append(append([]string{}, words[:3]...), words[len(words)-3:]...)
	}
	for len(strings.Join(words, "-")) > 48 && len(words) > 2 {
		words = append(words[:len(words)/2], words[len(words)/2+1:]...)
	}
	name := strings.Join(words, "-")
	if len(name) > 48 {
		name = strings.TrimRight(name[:48], "-")
	}
	if name == "" {
		return "shared-assessment"
	}
	return name
}

func publishedBenchmarkFamily(label string) string {
	families := map[string]string{"rhel_9": "linux", "oracle_linux_9": "linux", "ms_windows_11": "windows", "ms_windows_server_2025": "windows", "ms_windows_server_dns": "windows", "apache_server_2-4_unix_server": "unix"}
	return families[label]
}

func sharedAssessmentCategory(assessment map[string]any, benchmarkLabels map[string]bool) (string, string) {
	capabilities := map[string]bool{}
	walkNativeCapabilities(assessment, func(cap string) { capabilities[strings.ToLower(cap)] = true })
	families, subjects := map[string]bool{}, map[string]bool{}
	for cap := range capabilities {
		parts := strings.SplitN(cap, ".", 2)
		prefix, item := parts[0], ""
		if len(parts) == 2 {
			item = parts[1]
		}
		switch prefix {
		case "linux", "windows", "macos", "unix", "solaris":
			families[prefix] = true
		}
		switch {
		case strings.Contains(item, "registry"):
			subjects["registry"] = true
		case strings.Contains(item, "file") || strings.Contains(item, "directory") || strings.Contains(item, "symlink") || strings.Contains(item, "fstab") || strings.Contains(item, "inode"):
			subjects["files"] = true
		case strings.Contains(item, "password") || strings.Contains(item, "shadow") || strings.Contains(item, "user") || strings.Contains(item, "account") || strings.Contains(item, "group") || strings.Contains(item, "pam") || strings.Contains(item, "login"):
			subjects["accounts"] = true
		case strings.Contains(item, "service") || strings.Contains(item, "systemd") || strings.Contains(item, "process") || strings.Contains(item, "runlevel"):
			subjects["services"] = true
		case strings.Contains(item, "audit"):
			subjects["audit"] = true
		case strings.Contains(item, "shellcommand"):
			subjects["commands"] = true
		case strings.Contains(item, "network") || strings.Contains(item, "interface") || strings.Contains(item, "dns") || strings.Contains(item, "route") || strings.Contains(item, "socket") || strings.Contains(item, "firewall"):
			subjects["network"] = true
		case strings.Contains(item, "sysctl") || strings.Contains(item, "kernel") || strings.Contains(item, "selinux"):
			subjects["security"] = true
		default:
			subjects["other"] = true
		}
	}
	family := "common"
	if len(families) == 1 {
		for f := range families {
			family = f
		}
	}
	if families["linux"] && families["unix"] && len(families) == 2 {
		family = "linux"
	}
	if families["macos"] && families["unix"] && len(families) == 2 {
		family = "macos"
	}
	if families["solaris"] && families["unix"] && len(families) == 2 {
		family = "solaris"
	}
	consumerFamilies := map[string]bool{}
	for label := range benchmarkLabels {
		if f := publishedBenchmarkFamily(label); f != "" {
			consumerFamilies[f] = true
		}
	}
	if family == "common" && len(consumerFamilies) == 1 {
		for f := range consumerFamilies {
			family = f
		}
	}
	if family == "unix" && len(consumerFamilies) == 1 && consumerFamilies["linux"] {
		family = "linux"
	}
	if len(families) > 0 && len(consumerFamilies) > 0 && (len(consumerFamilies) != 1 || !consumerFamilies[family]) {
		family = "common"
	}
	subject := "other"
	if len(subjects) == 1 {
		for s := range subjects {
			subject = s
		}
	}
	if mode, _ := assessment["mode"].(string); mode == "manual" {
		subject = "manual"
	}
	return family, subject
}

type authoringNearDuplicate struct {
	ShapeFingerprint    string           `json:"shape_fingerprint"`
	AssessmentInstances int              `json:"assessment_instances"`
	ExactVariants       int              `json:"exact_variants"`
	BenchmarkCount      int              `json:"benchmark_count"`
	Members             []map[string]any `json:"members"`
	VariantDifferences  []map[string]any `json:"variant_differences"`
	Parameterizable     bool             `json:"parameterizable"`
}

type authoringRuleCandidate struct {
	SimilarityScore        float64             `json:"similarity_score"`
	Confidence             string              `json:"confidence"`
	ReviewReasons          []string            `json:"review_reasons"`
	TitleSimilarity        float64             `json:"title_similarity"`
	TitleTokenJaccard      float64             `json:"title_token_jaccard"`
	DiscussionTokenJaccard float64             `json:"discussion_token_jaccard"`
	SharedTitleTrigrams    int                 `json:"shared_title_trigrams"`
	SharedIdentifiers      []map[string]string `json:"shared_identifiers"`
	Left                   map[string]any      `json:"left"`
	Right                  map[string]any      `json:"right"`
	Classification         string              `json:"classification"`
}

func authoringNearDuplicates(groups map[string][]authoringCandidate, docs map[string]map[string]any, consumers map[string][]authoringConsumer, limit int) []authoringNearDuplicate {
	out := []authoringNearDuplicate{}
	for shape, candidates := range groups {
		exacts := map[string][]authoringCandidate{}
		for _, c := range candidates {
			exacts[c.fingerprint] = append(exacts[c.fingerprint], c)
		}
		if len(candidates) < 2 || len(exacts) < 2 {
			continue
		}
		members := []map[string]any{}
		benchmarks := map[string]bool{}
		for _, c := range candidates {
			row := map[string]any{"source": c.job.rel, "exact_fingerprint": c.fingerprint, "assessment_id": c.id}
			rows := []map[string]any{}
			for _, consumer := range consumers[c.id] {
				rows = append(rows, map[string]any{"benchmark": consumer.Package, "path": consumer.Path, "json_path": consumer.JSONPath, "consumer_kind": consumer.Kind})
				benchmarks[consumer.Package] = true
			}
			row["consumers"] = rows
			members = append(members, row)
		}
		keys := make([]string, 0, len(exacts))
		for k := range exacts {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		variants := []map[string]any{}
		base := docs[exacts[keys[0]][0].job.rel]
		for _, k := range keys[1:] {
			left := normalizeAssessmentValue(base["assessment"], true, false)
			right := normalizeAssessmentValue(docs[exacts[k][0].job.rel]["assessment"], true, false)
			variants = append(variants, map[string]any{"baseline_exact_fingerprint": keys[0], "variant_exact_fingerprint": k, "baseline_source": exacts[keys[0]][0].job.rel, "variant_source": exacts[k][0].job.rel, "differences": semanticDifferences(left, right, 20)})
		}
		out = append(out, authoringNearDuplicate{ShapeFingerprint: shape, AssessmentInstances: len(candidates), ExactVariants: len(exacts), BenchmarkCount: len(benchmarks), Members: members, VariantDifferences: variants, Parameterizable: len(exacts) > 1})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].AssessmentInstances != out[j].AssessmentInstances {
			return out[i].AssessmentInstances > out[j].AssessmentInstances
		}
		if out[i].BenchmarkCount != out[j].BenchmarkCount {
			return out[i].BenchmarkCount > out[j].BenchmarkCount
		}
		return out[i].ShapeFingerprint < out[j].ShapeFingerprint
	})
	if limit > 0 && len(out) > limit {
		return out[:limit]
	}
	return out
}

func semanticDifferences(left, right any, limit int) []map[string]any {
	out := []map[string]any{}
	var walk func(any, any, string)
	walk = func(a, b any, path string) {
		if len(out) >= limit {
			return
		}
		// Python's differential report distinguishes scalar type changes (for
		// example integer versus string) instead of comparing fmt output. This
		// is advisory evidence, but collapsing types can hide a real semantic
		// difference during review.
		if reflect.TypeOf(a) != reflect.TypeOf(b) {
			out = append(out, map[string]any{"path": path, "left": a, "right": b, "kind": "type_or_value"})
			return
		}
		switch x := a.(type) {
		case map[string]any:
			y, ok := b.(map[string]any)
			if !ok {
				out = append(out, map[string]any{"path": path, "left": a, "right": b})
				return
			}
			keys := map[string]bool{}
			for k := range x {
				keys[k] = true
			}
			for k := range y {
				keys[k] = true
			}
			all := make([]string, 0, len(keys))
			for k := range keys {
				all = append(all, k)
			}
			sort.Strings(all)
			for _, k := range all {
				av, aok := x[k]
				bv, bok := y[k]
				if !aok || !bok {
					out = append(out, map[string]any{"path": path + "/" + k, "left": av, "right": bv})
					continue
				}
				walk(av, bv, path+"/"+k)
				if len(out) >= limit {
					return
				}
			}
		case []any:
			y, ok := b.([]any)
			if !ok || len(x) != len(y) {
				out = append(out, map[string]any{"path": path, "left": a, "right": b})
				return
			}
			for i := range x {
				walk(x[i], y[i], fmt.Sprintf("%s/%d", path, i))
				if len(out) >= limit {
					return
				}
			}
		default:
			if !reflect.DeepEqual(a, b) {
				out = append(out, map[string]any{"path": path, "left": a, "right": b, "kind": "value"})
			}
		}
	}
	walk(left, right, "$")
	return out
}

type authoringRule struct {
	packageID, id, title, discussion string
	identifiers                      []map[string]string
	tokens                           []string
	normalized                       string
}

func authoringRuleCandidates(jobs []job, docs map[string]map[string]any, packageBenchmarks map[string]string, limit int) []authoringRuleCandidate {
	rules := []authoringRule{}
	// JSON and YAML are parallel serializations of one logical Rule. Use one
	// deterministic representative for advisory analysis so candidate counts
	// are not doubled by repository representation files.
	logical := map[string]job{}
	for _, item := range jobs {
		if item.kind != "rule" {
			continue
		}
		root, ok := docs[item.rel]["rule"].(map[string]any)
		if !ok {
			continue
		}
		id, _ := root["id"].(string)
		key := packageKey(item.rel) + "|" + id

		_, exists := logical[key]
		if !exists || strings.EqualFold(filepath.Ext(item.rel), ".json") {
			logical[key] = item
		}
	}
	for _, item := range logical {
		root, ok := docs[item.rel]["rule"].(map[string]any)
		if !ok {
			continue
		}
		id, _ := root["id"].(string)
		title, _ := root["title"].(string)
		discussion, _ := root["discussion"].(string)
		ids := []map[string]string{}
		if raw, ok := root["identifiers"].([]any); ok {
			for _, v := range raw {
				if m, ok := v.(map[string]any); ok {
					scheme, _ := m["scheme"].(string)
					value, _ := m["value"].(string)
					// Current 0.4.1 identifier records use namespace/text;
					// legacy/profile overlays may use scheme/value. Normalize
					// those two explicit forms, but never compare absent fields.
					if scheme == "" || value == "" {
						scheme, _ = m["namespace"].(string)
						value, _ = m["text"].(string)
					}
					if scheme != "" && value != "" {
						ids = append(ids, map[string]string{"scheme": scheme, "value": value})
					}
				}
			}
		}
		toks := titleTokens(title)
		rules = append(rules, authoringRule{packageID: packageKey(item.rel), id: id, title: title, discussion: discussion, identifiers: ids, tokens: toks, normalized: strings.Join(toks, " ")})
	}
	inverted := map[string][]int{}
	for i, r := range rules {
		seen := map[string]bool{}
		if len(r.tokens) < 3 && len(r.tokens) > 0 {
			seen[strings.Join(r.tokens, " ")] = true
		}
		for j := 0; j+2 < len(r.tokens); j++ {
			seen[strings.Join(r.tokens[j:j+3], " ")] = true
		}
		for s := range seen {
			inverted[s] = append(inverted[s], i)
		}
	}
	pairs := map[[2]int]int{}
	for _, ids := range inverted {
		if len(ids) > 80 {
			continue
		}
		for i := 0; i < len(ids); i++ {
			for j := i + 1; j < len(ids); j++ {
				if rules[ids[i]].packageID == rules[ids[j]].packageID {
					continue
				}
				k := [2]int{ids[i], ids[j]}
				if k[0] > k[1] {
					k = [2]int{k[1], k[0]}
				}
				pairs[k]++
			}
		}
	}
	out := []authoringRuleCandidate{}
	for pair, hits := range pairs {
		l, r := rules[pair[0]], rules[pair[1]]
		jacc := tokenJaccard(l.tokens, r.tokens)
		if jacc < .40 && hits < 2 {
			continue
		}
		ratio := sequenceSimilarity(l.normalized, r.normalized)
		if ratio < .58 && jacc < .50 {
			continue
		}
		dj := tokenJaccard(titleTokens(l.discussion), titleTokens(r.discussion))
		score := .55*ratio + .30*jacc + .15*dj
		shared := sharedRuleIdentifiers(l.identifiers, r.identifiers)
		strong := (ratio >= .86 && jacc >= .65) || (score >= .82 && dj >= .45)
		if len(shared) == 0 && !strong {
			continue
		}
		conf := "medium"
		if len(shared) > 0 || ratio >= .94 && jacc >= .80 {
			conf = "high"
		}
		reasons := []string{}
		if len(shared) > 0 {
			reasons = append(reasons, "shared_identifier")
		}
		if ratio >= .94 {
			reasons = append(reasons, "near_identical_title")
		} else if ratio >= .86 {
			reasons = append(reasons, "strong_title_similarity")
		}
		if dj >= .65 {
			reasons = append(reasons, "strong_discussion_similarity")
		} else if dj >= .45 {
			reasons = append(reasons, "supporting_discussion_similarity")
		}
		out = append(out, authoringRuleCandidate{SimilarityScore: round4(score), Confidence: conf, ReviewReasons: reasons, TitleSimilarity: round4(ratio), TitleTokenJaccard: round4(jacc), DiscussionTokenJaccard: round4(dj), SharedTitleTrigrams: hits, SharedIdentifiers: shared, Left: map[string]any{"benchmark": l.packageID, "rule_id": l.id, "title": l.title}, Right: map[string]any{"benchmark": r.packageID, "rule_id": r.id, "title": r.title}, Classification: "manual_overlap_review_only"})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Confidence != out[j].Confidence {
			return out[i].Confidence == "high"
		}
		if out[i].SimilarityScore != out[j].SimilarityScore {
			return out[i].SimilarityScore > out[j].SimilarityScore
		}
		return fmt.Sprint(out[i].Left) < fmt.Sprint(out[j].Left)
	})
	if limit > 0 && len(out) > limit {
		return out[:limit]
	}
	return out
}
func titleTokens(s string) []string {
	var out []string
	cur := ""
	for _, r := range strings.ToLower(s) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			cur += string(r)
		} else if cur != "" {
			out = append(out, cur)
			cur = ""
		}
	}
	if cur != "" {
		out = append(out, cur)
	}
	return out
}
func tokenJaccard(a, b []string) float64 {
	am := map[string]bool{}
	bm := map[string]bool{}
	for _, x := range a {
		am[x] = true
	}
	for _, x := range b {
		bm[x] = true
	}
	n := 0
	for x := range am {
		if bm[x] {
			n++
		}
	}
	u := len(am) + len(bm) - n
	if u == 0 {
		return 0
	}
	return float64(n) / float64(u)
}
func sequenceSimilarity(a, b string) float64 {
	if a == b {
		return 1
	}
	if a == "" || b == "" {
		return 0
	}
	type region struct{ alo, ahi, blo, bhi int }
	stack := []region{{0, len(a), 0, len(b)}}
	matches := 0
	for len(stack) > 0 {
		r := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		i, j, n := longestCommonBlock(a, b, r.alo, r.ahi, r.blo, r.bhi)
		if n == 0 {
			continue
		}
		matches += n
		if r.alo < i && r.blo < j {
			stack = append(stack, region{r.alo, i, r.blo, j})
		}
		if i+n < r.ahi && j+n < r.bhi {
			stack = append(stack, region{i + n, r.ahi, j + n, r.bhi})
		}
	}
	return float64(2*matches) / float64(len(a)+len(b))
}
func longestCommonBlock(a, b string, alo, ahi, blo, bhi int) (int, int, int) {
	// This is the SequenceMatcher longest-match recurrence with no junk or
	// autojunk filtering, matching Python's difflib.SequenceMatcher(...,
	// autojunk=False) used by the historical normalizer.
	prev := map[int]int{}
	bestI, bestJ, best := alo, blo, 0
	for i := alo; i < ahi; i++ {
		cur := map[int]int{}
		for j := blo; j < bhi; j++ {
			if a[i] != b[j] {
				continue
			}
			n := prev[j-1] + 1
			cur[j] = n
			if n > best {
				best = n
				bestI = i - n + 1
				bestJ = j - n + 1
			}
		}
		prev = cur
	}
	return bestI, bestJ, best
}
func sharedRuleIdentifiers(a, b []map[string]string) []map[string]string {
	out := []map[string]string{}
	for _, x := range a {
		for _, y := range b {
			if x["scheme"] == y["scheme"] && x["value"] == y["value"] {
				out = append(out, x)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return fmt.Sprint(out[i]) < fmt.Sprint(out[j]) })
	return out
}
func round4(v float64) float64 { return float64(int(v*10000+.5)) / 10000 }
func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

type authoringAlias struct {
	Package string `json:"package"`
	From    string `json:"from"`
	To      string `json:"to"`
}
type authoringProvenanceRecord struct {
	ID          string              `json:"shared_id"`
	Path        string              `json:"shared_path"`
	Fingerprint string              `json:"fingerprint"`
	Sources     []map[string]any    `json:"sources"`
	Consumers   []authoringConsumer `json:"consumers"`
}

func sharedProvenanceRecord(group authoringShared, _ string, _ map[string]string) authoringProvenanceRecord {
	rows := []map[string]any{}
	for _, source := range group.Sources {
		rows = append(rows, map[string]any{"path": source.job.rel, "id": source.id, "sha256": source.sha256, "fingerprint": source.fingerprint})
	}
	return authoringProvenanceRecord{ID: group.ID, Path: group.Path, Fingerprint: group.Fingerprint, Sources: rows, Consumers: group.Consumers}
}

func authoringModelClosure(docs map[string]map[string]any, jobs []job, removed map[string]bool, shared []authoringShared) bool {
	ids := map[string]bool{}
	for _, group := range shared {
		ids[group.ID] = true
	}
	for _, item := range jobs {
		if removed[item.rel] {
			continue
		}
		if root, ok := docs[item.rel]["assessment"].(map[string]any); ok {
			if id, ok := root["id"].(string); ok {
				ids[id] = true
			}
		}
	}
	missing := false
	for _, item := range jobs {
		if removed[item.rel] {
			continue
		}
		var walk func(any)
		walk = func(v any) {
			switch t := v.(type) {
			case map[string]any:
				for k, c := range t {
					if k == "assessment" {
						if id, ok := c.(string); ok && id != "" && !ids[id] {
							missing = true
						}
					}
					walk(c)
				}
			case []any:
				for _, c := range t {
					walk(c)
				}
			}
		}
		walk(docs[item.rel])
	}
	return !missing
}

func writeAuthoringManifest(staging string, report transformReport) error {
	manifest := map[string]any{"format": "scap-ng-tools/authoring-normalization-manifest/1", "scope": "shared_assessment_authoring_repository", "shared_assessments": report.sharedProvenance, "aliases": report.authoringAliases, "statistics": map[string]any{"shared_assessments": report.sharedAssessments, "references_rewritten": report.referencesRewritten, "near_duplicate_groups": report.nearDuplicateGroups, "parameterizable_groups": report.parameterizableGroups, "near_duplicate_review_groups": report.nearDuplicateReview, "near_duplicate_rule_candidates": report.ruleCandidates, "fingerprint_cache_hits": report.cacheHits, "fingerprint_cache_misses": report.cacheMisses}}
	if report.authoringProfile.SchemaVersion != "" {
		manifest["profile"] = report.authoringProfile
	}
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(staging, "authoring-normalization-manifest.json"), append(data, '\n'), 0o644)
}
