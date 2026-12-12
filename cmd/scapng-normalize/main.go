// scapng-normalize performs a deliberately narrow native-document pass.
// It validates every native JSON/YAML document against the pinned 0.4.1
// schema and emits deterministic bytes in the same format. It does not repair
// semantics, reorder arrays, resolve holds, or participate in editor save operations.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vanderpol/scap-ng-tools/internal/profile"
	nativevalidate "github.com/vanderpol/scap-ng-tools/internal/validate"
	"gopkg.in/yaml.v3"
)

type job struct {
	index int
	path  string
	rel   string
	kind  string
}

type fileResult struct {
	job         job
	inputHash   string
	outputHash  string
	inputBytes  int
	outputBytes int
	changed     bool
	emitted     bool
	err         error
}

type report struct {
	Format                      string                   `json:"format"`
	Status                      string                   `json:"status"`
	Mode                        string                   `json:"mode"`
	InputRoot                   string                   `json:"input_root"`
	OutputRoot                  string                   `json:"output_root,omitempty"`
	Profile                     profile.Identity         `json:"profile"`
	Workers                     int                      `json:"workers"`
	Documents                   int                      `json:"documents"`
	Validated                   int                      `json:"validated"`
	Changed                     int                      `json:"changed"`
	InputBytes                  int64                    `json:"input_bytes"`
	OutputBytes                 int64                    `json:"output_bytes"`
	GraphValidated              bool                     `json:"graph_validated"`
	DurationMS                  int64                    `json:"duration_ms"`
	Errors                      []string                 `json:"errors,omitempty"`
	Files                       []fileReceipt            `json:"files,omitempty"`
	Emitted                     int                      `json:"emitted"`
	SimplifiedDocuments         int                      `json:"simplified_documents"`
	AssessmentsDeduplicated     int                      `json:"assessments_deduplicated"`
	ReferencesRewritten         int                      `json:"references_rewritten"`
	RemovedFiles                []string                 `json:"removed_files,omitempty"`
	RewrittenFiles              []string                 `json:"rewritten_files,omitempty"`
	Scope                       string                   `json:"scope,omitempty"`
	SharedAssessments           int                      `json:"shared_assessments"`
	AuthoringAssessmentFiles    int                      `json:"authoring_assessment_files"`
	AuthoringLogicalAssessments int                      `json:"authoring_logical_assessments"`
	AuthoringDuplicateAvoided   int                      `json:"authoring_duplicate_assessments_avoided"`
	NearDuplicateGroups         int                      `json:"near_duplicate_groups"`
	ParameterizableGroups       int                      `json:"parameterizable_groups"`
	NearDuplicateReview         []authoringNearDuplicate `json:"near_duplicate_review_groups,omitempty"`
	RuleCandidates              []authoringRuleCandidate `json:"near_duplicate_rule_candidates,omitempty"`
	FingerprintCacheHits        int                      `json:"fingerprint_cache_hits"`
	FingerprintCacheMisses      int                      `json:"fingerprint_cache_misses"`
	SharedFiles                 []string                 `json:"shared_files,omitempty"`
	AuthoringClosure            bool                     `json:"authoring_closure"`
}

type fileReceipt struct {
	Path         string `json:"path"`
	Kind         string `json:"kind"`
	InputSHA256  string `json:"input_sha256"`
	OutputSHA256 string `json:"output_sha256"`
	InputBytes   int    `json:"input_bytes"`
	OutputBytes  int    `json:"output_bytes"`
	Changed      bool   `json:"changed"`
}

func main() {
	input := flag.String("input", "", "native JSON file or converter output directory")
	schemaRoot := flag.String("schema-root", "", "exact canonical SCAP-NG schema directory")
	pin := flag.String("pin-file", "canonical-schema-pin.json", "canonical profile pin")
	output := flag.String("output", "", "new normalized output directory; requires --write")
	reportPath := flag.String("report", "", "optional JSON report path")
	workers := flag.Int("workers", runtime.GOMAXPROCS(0), "maximum concurrent document workers")
	authoringRepository := flag.Bool("authoring-repository", false, "normalize a shared authoring repository across Benchmark package directories")
	sharedLayout := flag.String("shared-layout", "flat", "authoring shared Assessment layout: flat or os-subject")
	fingerprintCache := flag.String("fingerprint-cache", "", "optional persistent authoring Assessment fingerprint cache")
	advisory := flag.String("advisory", "all", "authoring advisory analysis: all, assessments, rules, or none")
	topNear := flag.Int("top-near", 250, "maximum Assessment near-duplicate review groups retained")
	maxRuleCandidates := flag.Int("max-rule-candidates", 0, "maximum Rule overlap candidates retained; 0 retains all")
	write := flag.Bool("write", false, "publish normalized documents to a new output directory")
	flag.Parse()
	if *input == "" || *schemaRoot == "" {
		fmt.Fprintln(os.Stderr, "--input and --schema-root are required")
		os.Exit(2)
	}
	if *write && *output == "" {
		fmt.Fprintln(os.Stderr, "--output is required with --write")
		os.Exit(2)
	}
	if !*write && *output != "" {
		fmt.Fprintln(os.Stderr, "--output requires --write; check mode never writes")
		os.Exit(2)
	}
	if *workers < 1 {
		*workers = 1
	}
	if *sharedLayout != "flat" && *sharedLayout != "os-subject" {
		fatal(fmt.Errorf("--shared-layout must be flat or os-subject"))
	}
	if *advisory != "all" && *advisory != "assessments" && *advisory != "rules" && *advisory != "none" {
		fatal(fmt.Errorf("--advisory must be all, assessments, rules, or none"))
	}
	if *topNear < 0 || *maxRuleCandidates < 0 {
		fatal(fmt.Errorf("--top-near and --max-rule-candidates cannot be negative"))
	}
	if !*authoringRepository && (*sharedLayout != "flat" || *fingerprintCache != "" || *advisory != "all" || *topNear != 250 || *maxRuleCandidates != 0) {
		fatal(fmt.Errorf("authoring-only options require --authoring-repository"))
	}
	// Report the end-to-end invocation time, including profile loading and
	// input discovery, because editor callers need that cost as well.
	started := time.Now()
	pinAbs, err := filepath.Abs(*pin)
	if err != nil {
		fatal(err)
	}
	prof, err := profile.Load(*schemaRoot, pinAbs)
	if err != nil {
		fatal(fmt.Errorf("profile error: %w", err))
	}
	validator, err := nativevalidate.LoadNative(prof.Root)
	if err != nil {
		fatal(fmt.Errorf("schema validator error: %w", err))
	}
	root, jobs, err := discover(*input, *authoringRepository)
	if err != nil {
		fatal(err)
	}
	if len(jobs) == 0 {
		fatal(fmt.Errorf("no native JSON documents found under %s", *input))
	}
	staging := ""
	if *write {
		if _, err := os.Stat(*output); err == nil {
			fatal(fmt.Errorf("refusing to overwrite existing output directory %s", *output))
		} else if !os.IsNotExist(err) {
			fatal(err)
		}
		parent := filepath.Dir(*output)
		if err := os.MkdirAll(parent, 0o755); err != nil {
			fatal(err)
		}
		staging, err = os.MkdirTemp(parent, ".scapng-normalize-")
		if err != nil {
			fatal(err)
		}
	}
	results := normalizeJobs(jobs, validator, *workers, staging)
	var errorsOut []string
	for _, item := range results {
		if item.err != nil {
			errorsOut = append(errorsOut, fmt.Sprintf("%s: %v", item.job.rel, item.err))
		}
	}
	transformations := transformReport{}
	if len(errorsOut) == 0 {
		if *authoringRepository {
			transformations, err = applyAuthoringNormalizations(jobs, validator, staging, authoringOptions{sharedLayout: *sharedLayout, fingerprintCache: *fingerprintCache, advisory: *advisory, topNear: *topNear, maxRuleCandidates: *maxRuleCandidates, profile: prof.Identity})
		} else {
			transformations, err = applyQualifiedNormalizations(jobs, validator, staging)
		}
		if err != nil {
			errorsOut = append(errorsOut, fmt.Sprintf("qualified normalization: %v", err))
		}
	}
	applyTransformationsToResults(results, transformations)
	graphValidated := false
	if len(errorsOut) == 0 {
		if *authoringRepository {
			if !transformations.authoringClosureValidated {
				errorsOut = append(errorsOut, "authoring repository graph: Assessment reference closure failed")
			} else {
				graphValidated = true
			}
		} else {
			graphJobs := jobs
			if staging != "" {
				graphJobs = stagedJobs(jobs, staging, transformations.removed)
			}
			if err := validateReferenceClosure(graphJobs); err != nil {
				errorsOut = append(errorsOut, fmt.Sprintf("package graph: %v", err))
			} else {
				graphValidated = true
			}
		}
	}
	if len(errorsOut) > 0 {
		if staging != "" {
			_ = os.RemoveAll(staging)
		}
		reportValue := makeReport(root, *output, prof, *workers, *write, graphValidated, results, transformations, errorsOut, time.Since(started))
		writeReport(*reportPath, reportValue)
		fatal(fmt.Errorf("normalization failed for %d document(s): %s", len(errorsOut), strings.Join(errorsOut, "; ")))
	}
	if staging != "" {
		if err := os.Rename(staging, *output); err != nil {
			_ = os.RemoveAll(staging)
			fatal(fmt.Errorf("publish normalized output: %w", err))
		}
	}
	reportValue := makeReport(root, *output, prof, *workers, *write, graphValidated, results, transformations, nil, time.Since(started))
	writeReport(*reportPath, reportValue)
	data, _ := json.MarshalIndent(reportValue, "", "  ")
	fmt.Println(string(data))
}

func discover(input string, includeShared bool) (string, []job, error) {
	st, err := os.Stat(input)
	if err != nil {
		return "", nil, err
	}
	if !st.IsDir() {
		kind, err := kindForPath(input)
		if err != nil {
			return "", nil, err
		}
		return filepath.Dir(input), []job{{index: 0, path: input, rel: filepath.Base(input), kind: kind}}, nil
	}
	var paths []string
	err = filepath.WalkDir(input, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if (ext != ".json" && ext != ".yaml" && ext != ".yml") || (!hasNativeSegment(path) && !(includeShared && hasSharedAssessmentSegment(path))) {
			return nil
		}
		paths = append(paths, path)
		return nil
	})
	if err != nil {
		return "", nil, err
	}
	sort.Strings(paths)
	jobs := make([]job, 0, len(paths))
	for i, path := range paths {
		kind, err := kindForPath(path)
		if err != nil {
			return "", nil, err
		}
		rel, err := filepath.Rel(input, path)
		if err != nil {
			return "", nil, err
		}
		jobs = append(jobs, job{index: i, path: path, rel: filepath.ToSlash(rel), kind: kind})
	}
	return input, jobs, nil
}

func hasNativeSegment(path string) bool {
	for _, part := range strings.Split(filepath.ToSlash(path), "/") {
		if part == "native" {
			return true
		}
	}
	return false
}

func hasSharedAssessmentSegment(path string) bool {
	parts := strings.Split(filepath.ToSlash(path), "/")
	for i := 0; i+1 < len(parts); i++ {
		if parts[i] == "shared" && parts[i+1] == "assessments" {
			return true
		}
	}
	return false
}

func kindForPath(path string) (string, error) {
	if hasSharedAssessmentSegment(path) {
		return "assessment", nil
	}
	name := strings.ToLower(strings.TrimSuffix(filepath.Base(path), filepath.Ext(path)))
	switch {
	case strings.HasPrefix(name, "assessment-"):
		return "assessment", nil
	case strings.HasPrefix(name, "manual-assessment-"):
		return "assessment", nil
	case strings.HasPrefix(name, "applicability-assessment-"):
		// Applicability Assessment documents are assessments whose stable
		// filename shares the applicability prefix with catalog documents.
		return "assessment", nil
	case strings.HasPrefix(name, "rule-"):
		return "rule", nil
	case strings.HasPrefix(name, "benchmark-"):
		return "benchmark", nil
	case strings.HasPrefix(name, "applicability-"):
		return "applicability", nil
	default:
		return "", fmt.Errorf("cannot infer native schema kind from %s", path)
	}
}

func normalizeJobs(jobs []job, validator *nativevalidate.NativeValidator, workers int, staging string) []fileResult {
	if workers > len(jobs) {
		workers = len(jobs)
	}
	results := make([]fileResult, len(jobs))
	indices := make(chan int)
	var group sync.WaitGroup
	for i := 0; i < workers; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for index := range indices {
				results[index] = normalizeOne(jobs[index], validator, staging)
			}
		}()
	}
	for i := range jobs {
		indices <- i
	}
	close(indices)
	group.Wait()
	return results
}

func normalizeOne(item job, validator *nativevalidate.NativeValidator, staging string) fileResult {
	result := fileResult{job: item, emitted: true}
	raw, err := os.ReadFile(item.path)
	if err != nil {
		result.err = err
		return result
	}
	result.inputBytes = len(raw)
	result.inputHash = hashBytes(raw)
	document, err := parseNativeDocument(raw, item.path)
	if err != nil {
		result.err = err
		return result
	}
	if err := validator.ValidateKind(item.kind, document); err != nil {
		result.err = fmt.Errorf("schema validation: %w", err)
		return result
	}
	canonical, err := marshalNativeDocument(document, item.path)
	if err != nil {
		result.err = err
		return result
	}
	result.outputBytes = len(canonical)
	result.outputHash = hashBytes(canonical)
	result.changed = string(raw) != string(canonical)
	if staging != "" {
		target := filepath.Join(staging, filepath.FromSlash(item.rel))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			result.err = err
			return result
		}
		if err := os.WriteFile(target, canonical, 0o644); err != nil {
			result.err = err
			return result
		}
	}
	return result
}

func parseNativeDocument(raw []byte, path string) (map[string]any, error) {
	var value any
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".json" {
		if err := decodeJSONNumbers(raw, &value); err != nil {
			return nil, fmt.Errorf("parse JSON: %w", err)
		}
	} else {
		var yamlValue any
		if err := yaml.Unmarshal(raw, &yamlValue); err != nil {
			return nil, fmt.Errorf("parse YAML: %w", err)
		}
		var err error
		value, err = normalizeYAMLValue(yamlValue)
		if err != nil {
			return nil, fmt.Errorf("normalize YAML data model: %w", err)
		}
	}
	jsonData, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("convert native document to JSON data model: %w", err)
	}
	var document map[string]any
	var decoded any
	if err := decodeJSONNumbers(jsonData, &decoded); err != nil {
		return nil, fmt.Errorf("native document data model: %w", err)
	}
	var ok bool
	if document, ok = decoded.(map[string]any); !ok {
		return nil, fmt.Errorf("native document must be a mapping")
	}
	return document, nil
}

func marshalNativeDocument(document map[string]any, path string) ([]byte, error) {
	if strings.ToLower(filepath.Ext(path)) == ".json" {
		data, err := json.MarshalIndent(document, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("canonical JSON: %w", err)
		}
		return append(data, '\n'), nil
	}
	jsonData, err := json.Marshal(document)
	if err != nil {
		return nil, fmt.Errorf("canonical YAML JSON model: %w", err)
	}
	var jsonValue any
	// Keep JSON numbers as json.Number while moving through the YAML model.
	// json.Unmarshal defaults to float64 and can round values above 2^53.
	if err := decodeJSONNumbers(jsonData, &jsonValue); err != nil {
		return nil, fmt.Errorf("canonical YAML data model: %w", err)
	}
	data, err := yaml.Marshal(yamlModelValue(jsonValue))
	if err != nil {
		return nil, fmt.Errorf("canonical YAML: %w", err)
	}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		data = append(data, '\n')
	}
	return data, nil
}

// yamlModelValue converts lossless JSON numbers to YAML's native integer
// types before emission. yaml.v3 otherwise treats json.Number as a string,
// while float64 would round values above 2^53. Integer lexical values remain
// integer nodes in the YAML output and retain uint64 boundaries.
func yamlModelValue(value any) any {
	switch typed := value.(type) {
	case json.Number:
		raw := typed.String()
		if !strings.ContainsAny(raw, ".eE") {
			if signed, err := strconv.ParseInt(raw, 10, 64); err == nil {
				return signed
			}
			if unsigned, err := strconv.ParseUint(raw, 10, 64); err == nil {
				return unsigned
			}
		}
		if decimal, err := strconv.ParseFloat(raw, 64); err == nil {
			return decimal
		}
		return raw
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, child := range typed {
			out[key] = yamlModelValue(child)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, child := range typed {
			out[i] = yamlModelValue(child)
		}
		return out
	default:
		return value
	}
}

// decodeJSONNumbers uses json.Number so integers above 2^53 are not first
// represented as float64. It also rejects duplicate object keys instead of
// silently accepting the last value, which would make normalization a repair.
func decodeJSONNumbers(raw []byte, target *any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	value, err := decodeJSONValue(decoder)
	if err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		if err == nil {
			return fmt.Errorf("multiple JSON values")
		}
		return err
	}
	*target = value
	return nil
}

func decodeJSONValue(decoder *json.Decoder) (any, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	switch delimiter := token.(type) {
	case json.Delim:
		switch delimiter {
		case '{':
			object := map[string]any{}
			seen := map[string]struct{}{}
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return nil, err
				}
				key, ok := keyToken.(string)
				if !ok {
					return nil, fmt.Errorf("JSON object key has type %T", keyToken)
				}
				if _, exists := seen[key]; exists {
					return nil, fmt.Errorf("duplicate JSON object key %q", key)
				}
				seen[key] = struct{}{}
				value, err := decodeJSONValue(decoder)
				if err != nil {
					return nil, err
				}
				object[key] = value
			}
			closing, err := decoder.Token()
			if err != nil || closing != json.Delim('}') {
				if err != nil {
					return nil, err
				}
				return nil, fmt.Errorf("JSON object did not close")
			}
			return object, nil
		case '[':
			array := []any{}
			for decoder.More() {
				value, err := decodeJSONValue(decoder)
				if err != nil {
					return nil, err
				}
				array = append(array, value)
			}
			closing, err := decoder.Token()
			if err != nil || closing != json.Delim(']') {
				if err != nil {
					return nil, err
				}
				return nil, fmt.Errorf("JSON array did not close")
			}
			return array, nil
		default:
			return nil, fmt.Errorf("unexpected JSON delimiter %q", delimiter)
		}
	default:
		return token, nil
	}
}

func normalizeYAMLValue(value any) (any, error) {
	switch typed := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, item := range typed {
			normalized, err := normalizeYAMLValue(item)
			if err != nil {
				return nil, err
			}
			out[key] = normalized
		}
		return out, nil
	case map[any]any:
		out := make(map[string]any, len(typed))
		for key, item := range typed {
			stringKey, ok := key.(string)
			if !ok {
				return nil, fmt.Errorf("mapping key %v has non-string type %T", key, key)
			}
			normalized, err := normalizeYAMLValue(item)
			if err != nil {
				return nil, err
			}
			out[stringKey] = normalized
		}
		return out, nil
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			normalized, err := normalizeYAMLValue(item)
			if err != nil {
				return nil, err
			}
			out[i] = normalized
		}
		return out, nil
	default:
		// Do not coerce YAML integers to float64. yaml.v3 already preserves
		// signed/unsigned integer values in native integer types; retaining
		// them avoids the same precision loss as JSON UseNumber.
		return value, nil
	}
}

func validateReferenceClosure(jobs []job) error {
	packages := map[string][]job{}
	for _, item := range jobs {
		parts := strings.Split(filepath.ToSlash(item.rel), "/")
		key := "single-input"
		for _, part := range parts {
			if strings.HasPrefix(part, "package-") {
				key = part
				break
			}
		}
		packages[key] = append(packages[key], item)
	}
	keys := make([]string, 0, len(packages))
	for key := range packages {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if err := validatePackageReferences(packages[key]); err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
	}
	return nil
}

// validatePackageReferences checks only references whose targets are defined by
// the native document graph. It deliberately does not infer executable
// equivalence or rewrite a missing target. JSON Schema cannot establish these
// package-level closures, so a missing target is a normalization failure.
func validatePackageReferences(jobs []job) error {
	catalogs := map[string]bool{}
	conditions := map[string]bool{}
	assessments := map[string]bool{}
	documents := make([]map[string]any, 0, len(jobs))
	for _, item := range jobs {
		raw, err := os.ReadFile(item.path)
		if err != nil {
			return fmt.Errorf("read %s: %w", item.rel, err)
		}
		document, err := parseNativeDocument(raw, item.path)
		if err != nil {
			return fmt.Errorf("parse %s: %w", item.rel, err)
		}
		documents = append(documents, document)
		if root, ok := document["assessment"].(map[string]any); ok {
			if id, ok := root["id"].(string); ok && id != "" {
				assessments[id] = true
			}
		}
		if root, ok := document["applicability"].(map[string]any); ok {
			if id, ok := root["id"].(string); ok && id != "" {
				catalogs[id] = true
			}
			if rawConditions, ok := root["conditions"].(map[string]any); ok {
				for id := range rawConditions {
					conditions[id] = true
				}
			}
		}
	}
	for _, document := range documents {
		if root, ok := document["benchmark"].(map[string]any); ok {
			if id, ok := root["applicability_catalog"].(string); ok && id != "" && !catalogs[id] {
				return fmt.Errorf("Benchmark references missing applicability catalog %q", id)
			}
		}
		if err := walkReferenceGraph(document, "", catalogs, conditions, assessments); err != nil {
			return err
		}
	}
	return nil
}

func walkReferenceGraph(value any, path string, catalogs, conditions, assessments map[string]bool) error {
	switch typed := value.(type) {
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			child := typed[key]
			if key == "condition" {
				if id, ok := child.(string); ok && id != "" && !conditions[id] {
					return fmt.Errorf("missing applicability condition %q at %s", id, path)
				}
			}
			if key == "assessment" {
				if id, ok := child.(string); ok && id != "" && !assessments[id] {
					return fmt.Errorf("missing Assessment reference %q at %s", id, path)
				}
			}
			if err := walkReferenceGraph(child, path+"/"+key, catalogs, conditions, assessments); err != nil {
				return err
			}
		}
	case []any:
		for i, child := range typed {
			if err := walkReferenceGraph(child, fmt.Sprintf("%s/%d", path, i), catalogs, conditions, assessments); err != nil {
				return err
			}
		}
	}
	return nil
}

func makeReport(root, output string, prof profile.Loaded, workers int, write bool, graphValidated bool, results []fileResult, transformations transformReport, errorsOut []string, duration time.Duration) report {
	value := report{Format: "scap-ng-tools/schema-first-go-normalizer/2", Status: "checked", Mode: "check", InputRoot: root, Profile: prof.Identity, Workers: workers, Documents: len(results), GraphValidated: graphValidated, Errors: errorsOut, DurationMS: duration.Milliseconds(), SimplifiedDocuments: transformations.simplifiedDocuments, AssessmentsDeduplicated: transformations.assessmentsDeduplicated, ReferencesRewritten: transformations.referencesRewritten, RemovedFiles: sortedKeys(transformations.removed), RewrittenFiles: sortedKeys(transformations.rewritten), Scope: transformations.scope, SharedAssessments: transformations.sharedAssessments, AuthoringAssessmentFiles: transformations.authoringAssessmentFiles, AuthoringLogicalAssessments: transformations.authoringLogicalAssessments, AuthoringDuplicateAvoided: transformations.authoringDuplicateAvoided, NearDuplicateGroups: transformations.nearDuplicateGroups, ParameterizableGroups: transformations.parameterizableGroups, NearDuplicateReview: transformations.nearDuplicateReview, RuleCandidates: transformations.ruleCandidates, FingerprintCacheHits: transformations.cacheHits, FingerprintCacheMisses: transformations.cacheMisses, SharedFiles: append([]string(nil), transformations.sharedPaths...), AuthoringClosure: transformations.authoringClosureValidated}
	if write {
		value.Status, value.Mode, value.OutputRoot = "written", "write", output
	}
	for _, item := range results {
		if item.err != nil {
			continue
		}
		value.Validated++
		if item.emitted {
			value.Emitted++
		}
		if item.changed {
			value.Changed++
		}
		value.InputBytes += int64(item.inputBytes)
		value.OutputBytes += int64(item.outputBytes)
		value.Files = append(value.Files, fileReceipt{Path: item.job.rel, Kind: item.job.kind, InputSHA256: item.inputHash, OutputSHA256: item.outputHash, InputBytes: item.inputBytes, OutputBytes: item.outputBytes, Changed: item.changed})
	}
	return value
}

func hashBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func writeReport(path string, value report) {
	if path == "" {
		return
	}
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		fatal(err)
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
		fatal(err)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
