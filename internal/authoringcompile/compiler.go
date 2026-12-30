package authoringcompile

// Package authoringcompile turns the shared authoring repository produced by
// the repository normalizer into self-contained 0.4.1 distribution bundles.
// It resolves logical Assessment IDs, validates the complete object closure,
// and never performs source-specific or direct/observation evaluation.

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/vanderpol/scap-ng-tools/internal/bundle"
	"github.com/vanderpol/scap-ng-tools/internal/profile"
	nativevalidate "github.com/vanderpol/scap-ng-tools/internal/validate"
	"gopkg.in/yaml.v3"
)

type Options struct {
	Root    string
	Output  string
	Profile profile.Loaded
	Workers int
	// ConverterProvenance is the source-pinned converter/output identity used
	// for qualification. It is copied into each package manifest only after
	// its required identity fields have been validated.
	ConverterProvenance        map[string]any
	RequireConverterProvenance bool
}

type Summary struct {
	Format     string         `json:"format"`
	Bundles    int            `json:"bundles"`
	Objects    int            `json:"objects"`
	Bytes      int64          `json:"bytes"`
	Output     string         `json:"output"`
	Benchmarks []BundleResult `json:"benchmarks"`
}

type BundleResult struct {
	BenchmarkID string `json:"benchmark_id"`
	Path        string `json:"path"`
	Bytes       int64  `json:"bytes"`
	Objects     int    `json:"objects"`
	References  int    `json:"references"`
	SchemaValid bool   `json:"schema_valid"`
}

type nativeFile struct {
	Path string
	Kind string
	ID   string
	Doc  map[string]any
}

type object struct {
	ID   string
	Kind string
	Doc  map[string]any
	Path string
}

type kindValidator interface {
	ValidateKind(string, map[string]any) error
}

func Compile(opts Options) (Summary, error) {
	if opts.Root == "" || opts.Output == "" {
		return Summary{}, fmt.Errorf("authoring root and output are required")
	}
	root, err := filepath.Abs(opts.Root)
	if err != nil {
		return Summary{}, err
	}
	output, err := filepath.Abs(opts.Output)
	if err != nil {
		return Summary{}, err
	}
	if opts.Workers < 1 {
		opts.Workers = 1
	}
	if opts.RequireConverterProvenance && opts.ConverterProvenance == nil {
		return Summary{}, fmt.Errorf("qualification compile requires converter provenance")
	}
	if opts.ConverterProvenance != nil {
		if err := validateConverterProvenance(opts.ConverterProvenance, opts.Profile); err != nil {
			return Summary{}, err
		}
	}
	if _, err := os.Stat(output); err == nil {
		return Summary{}, fmt.Errorf("refusing to overwrite output %s", output)
	} else if !os.IsNotExist(err) {
		return Summary{}, err
	}
	parent := filepath.Dir(output)
	staging, err := os.MkdirTemp(parent, ".scapng-compile-")
	if err != nil {
		return Summary{}, err
	}
	published := false
	defer func() {
		if !published {
			_ = os.RemoveAll(staging)
		}
	}()
	validator, err := nativevalidate.LoadNative(opts.Profile.Root)
	if err != nil {
		return Summary{}, fmt.Errorf("schema validator: %w", err)
	}
	paths, err := filepath.Glob(filepath.Join(root, "*", "native"))
	if err != nil {
		return Summary{}, err
	}
	sort.Strings(paths)
	if len(paths) == 0 {
		return Summary{}, fmt.Errorf("no Benchmark package directories under %s", root)
	}
	type result struct {
		value BundleResult
		err   error
	}
	results := make([]result, len(paths))
	sem := make(chan struct{}, opts.Workers)
	var group sync.WaitGroup
	for i, nativePath := range paths {
		packageDir := filepath.Dir(nativePath)
		group.Add(1)
		go func(index int, dir string) {
			defer group.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			value, members, buildErr := buildBundle(root, dir, validator, opts.Profile, opts.ConverterProvenance)
			if buildErr != nil {
				results[index] = result{err: buildErr}
				return
			}
			path := filepath.Join(staging, value.Path)
			size, writeErr := writeZip(path, members)
			if writeErr != nil {
				results[index] = result{err: writeErr}
				return
			}
			// The compiler is the package-format boundary. Validate the exact
			// archive written to disk before it can be published in the output
			// directory; schema validation alone does not prove RI admission.
			if validateErr := bundle.ValidateArchive(path); validateErr != nil {
				results[index] = result{err: fmt.Errorf("RI package admission preflight %s: %w", value.Path, validateErr)}
				return
			}
			value.Bytes = size
			results[index] = result{value: value}
		}(i, packageDir)
	}
	group.Wait()
	summary := Summary{Format: "scap-ng-tools/authoring-compiler/1", Output: output}
	for _, item := range results {
		if item.err != nil {
			return Summary{}, item.err
		}
		summary.Bundles++
		summary.Objects += item.value.Objects
		summary.Bytes += item.value.Bytes
		summary.Benchmarks = append(summary.Benchmarks, item.value)
	}
	sort.Slice(summary.Benchmarks, func(i, j int) bool { return summary.Benchmarks[i].BenchmarkID < summary.Benchmarks[j].BenchmarkID })
	data, _ := json.MarshalIndent(summary, "", "  ")
	if err := os.WriteFile(filepath.Join(staging, "compile-report.json"), append(data, '\n'), 0o644); err != nil {
		return Summary{}, err
	}
	if err := os.Rename(staging, output); err != nil {
		return Summary{}, fmt.Errorf("publish compiled bundles: %w", err)
	}
	published = true
	return summary, nil
}

func validateManifestShape(value map[string]any) error {
	if value["format"] != "scap-ng-package-manifest" || value["format_version"] != "0.4.1" {
		return fmt.Errorf("invalid 0.4.1 package manifest format")
	}
	for _, key := range []string{"benchmark_id", "entrypoint", "objects", "integrity", "build_provenance", "signature"} {
		if _, ok := value[key]; !ok {
			return fmt.Errorf("package manifest missing %s", key)
		}
	}
	objects, ok := value["objects"].(map[string]any)
	if !ok || len(objects) == 0 {
		return fmt.Errorf("package manifest objects must be non-empty")
	}
	for id, raw := range objects {
		row, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("manifest object %s is not an object", id)
		}
		kind, ok := row["type"].(string)
		if !ok || kind == "" {
			return fmt.Errorf("manifest object %s has no object type", id)
		}
		if err := bundle.ValidateManifestObjectKey(id, kind); err != nil {
			return fmt.Errorf("manifest object %s: %w", id, err)
		}
		path, ok := row["path"].(string)
		if !ok || path == "" || strings.HasPrefix(path, "/") || strings.Contains(path, "\\") || strings.Contains(path, "../") {
			return fmt.Errorf("unsafe manifest path for %s", id)
		}
		digest, ok := row["sha256"].(string)
		if !ok || len(digest) != 64 {
			return fmt.Errorf("invalid manifest digest for %s", id)
		}
		if _, err := hex.DecodeString(digest); err != nil {
			return fmt.Errorf("invalid manifest digest for %s", id)
		}
		if _, ok := row["size"]; !ok {
			return fmt.Errorf("manifest object %s missing size", id)
		}
		if _, ok := row["type"].(string); !ok {
			return fmt.Errorf("manifest object %s missing type", id)
		}
	}
	return nil
}

var idPattern = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func safeMember(value string) string {
	value = idPattern.ReplaceAllString(value, "-")
	value = strings.Trim(value, "-")
	if value == "" {
		value = "object"
	}
	if len(value) > 100 {
		value = value[:100]
	}
	return value
}
func sha(data []byte) string { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }

func parseDocument(path string) (map[string]any, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var value any
	if strings.EqualFold(filepath.Ext(path), ".json") {
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		if err := dec.Decode(&value); err != nil {
			return nil, err
		}
	} else {
		if err := yaml.Unmarshal(data, &value); err != nil {
			return nil, err
		}
		var ok error
		value, ok = normalizeYAML(value)
		if ok != nil {
			return nil, ok
		}
	}
	obj, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s: document must be an object", path)
	}
	return obj, nil
}
func normalizeYAML(value any) (any, error) {
	switch v := value.(type) {
	case map[string]any:
		o := map[string]any{}
		for k, x := range v {
			n, e := normalizeYAML(x)
			if e != nil {
				return nil, e
			}
			o[k] = n
		}
		return o, nil
	case map[any]any:
		o := map[string]any{}
		for k, x := range v {
			ks, ok := k.(string)
			if !ok {
				return nil, fmt.Errorf("non-string YAML key %v", k)
			}
			n, e := normalizeYAML(x)
			if e != nil {
				return nil, e
			}
			o[ks] = n
		}
		return o, nil
	case []any:
		o := make([]any, len(v))
		for i, x := range v {
			n, e := normalizeYAML(x)
			if e != nil {
				return nil, e
			}
			o[i] = n
		}
		return o, nil
	default:
		return v, nil
	}
}
func rootKind(doc map[string]any) (string, string, error) {
	for _, k := range []string{"benchmark", "rule", "assessment", "applicability"} {
		if root, ok := doc[k].(map[string]any); ok {
			if id, _ := root["id"].(string); id != "" {
				return k, id, nil
			}
		}
	}
	return "", "", fmt.Errorf("document has no recognized logical root")
}

// buildBundle is kept below Compile to make the admission and package graph
// visible in one reviewable function.
func buildBundle(root, packageDir string, validator kindValidator, prof profile.Loaded, converterProvenance map[string]any) (BundleResult, map[string][]byte, error) {
	files, err := discoverFiles(filepath.Join(packageDir, "native"))
	if err != nil {
		return BundleResult{}, nil, err
	}
	shared, err := discoverFiles(filepath.Join(root, "shared", "assessments"))
	if err != nil {
		return BundleResult{}, nil, err
	}
	all := append(shared, files...)
	index := map[string]nativeFile{}
	assessmentByPath := map[string]nativeFile{}
	for _, f := range all {
		if f.Kind != "assessment" {
			continue
		}
		if err := validator.ValidateKind(f.Kind, f.Doc); err != nil {
			return BundleResult{}, nil, fmt.Errorf("%s: schema validation: %w", f.Path, err)
		}
		assessmentByPath[filepath.Clean(f.Path)] = f
		if prior, ok := index[f.ID]; ok {
			a := prior.Doc["assessment"]
			b := f.Doc["assessment"]
			if !jsonEqual(a, b) {
				return BundleResult{}, nil, fmt.Errorf("conflicting Assessment identity %s: %s and %s", f.ID, prior.Path, f.Path)
			}
			continue
		}
		index[f.ID] = f
	}
	var benchmark nativeFile
	ruleByID := map[string]nativeFile{}
	var app *nativeFile
	for _, f := range files {
		switch f.Kind {
		case "benchmark":
			if benchmark.ID == "" {
				benchmark = f
			} else if !jsonEqual(benchmark.Doc, f.Doc) {
				return BundleResult{}, nil, fmt.Errorf("conflicting Benchmark representations: %s and %s", benchmark.Path, f.Path)
			}
		case "rule":
			if prior, exists := ruleByID[f.ID]; exists {
				if !jsonEqual(prior.Doc, f.Doc) {
					return BundleResult{}, nil, fmt.Errorf("conflicting Rule representations %s: %s and %s", f.ID, prior.Path, f.Path)
				}
			} else {
				ruleByID[f.ID] = f
			}
		case "applicability":
			if app == nil {
				copy := f
				app = &copy
			} else if !jsonEqual(app.Doc, f.Doc) {
				return BundleResult{}, nil, fmt.Errorf("conflicting applicability representations: %s and %s", app.Path, f.Path)
			}
		}
	}
	rules := make([]nativeFile, 0, len(ruleByID))
	for _, f := range ruleByID {
		rules = append(rules, f)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })
	if benchmark.ID == "" {
		return BundleResult{}, nil, fmt.Errorf("%s: missing Benchmark", packageDir)
	}
	if err := validator.ValidateKind("benchmark", benchmark.Doc); err != nil {
		return BundleResult{}, nil, fmt.Errorf("%s: schema validation: %w", benchmark.Path, err)
	}
	for _, f := range rules {
		if err := validator.ValidateKind("rule", f.Doc); err != nil {
			return BundleResult{}, nil, fmt.Errorf("%s: schema validation: %w", f.Path, err)
		}
	}
	if app != nil {
		if err := validator.ValidateKind("applicability", app.Doc); err != nil {
			return BundleResult{}, nil, fmt.Errorf("%s: schema validation: %w", app.Path, err)
		}
	}
	// Resolve authoring-path Assessment references before collecting the
	// package graph. Distribution documents carry logical IDs only; accepting
	// a path here preserves the historical compiler contract without making
	// runtime packages depend on authoring layout.
	if err := resolveAssessmentReferences(benchmark.Doc, filepath.Dir(benchmark.Path), assessmentByPath); err != nil {
		return BundleResult{}, nil, err
	}
	for _, f := range rules {
		if err := resolveAssessmentReferences(f.Doc, filepath.Dir(f.Path), assessmentByPath); err != nil {
			return BundleResult{}, nil, err
		}
	}
	if app != nil {
		if err := resolveAssessmentReferences(app.Doc, filepath.Dir(app.Path), assessmentByPath); err != nil {
			return BundleResult{}, nil, err
		}
	}
	for _, f := range index {
		if err := resolveAssessmentReferences(f.Doc, filepath.Dir(f.Path), assessmentByPath); err != nil {
			return BundleResult{}, nil, err
		}
	}
	objects := map[string]object{}
	members := map[string][]byte{}
	add := func(id, kind, path string, doc map[string]any) error {
		if _, ok := objects[id]; ok {
			return fmt.Errorf("duplicate package object %s", id)
		}
		data, _ := json.MarshalIndent(doc, "", "  ")
		data = append(data, '\n')
		if _, ok := members[path]; ok {
			return fmt.Errorf("duplicate package member %s", path)
		}
		objects[id] = object{ID: id, Kind: kind, Doc: doc, Path: path}
		members[path] = data
		return nil
	}
	benchmarkRoot := benchmark.Doc["benchmark"].(map[string]any)
	if err := resolveBenchmarkReferences(benchmarkRoot, filepath.Dir(benchmark.Path), rules, app); err != nil {
		return BundleResult{}, nil, err
	}
	if err := validator.ValidateKind("benchmark", benchmark.Doc); err != nil {
		return BundleResult{}, nil, fmt.Errorf("%s: schema validation after reference resolution: %w", benchmark.Path, err)
	}
	if err := add(benchmark.ID, "benchmark", "benchmark.json", benchmark.Doc); err != nil {
		return BundleResult{}, nil, err
	}
	for _, f := range rules {
		if err := add(f.ID, "rule", "rules/"+safeMember(f.ID)+".json", f.Doc); err != nil {
			return BundleResult{}, nil, err
		}
	}
	if app != nil {
		if err := add(app.ID, "applicability_catalog", "applicability.json", app.Doc); err != nil {
			return BundleResult{}, nil, err
		}
	}
	references := map[string]bool{}
	collectStringRefs(benchmark.Doc, "assessment", references)
	for _, f := range rules {
		collectStringRefs(f.Doc, "assessment", references)
	}
	if app != nil {
		collectStringRefs(app.Doc, "assessment", references)
	}
	queue := make([]string, 0, len(references))
	for id := range references {
		queue = append(queue, id)
	}
	sort.Strings(queue)
	seen := map[string]bool{}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if seen[id] {
			continue
		}
		seen[id] = true
		f, ok := index[id]
		if !ok {
			return BundleResult{}, nil, fmt.Errorf("unresolved Assessment %s", id)
		}
		envelope := assessmentEnvelope(f.Doc, prof)
		if err := add(id, "assessment", "assessments/"+safeMember(id)+".json", envelope); err != nil {
			return BundleResult{}, nil, err
		}
		deps := map[string]any{}
		if a, ok := f.Doc["assessment"].(map[string]any); ok {
			if d, ok := a["dependencies"].(map[string]any); ok {
				deps = d
			}
		}
		for _, raw := range deps {
			if d, ok := raw.(map[string]any); ok {
				if dep, ok := d["assessment"].(string); ok && !seen[dep] {
					queue = append(queue, dep)
				}
			}
		}
	}
	if err := validatePackageReferences(objects); err != nil {
		return BundleResult{}, nil, err
	}
	manifest, err := makeManifest(benchmarkRoot, objects, prof, root, converterProvenance)
	if err != nil {
		return BundleResult{}, nil, err
	}
	if err := validateManifestShape(manifest); err != nil {
		return BundleResult{}, nil, err
	}
	manifestData := append(mustMarshalIndent(manifest), '\n')
	// RI package admission has a fixed manifest filename. The old prototype
	// used bundle-manifest.json, which made otherwise valid archives
	// undiscoverable to the RI installer.
	members["manifest.json"] = manifestData
	// Benchmark IDs are not guaranteed unique across an authoring repository
	// (for example, two source packages may carry the same authored ID). The
	// package directory is therefore part of the distribution filename; never
	// let a later bundle silently overwrite an earlier one.
	packageLabel := safeMember(filepath.Base(packageDir))
	bundleName := safeMember(benchmark.ID) + "-" + packageLabel + ".scapng"
	out := BundleResult{BenchmarkID: benchmark.ID, Path: bundleName, Objects: len(objects), References: len(seen), SchemaValid: true}
	return out, members, nil
}

func resolveAssessmentReferences(value any, sourceDir string, byPath map[string]nativeFile) error {
	var walk func(any) error
	walk = func(current any) error {
		switch typed := current.(type) {
		case map[string]any:
			for key, child := range typed {
				if key == "assessment" {
					ref, ok := child.(string)
					if !ok || ref == "" {
						continue
					}
					candidate := ref
					if !filepath.IsAbs(candidate) {
						candidate = filepath.Join(sourceDir, filepath.FromSlash(candidate))
					}
					if target, exists := byPath[filepath.Clean(candidate)]; exists {
						typed[key] = target.ID
					}
				}
				if err := walk(child); err != nil {
					return err
				}
			}
		case []any:
			for _, child := range typed {
				if err := walk(child); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(value)
}

func resolveBenchmarkReferences(benchmark map[string]any, packageDir string, rules []nativeFile, catalog *nativeFile) error {
	if raw, ok := benchmark["rules"]; ok {
		refs, ok := raw.([]any)
		if !ok {
			return fmt.Errorf("Benchmark rules must be an array")
		}
		byID := map[string]nativeFile{}
		byPath := map[string]nativeFile{}
		for _, rule := range rules {
			byID[rule.ID] = rule
			byPath[filepath.Clean(rule.Path)] = rule
		}
		for index, rawRef := range refs {
			ref, ok := rawRef.(string)
			if !ok || ref == "" {
				return fmt.Errorf("invalid Rule source reference at benchmark.rules[%d]", index)
			}
			if _, exists := byID[ref]; exists {
				continue
			}
			candidate := ref
			if !filepath.IsAbs(candidate) {
				candidate = filepath.Join(packageDir, filepath.FromSlash(candidate))
			}
			if rule, exists := byPath[filepath.Clean(candidate)]; exists {
				refs[index] = rule.ID
				continue
			}
			return fmt.Errorf("unresolved Rule source reference %q", ref)
		}
		benchmark["rules"] = refs
	}
	if raw, exists := benchmark["applicability_catalog"]; exists && raw != nil {
		ref, ok := raw.(string)
		if !ok || ref == "" {
			return fmt.Errorf("invalid applicability_catalog reference")
		}
		if catalog == nil {
			return fmt.Errorf("unresolved applicability_catalog %q", ref)
		}
		if ref == catalog.ID {
			return nil
		}
		candidate := ref
		if !filepath.IsAbs(candidate) {
			candidate = filepath.Join(packageDir, filepath.FromSlash(candidate))
		}
		if filepath.Clean(candidate) != filepath.Clean(catalog.Path) {
			return fmt.Errorf("applicability_catalog %q does not resolve to catalog identity %q", ref, catalog.ID)
		}
		benchmark["applicability_catalog"] = catalog.ID
	}
	return nil
}

func discoverFiles(root string) ([]nativeFile, error) {
	if _, err := os.Stat(root); os.IsNotExist(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	var paths []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.IsDir() {
			return nil
		}
		if ext := strings.ToLower(filepath.Ext(p)); ext == ".json" || ext == ".yaml" || ext == ".yml" {
			paths = append(paths, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)
	out := []nativeFile{}
	for _, p := range paths {
		doc, e := parseDocument(p)
		if e != nil {
			return nil, e
		}
		kind, id, e := rootKind(doc)
		if e != nil {
			return nil, e
		}
		out = append(out, nativeFile{Path: p, Kind: kind, ID: id, Doc: doc})
	}
	return out, nil
}
func collectStringRefs(value any, key string, out map[string]bool) {
	switch v := value.(type) {
	case map[string]any:
		for k, x := range v {
			if k == key {
				if id, ok := x.(string); ok && id != "" {
					out[id] = true
				}
			}
			collectStringRefs(x, key, out)
		}
	case []any:
		for _, x := range v {
			collectStringRefs(x, key, out)
		}
	}
}
func jsonEqual(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}
func validatePackageReferences(objects map[string]object) error {
	for _, obj := range objects {
		if obj.Kind != "rule" && obj.Kind != "applicability_catalog" {
			continue
		}
		refs := map[string]bool{}
		collectStringRefs(obj.Doc, "assessment", refs)
		for id := range refs {
			target, ok := objects[id]
			if !ok || target.Kind != "assessment" {
				return fmt.Errorf("%s references missing Assessment %s", obj.ID, id)
			}
		}
	}
	return nil
}
func assessmentEnvelope(document map[string]any, prof profile.Loaded) map[string]any {
	return map[string]any{
		"schema_family_sha256": prof.Identity.AssessmentExecutionFamilySHA,
		"assessment_document":  document,
		"bindings":             map[string]any{},
	}
}

func validateConverterProvenance(value map[string]any, prof profile.Loaded) error {
	if value["format"] != "scap-ng-converter-provenance" || value["format_version"] != "1" {
		return fmt.Errorf("converter provenance format mismatch")
	}
	if id, ok := value["provenance_id"].(string); !ok || len(id) != 64 {
		return fmt.Errorf("converter provenance identity is missing")
	}
	converter, ok := value["converter"].(map[string]any)
	if !ok || converter["tree_state"] != "clean" {
		return fmt.Errorf("converter provenance lacks a clean converter identity")
	}
	if commit, ok := converter["commit"].(string); !ok || len(commit) != 40 {
		return fmt.Errorf("converter provenance commit is missing")
	}
	for _, key := range []string{"tree_digest", "status_sha256"} {
		if digest, ok := converter[key].(string); !ok || len(digest) != 64 {
			return fmt.Errorf("converter provenance %s is missing", key)
		}
	}
	executable, ok := converter["executable"].(map[string]any)
	if !ok || !validProvenanceDigest(executable["sha256"]) {
		return fmt.Errorf("converter provenance executable identity is missing")
	}
	run, ok := converter["run_receipt"].(map[string]any)
	if !ok || !validProvenanceDigest(run["sha256"]) {
		return fmt.Errorf("converter provenance run receipt identity is missing")
	}
	output, ok := value["output"].(map[string]any)
	if !ok || !validProvenanceDigest(output["tree_sha256"]) {
		return fmt.Errorf("converter provenance output identity is missing")
	}
	schema, ok := value["schema"].(map[string]any)
	if !ok || schema["commit"] != prof.Identity.CanonicalCommit || schema["assessment_execution_family_sha256"] != prof.Identity.AssessmentExecutionFamilySHA || schema["flat_schema_family_sha256"] != prof.Identity.FlatSchemaFamilySHA {
		return fmt.Errorf("converter provenance schema identity does not match compiler profile")
	}
	return nil
}

func validProvenanceDigest(value any) bool {
	text, ok := value.(string)
	if !ok || len(text) != 64 {
		return false
	}
	_, err := hex.DecodeString(text)
	return err == nil
}

func makeManifest(benchmark map[string]any, objects map[string]object, prof profile.Loaded, _ string, converterProvenance map[string]any) (map[string]any, error) {
	rows := map[string]any{}
	ids := make([]string, 0, len(objects))
	for id := range objects {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		o := objects[id]
		key, err := bundle.ManifestObjectKey(o.Kind, id)
		if err != nil {
			return nil, err
		}
		if _, exists := rows[key]; exists {
			return nil, fmt.Errorf("duplicate manifest object key %q", key)
		}
		data := append(mustMarshalIndent(o.Doc), '\n')
		rows[key] = map[string]any{"type": o.Kind, "version": objectVersion(o.Doc, o.Kind), "path": o.Path, "sha256": sha(data), "size": len(data)}
	}
	provenance := map[string]any{"compiler": "scap-ng-tools/scapng-compile", "schema_version": prof.Identity.SchemaVersion, "canonical_commit": prof.Identity.CanonicalCommit, "schema_family_sha256": prof.Identity.AssessmentExecutionFamilySHA, "schema_family_scope": "assessment_ref_closure", "flat_schema_family_sha256": prof.Identity.FlatSchemaFamilySHA, "assessment_execution_family_sha256": prof.Identity.AssessmentExecutionFamilySHA, "assessment_execution_closure_sha256": prof.Identity.AssessmentExecutionClosureSHA, "compatibility_profile_sha256": prof.Identity.CompatibilityProfileSHA256, "authoring_root": "authoring-repository", "package_format": "scap-ng-package-manifest/0.4.1"}
	if assembly := applicabilityAssemblyProvenance(objects, prof); assembly != nil {
		provenance["applicability_assembly"] = assembly
	}
	if converterProvenance != nil {
		provenance["converter_provenance"] = converterProvenance
	}
	return map[string]any{"format": "scap-ng-package-manifest", "format_version": "0.4.1", "benchmark_id": benchmark["id"], "benchmark_version": benchmark["version"], "entrypoint": "benchmark.json", "objects": rows, "integrity": map[string]any{"algorithm": "sha-256", "unexpected_members": "reject"}, "build_provenance": provenance, "signature": map[string]any{"format": nil, "path": nil, "certificate_path": nil, "trust": nil}}, nil
}

func applicabilityAssemblyProvenance(objects map[string]object, prof profile.Loaded) map[string]any {
	var catalog map[string]any
	for _, obj := range objects {
		if obj.Kind != "applicability" && obj.Kind != "applicability_catalog" {
			continue
		}
		if raw, ok := obj.Doc["applicability"].(map[string]any); ok {
			catalog = raw
			break
		}
	}
	if catalog == nil {
		return nil
	}
	conditions, _ := catalog["conditions"].(map[string]any)
	keys := make([]string, 0, len(conditions))
	for key := range conditions {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	maps := make([]map[string]any, 0, len(keys))
	for _, key := range keys {
		condition, _ := conditions[key].(map[string]any)
		row := map[string]any{"condition": key}
		if assessment, ok := condition["assessment"].(string); ok && assessment != "" {
			row["assessment"] = assessment
		}
		if source, ok := condition["source"].(map[string]any); ok {
			if digest, ok := source["sha256"].(string); ok && digest != "" {
				row["source_sha256"] = digest
			}
			if expr, ok := source["expression_sha256"].(string); ok && expr != "" {
				row["source_expression_sha256"] = expr
			}
			if href, ok := source["href"].(string); ok && href != "" {
				row["source_href"] = href
			}
			if id, ok := source["id"].(string); ok && id != "" {
				row["source_id"] = id
			}
		}
		maps = append(maps, row)
	}
	return map[string]any{"tool": "scap-ng-tools/scapng-compile", "schema_family_sha256": prof.Identity.AssessmentExecutionFamilySHA, "condition_maps": maps}
}
func objectVersion(doc map[string]any, kind string) any {
	if kind == "assessment" {
		if envelope, ok := doc["assessment_document"].(map[string]any); ok {
			doc = envelope
		}
	}
	if r, ok := doc[kind].(map[string]any); ok {
		return r["version"]
	}
	if kind == "applicability_catalog" {
		if r, ok := doc["applicability"].(map[string]any); ok {
			return r["version"]
		}
	}
	return nil
}
func mustMarshalIndent(value any) []byte { b, _ := json.MarshalIndent(value, "", "  "); return b }
func writeZip(path string, members map[string][]byte) (int64, error) {
	if path == "" {
		return 0, nil
	}
	f, e := os.Create(path)
	if e != nil {
		return 0, e
	}
	z := zip.NewWriter(f)
	names := make([]string, 0, len(members))
	for n := range members {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		h := &zip.FileHeader{Name: n, Method: zip.Store}
		h.SetModTime(zeroTime())
		h.SetMode(0o644)
		w, e := z.CreateHeader(h)
		if e != nil {
			return 0, e
		}
		if _, e = w.Write(members[n]); e != nil {
			return 0, e
		}
	}
	if e = z.Close(); e != nil {
		return 0, e
	}
	if e = f.Close(); e != nil {
		return 0, e
	}
	st, _ := os.Stat(path)
	return st.Size(), nil
}
func zeroTime() time.Time { return time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC) }
