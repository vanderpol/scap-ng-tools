package bundle

// This file validates the frozen 0.4.1 distribution package contract consumed
// by scap-ng-ri. It intentionally does not evaluate Assessments or validate
// native schemas (the RI remains authoritative for those operations).

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
)

const (
	maxPackageFiles  = 10000
	maxPackageBytes  = int64(256 << 20)
	maxPackageMember = int64(32 << 20)
)

// ManifestObjectKey returns the frozen RI manifest-map key for a logical
// object. References inside native documents remain raw logical IDs; the type
// prefix exists only in the manifest index so the RI can resolve object kind
// without opening every member first.
func ManifestObjectKey(kind, id string) (string, error) {
	if id == "" {
		return "", fmt.Errorf("manifest %s object has empty identity", kind)
	}
	switch kind {
	case "benchmark":
		return "benchmark", nil
	case "rule", "assessment", "applicability_catalog":
		return kind + ":" + id, nil
	default:
		return "", fmt.Errorf("unsupported manifest object type %q", kind)
	}
}

// ValidateManifestObjectKey verifies the type-aware key required by the RI
// package contract. It deliberately validates the key against the declared
// row type rather than trusting a mutable key alone.
func ValidateManifestObjectKey(key, kind string) error {
	switch kind {
	case "benchmark":
		if key != "benchmark" {
			return fmt.Errorf("manifest object key %q is not typed for benchmark (want %q)", key, "benchmark")
		}
	case "rule", "assessment", "applicability_catalog":
		prefix := kind + ":"
		if !strings.HasPrefix(key, prefix) || len(key) == len(prefix) {
			return fmt.Errorf("manifest object key %q is not typed for %s (want %s<id>)", key, kind, prefix)
		}
	default:
		return fmt.Errorf("unsupported manifest object type %q", kind)
	}
	return nil
}

type riManifest struct {
	Format           string                      `json:"format"`
	FormatVersion    string                      `json:"format_version"`
	BenchmarkID      string                      `json:"benchmark_id"`
	BenchmarkVersion json.RawMessage             `json:"benchmark_version"`
	Entrypoint       string                      `json:"entrypoint"`
	Objects          map[string]riManifestObject `json:"objects"`
	Integrity        struct {
		Algorithm         string `json:"algorithm"`
		UnexpectedMembers string `json:"unexpected_members"`
	} `json:"integrity"`
	BuildProvenance map[string]any `json:"build_provenance"`
	Signature       struct {
		Format          *string `json:"format"`
		Path            *string `json:"path"`
		CertificatePath *string `json:"certificate_path"`
		Trust           *string `json:"trust"`
	} `json:"signature"`
}

type riManifestObject struct {
	Type    string          `json:"type"`
	Version json.RawMessage `json:"version"`
	Path    string          `json:"path"`
	SHA256  string          `json:"sha256"`
	Size    int64           `json:"size"`
}

// ValidateArchive validates an exact .scapng archive, including ZIP member
// safety, manifest integrity and the complete Benchmark/Rule/Assessment
// reference closure. It is safe to run before signing or RI installation.
func ValidateArchive(filename string) error {
	z, err := zip.OpenReader(filename)
	if err != nil {
		return fmt.Errorf("open archive: %w", err)
	}
	defer z.Close()
	if len(z.File) == 0 || len(z.File) > maxPackageFiles {
		return fmt.Errorf("invalid archive file count %d", len(z.File))
	}
	root, err := os.MkdirTemp("", "scapng-package-validate-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(root)
	seen := map[string]bool{}
	var total int64
	for _, member := range z.File {
		name, err := strictMember(member.Name)
		if err != nil {
			return fmt.Errorf("archive member %q: %w", member.Name, err)
		}
		if seen[name] {
			return fmt.Errorf("duplicate archive member %q", name)
		}
		seen[name] = true
		if member.FileInfo().Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink archive member %q", name)
		}
		if member.FileInfo().IsDir() {
			return fmt.Errorf("directory archive member %q", name)
		}
		if member.UncompressedSize64 > uint64(maxPackageMember) {
			return fmt.Errorf("archive member %q exceeds size limit", name)
		}
		if int64(member.UncompressedSize64) > maxPackageBytes-total {
			return errors.New("archive exceeds total uncompressed size limit")
		}
		reader, err := member.Open()
		if err != nil {
			return err
		}
		data, err := io.ReadAll(io.LimitReader(reader, maxPackageMember+1))
		closeErr := reader.Close()
		if err != nil {
			return fmt.Errorf("read archive member %q: %w", name, err)
		}
		if closeErr != nil {
			return closeErr
		}
		if int64(len(data)) > maxPackageMember {
			return fmt.Errorf("archive member %q exceeds size limit", name)
		}
		total += int64(len(data))
		dst := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(dst, data, 0o600); err != nil {
			return err
		}
	}
	return ValidateDirectory(root)
}

// ValidateDirectory validates an extracted RI package. The directory must be
// self-contained; unmanifested files and authoring-layout references fail.
func ValidateDirectory(root string) error {
	root, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	manifestPath := filepath.Join(root, "manifest.json")
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return fmt.Errorf("manifest.json: %w", err)
	}
	var value any
	if err := decodeJSON(raw, &value); err != nil {
		return fmt.Errorf("manifest JSON: %w", err)
	}
	if err := validateManifestValue(value); err != nil {
		return fmt.Errorf("manifest: %w", err)
	}
	var manifest riManifest
	if err := decodeJSON(raw, &manifest); err != nil {
		return err
	}
	if manifest.Format != "scap-ng-package-manifest" || manifest.FormatVersion != "0.4.1" {
		return errors.New("unsupported package manifest format")
	}
	if manifest.Integrity.Algorithm != "sha-256" || manifest.Integrity.UnexpectedMembers != "reject" {
		return errors.New("package integrity policy must be sha-256/reject")
	}
	entry, err := strictMember(manifest.Entrypoint)
	if err != nil {
		return fmt.Errorf("entrypoint: %w", err)
	}
	if entry == "manifest.json" {
		return errors.New("manifest cannot be entrypoint")
	}
	declared := map[string]riManifestObject{}
	paths := map[string]string{"manifest.json": "manifest"}
	for key, obj := range manifest.Objects {
		member, err := strictMember(obj.Path)
		if err != nil {
			return fmt.Errorf("object %q path: %w", key, err)
		}
		if member == "manifest.json" || member == "bundle-manifest.json" {
			return fmt.Errorf("object %q uses reserved member %q", key, member)
		}
		if prior, ok := paths[member]; ok {
			return fmt.Errorf("duplicate package member %q (%s and %s)", member, prior, key)
		}
		paths[member] = key
		if !validSHA256(obj.SHA256) || obj.Size < 0 {
			return fmt.Errorf("object %q has invalid integrity metadata", key)
		}
		data, err := readMember(root, member)
		if err != nil {
			return fmt.Errorf("object %q: %w", key, err)
		}
		if int64(len(data)) != obj.Size || digest(data) != strings.ToLower(obj.SHA256) {
			return fmt.Errorf("object integrity mismatch %q", key)
		}
		declared[member] = obj
	}
	if _, ok := declared[entry]; !ok {
		return errors.New("manifest entrypoint is not a declared object")
	}
	// Signature members are intentionally outside the object hash map: the
	// detached signature covers the package and is verified by the RI trust
	// boundary, while its certificate/signature files remain package members.
	for _, signaturePath := range []*string{manifest.Signature.Path, manifest.Signature.CertificatePath} {
		if signaturePath == nil || *signaturePath == "" {
			continue
		}
		member, err := strictMember(*signaturePath)
		if err != nil {
			return fmt.Errorf("signature member: %w", err)
		}
		if _, exists := paths[member]; exists {
			return fmt.Errorf("signature member collides with package member %q", member)
		}
		paths[member] = "signature"
		if _, err := readMember(root, member); err != nil {
			return fmt.Errorf("signature member %q: %w", member, err)
		}
	}
	if declared[entry].Type != "benchmark" {
		return errors.New("manifest entrypoint must be a Benchmark object")
	}
	if err := rejectUnmanifested(root, paths); err != nil {
		return err
	}
	benchmarkRaw, err := readMember(root, entry)
	if err != nil {
		return err
	}
	benchmark, err := objectRoot(benchmarkRaw, "benchmark")
	if err != nil {
		return fmt.Errorf("benchmark: %w", err)
	}
	if id, _ := benchmark["id"].(string); id == "" || id != manifest.BenchmarkID {
		return errors.New("Benchmark identity mismatch")
	}
	benchmarkVersion, _ := json.Marshal(benchmark["version"])
	if !equalJSON(benchmarkVersion, manifest.BenchmarkVersion) {
		return errors.New("Benchmark version mismatch")
	}
	if version, _ := benchmark["ng_schema_version"].(string); version != "0.4.1" {
		return fmt.Errorf("Benchmark schema version %q is not 0.4.1", version)
	}
	assessmentIDs := map[string]bool{}
	ruleIDs := map[string]bool{}
	for member, obj := range declared {
		data, _ := readMember(root, member)
		switch obj.Type {
		case "benchmark":
			if member != entry {
				return fmt.Errorf("extra Benchmark object %q", member)
			}
		case "rule":
			doc, err := objectRoot(data, "rule")
			if err != nil {
				return fmt.Errorf("Rule %s: %w", member, err)
			}
			id, _ := doc["id"].(string)
			if id == "" || ruleIDs[id] {
				return fmt.Errorf("duplicate/empty Rule identity %q", id)
			}
			ruleIDs[id] = true
		case "assessment":
			env, doc, err := assessmentEnvelope(data)
			if err != nil {
				return fmt.Errorf("Assessment %s: %w", member, err)
			}
			id, _ := doc["id"].(string)
			if id == "" || assessmentIDs[id] {
				return fmt.Errorf("duplicate/empty Assessment identity %q", id)
			}
			assessmentIDs[id] = true
			if p := manifest.BuildProvenance["assessment_execution_family_sha256"]; p != nil && env != "" && env != p {
				return fmt.Errorf("Assessment %s uses schema digest different from package execution digest", member)
			}
		case "applicability_catalog":
			if _, err := objectRoot(data, "applicability"); err != nil {
				return fmt.Errorf("applicability %s: %w", member, err)
			}
		default:
			return fmt.Errorf("object %s has unsupported type %q", member, obj.Type)
		}
	}
	if err := validateReferences(benchmark, declared, root, ruleIDs, assessmentIDs); err != nil {
		return err
	}
	return nil
}

func validateManifestValue(value any) error {
	m, ok := value.(map[string]any)
	if !ok {
		return errors.New("must be an object")
	}
	for _, key := range []string{"format", "format_version", "benchmark_id", "benchmark_version", "entrypoint", "objects", "integrity", "build_provenance", "signature"} {
		if _, ok := m[key]; !ok {
			return fmt.Errorf("missing %q", key)
		}
	}
	if m["format"] != "scap-ng-package-manifest" || m["format_version"] != "0.4.1" {
		return errors.New("format mismatch")
	}
	if _, ok := m["benchmark_id"].(string); !ok {
		return errors.New("benchmark_id must be string")
	}
	objects, ok := m["objects"].(map[string]any)
	if !ok || len(objects) == 0 {
		return errors.New("objects must be nonempty")
	}
	for key, raw := range objects {
		row, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("object %q is not an object", key)
		}
		for _, field := range []string{"type", "version", "path", "sha256", "size"} {
			if _, ok := row[field]; !ok {
				return fmt.Errorf("object %q missing %q", key, field)
			}
		}
		kind, ok := row["type"].(string)
		if !ok || kind == "" {
			return fmt.Errorf("object %q type must be a non-empty string", key)
		}
		if err := ValidateManifestObjectKey(key, kind); err != nil {
			return fmt.Errorf("object %q: %w", key, err)
		}
	}
	if _, ok := m["build_provenance"].(map[string]any); !ok {
		return errors.New("build_provenance must be object")
	}
	if _, ok := m["signature"].(map[string]any); !ok {
		return errors.New("signature must be object")
	}
	return nil
}

func validateReferences(benchmark map[string]any, declared map[string]riManifestObject, root string, ruleIDs, assessmentIDs map[string]bool) error {
	for _, id := range stringArray(benchmark["rules"]) {
		if !ruleIDs[id] {
			return fmt.Errorf("Benchmark references missing Rule %q", id)
		}
	}
	for member, obj := range declared {
		if obj.Type != "rule" {
			continue
		}
		data, _ := readMember(root, member)
		doc, _ := objectRoot(data, "rule")
		choices, _ := doc["assessment_choices"].(map[string]any)
		def, _ := doc["default_assessment_choice"].(string)
		if def == "" {
			return fmt.Errorf("Rule %q has no default Assessment choice", doc["id"])
		}
		choice, _ := choices[def].(map[string]any)
		aid, _ := choice["assessment"].(string)
		if aid == "" || !assessmentIDs[aid] {
			return fmt.Errorf("Rule %q references missing Assessment %q", doc["id"], aid)
		}
		refs := map[string]bool{}
		collectRefs(doc, refs)
		for id := range refs {
			if !assessmentIDs[id] {
				return fmt.Errorf("Rule %q references missing Assessment %q", doc["id"], id)
			}
		}
	}
	for member, obj := range declared {
		if obj.Type != "applicability_catalog" {
			continue
		}
		data, _ := readMember(root, member)
		doc, _ := objectRoot(data, "applicability")
		refs := map[string]bool{}
		collectRefs(doc, refs)
		for id := range refs {
			if !assessmentIDs[id] {
				return fmt.Errorf("applicability %q references missing Assessment %q", member, id)
			}
		}
	}
	// Validate dependency closure after all Assessment identities are known.
	for member, obj := range declared {
		if obj.Type != "assessment" {
			continue
		}
		data, _ := readMember(root, member)
		_, doc, _ := assessmentEnvelope(data)
		deps, _ := doc["dependencies"].(map[string]any)
		for _, raw := range deps {
			d, _ := raw.(map[string]any)
			id, _ := d["assessment"].(string)
			if id == "" || !assessmentIDs[id] {
				return fmt.Errorf("Assessment %q references missing dependency %q", member, id)
			}
		}
	}
	return nil
}

func assessmentEnvelope(data []byte) (string, map[string]any, error) {
	var env map[string]any
	if err := decodeJSON(data, &env); err != nil {
		return "", nil, err
	}
	digest, _ := env["schema_family_sha256"].(string)
	if !validSHA256(digest) {
		return "", nil, errors.New("missing/invalid schema_family_sha256")
	}
	doc, ok := env["assessment_document"].(map[string]any)
	if !ok {
		return "", nil, errors.New("missing assessment_document")
	}
	a, ok := doc["assessment"].(map[string]any)
	if !ok {
		return "", nil, errors.New("assessment_document missing assessment")
	}
	if _, ok := env["bindings"].(map[string]any); !ok {
		return "", nil, errors.New("bindings must be an object")
	}
	return digest, a, nil
}
func objectRoot(data []byte, kind string) (map[string]any, error) {
	var value map[string]any
	if err := decodeJSON(data, &value); err != nil {
		return nil, err
	}
	doc, ok := value[kind].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("missing %s root", kind)
	}
	return doc, nil
}
func collectRefs(value any, out map[string]bool) {
	switch v := value.(type) {
	case map[string]any:
		for k, x := range v {
			if k == "assessment" {
				if id, ok := x.(string); ok && id != "" {
					out[id] = true
				}
			}
			collectRefs(x, out)
		}
	case []any:
		for _, x := range v {
			collectRefs(x, out)
		}
	}
}
func stringArray(value any) []string {
	raw, _ := value.([]any)
	out := make([]string, 0, len(raw))
	for _, x := range raw {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
func readMember(root, rel string) ([]byte, error) {
	p := filepath.Join(root, filepath.FromSlash(rel))
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxPackageMember {
		return nil, errors.New("member exceeds size limit")
	}
	return data, nil
}
func rejectUnmanifested(root string, paths map[string]string) error {
	return filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink package member rejected: %s", rel)
		}
		if _, ok := paths[rel]; !ok {
			return fmt.Errorf("unmanifested package member: %s", rel)
		}
		return nil
	})
}
func strictMember(name string) (string, error) {
	if name == "" || strings.Contains(name, "\\") || strings.HasPrefix(name, "/") {
		return "", errors.New("unsafe member path")
	}
	clean := path.Clean(name)
	if clean != name || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", errors.New("unsafe member path")
	}
	return clean, nil
}
func decodeJSON(data []byte, dst any) error {
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.UseNumber()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("trailing JSON")
		}
		return err
	}
	return nil
}
func digest(data []byte) string { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }
func equalJSON(a, b json.RawMessage) bool {
	var x, y any
	return json.Unmarshal(a, &x) == nil && json.Unmarshal(b, &y) == nil && reflect.DeepEqual(x, y)
}

// Keep deterministic traversal available to tests and callers that render
// diagnostic manifests.
func sortedMemberPaths(objects map[string]riManifestObject) []string {
	out := make([]string, 0, len(objects))
	for p := range objects {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}
