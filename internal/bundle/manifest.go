// Package bundle creates deterministic SCAP-NG bundle archives. It is a
// packaging boundary: it does not lower source content, evaluate checks, or
// sign private material.
package bundle

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"
)

type Entry struct {
	Path   string `json:"path"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

type Manifest struct {
	Format          string `json:"format"`
	BundleVersion   string `json:"bundle_version"`
	SchemaVersion   string `json:"schema_version"`
	CanonicalCommit string `json:"canonical_commit"`
	// SchemaFamilySHA256 is the RI execution-family digest, not the complete
	// converter schema-family digest. The scope is explicit below.
	SchemaFamilySHA256               string  `json:"schema_family_sha256"`
	SchemaFamilyScope                string  `json:"schema_family_scope"`
	FlatSchemaFamilySHA256           string  `json:"flat_schema_family_sha256"`
	AssessmentExecutionFamilySHA256  string  `json:"assessment_execution_family_sha256"`
	AssessmentExecutionClosureSHA256 string  `json:"assessment_execution_closure_sha256"`
	CompatibilityProfileSHA256       string  `json:"compatibility_profile_sha256"`
	Entries                          []Entry `json:"entries"`
	Qualification                    string  `json:"qualification"`
}

type runIdentity struct {
	Status  string `json:"status"`
	Profile struct {
		SchemaVersion                    string `json:"schema_version"`
		CanonicalCommit                  string `json:"canonical_commit"`
		SchemaFamilySHA256               string `json:"schema_family_sha256"`
		FlatSchemaFamilySHA256           string `json:"flat_schema_family_sha256"`
		AssessmentExecutionFamilySHA256  string `json:"assessment_execution_family_sha256"`
		AssessmentExecutionClosureSHA256 string `json:"assessment_execution_closure_sha256"`
		CompatibilityProfileSHA256       string `json:"compatibility_profile_sha256"`
	} `json:"profile"`
}

func sha(data []byte) string { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }

func validSHA256(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func collect(root string) ([]Entry, map[string][]byte, runIdentity, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return nil, nil, runIdentity{}, err
	}
	entries := []Entry{}
	contents := map[string][]byte{}
	var identity runIdentity
	if data, err := os.ReadFile(filepath.Join(root, "run.json")); err == nil {
		if err := json.Unmarshal(data, &identity); err != nil {
			return nil, nil, identity, fmt.Errorf("parse run.json: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return nil, nil, identity, err
	}
	if identity.Status != "qualified" {
		return nil, nil, identity, fmt.Errorf("refusing unqualified conversion output: run.json status=%q (require qualified)", identity.Status)
	}
	if identity.Profile.SchemaVersion != "0.4.1" || identity.Profile.CanonicalCommit == "" ||
		!validSHA256(identity.Profile.SchemaFamilySHA256) ||
		!validSHA256(identity.Profile.FlatSchemaFamilySHA256) ||
		!validSHA256(identity.Profile.AssessmentExecutionFamilySHA256) ||
		!validSHA256(identity.Profile.AssessmentExecutionClosureSHA256) ||
		!validSHA256(identity.Profile.CompatibilityProfileSHA256) {
		return nil, nil, identity, fmt.Errorf("bundle input lacks complete qualified 0.4.1 scoped schema identity")
	}
	if identity.Profile.SchemaFamilySHA256 != identity.Profile.FlatSchemaFamilySHA256 {
		return nil, nil, identity, fmt.Errorf("converter schema_family_sha256 must preserve the complete flat family")
	}
	if identity.Profile.AssessmentExecutionFamilySHA256 != identity.Profile.AssessmentExecutionClosureSHA256 {
		return nil, nil, identity, fmt.Errorf("assessment execution family and closure digests differ")
	}
	if identity.Profile.AssessmentExecutionFamilySHA256 == identity.Profile.FlatSchemaFamilySHA256 {
		return nil, nil, identity, fmt.Errorf("assessment execution digest must not substitute for complete schema-family digest")
	}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink is not allowed in bundle input: %s", path)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("non-regular bundle input: %s", path)
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if rel == "bundle-manifest.json" {
			return fmt.Errorf("reserved bundle member supplied by input: %s", rel)
		}
		contents[rel] = data
		entries = append(entries, Entry{Path: rel, Bytes: int64(len(data)), SHA256: sha(data)})
		return nil
	})
	if err != nil {
		return nil, nil, identity, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	return entries, contents, identity, nil
}

func BuildManifest(input string) (Manifest, map[string][]byte, error) {
	entries, contents, identity, err := collect(input)
	if err != nil {
		return Manifest{}, nil, err
	}
	return Manifest{
		Format: "scap-ng-tools/scapng-bundle-manifest/1", BundleVersion: "0.1",
		SchemaVersion: identity.Profile.SchemaVersion, CanonicalCommit: identity.Profile.CanonicalCommit,
		SchemaFamilySHA256:               identity.Profile.AssessmentExecutionFamilySHA256,
		SchemaFamilyScope:                "assessment_ref_closure",
		FlatSchemaFamilySHA256:           identity.Profile.FlatSchemaFamilySHA256,
		AssessmentExecutionFamilySHA256:  identity.Profile.AssessmentExecutionFamilySHA256,
		AssessmentExecutionClosureSHA256: identity.Profile.AssessmentExecutionClosureSHA256,
		CompatibilityProfileSHA256:       identity.Profile.CompatibilityProfileSHA256,
		Entries:                          entries,
		Qualification:                    "schema/profile validated package; signing and RI/runtime qualification are separate gates",
	}, contents, nil
}

// Create archives an already validated, self-contained RI package directory.
// Conversion/authoring trees must go through scapng-compile first; this
// function deliberately refuses to invent a package manifest from run.json.
func Create(input, output string) (Manifest, error) {
	inputAbs, err := filepath.Abs(input)
	if err != nil {
		return Manifest{}, err
	}
	outputAbs, err := filepath.Abs(output)
	if err != nil {
		return Manifest{}, err
	}
	if pathWithin(inputAbs, outputAbs) {
		return Manifest{}, fmt.Errorf("refusing bundle output inside input tree: %s", output)
	}
	if err := ValidateDirectory(inputAbs); err != nil {
		return Manifest{}, fmt.Errorf("package preflight: %w", err)
	}
	manifestRaw, err := os.ReadFile(filepath.Join(inputAbs, "manifest.json"))
	if err != nil {
		return Manifest{}, err
	}
	var ri riManifest
	if err := json.Unmarshal(manifestRaw, &ri); err != nil {
		return Manifest{}, err
	}
	manifest := Manifest{Format: ri.Format, BundleVersion: ri.FormatVersion, SchemaVersion: "0.4.1", CanonicalCommit: stringValue(ri.BuildProvenance["canonical_commit"]), SchemaFamilySHA256: stringValue(ri.BuildProvenance["schema_family_sha256"]), SchemaFamilyScope: stringValue(ri.BuildProvenance["schema_family_scope"]), FlatSchemaFamilySHA256: stringValue(ri.BuildProvenance["flat_schema_family_sha256"]), AssessmentExecutionFamilySHA256: stringValue(ri.BuildProvenance["assessment_execution_family_sha256"]), AssessmentExecutionClosureSHA256: stringValue(ri.BuildProvenance["assessment_execution_closure_sha256"]), CompatibilityProfileSHA256: stringValue(ri.BuildProvenance["compatibility_profile_sha256"]), Qualification: "validated RI package; signing and runtime qualification are separate gates"}
	for _, obj := range ri.Objects {
		manifest.Entries = append(manifest.Entries, Entry{Path: obj.Path, Bytes: obj.Size, SHA256: obj.SHA256})
	}
	sort.Slice(manifest.Entries, func(i, j int) bool { return manifest.Entries[i].Path < manifest.Entries[j].Path })
	if _, err := os.Stat(outputAbs); err == nil {
		return Manifest{}, fmt.Errorf("refusing to overwrite bundle: %s", output)
	} else if !os.IsNotExist(err) {
		return Manifest{}, err
	}
	if err := os.MkdirAll(filepath.Dir(outputAbs), 0o755); err != nil {
		return Manifest{}, err
	}
	file, err := os.Create(outputAbs)
	if err != nil {
		return Manifest{}, err
	}
	zw := zip.NewWriter(file)
	var paths []string
	err = filepath.WalkDir(inputAbs, func(pathName string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		rel, e := filepath.Rel(inputAbs, pathName)
		if e != nil {
			return e
		}
		paths = append(paths, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		_ = zw.Close()
		_ = file.Close()
		return Manifest{}, err
	}
	sort.Strings(paths)
	for _, rel := range paths {
		data, e := os.ReadFile(filepath.Join(inputAbs, filepath.FromSlash(rel)))
		if e != nil {
			_ = zw.Close()
			_ = file.Close()
			return Manifest{}, e
		}
		if e = add(zw, rel, data); e != nil {
			_ = zw.Close()
			_ = file.Close()
			return Manifest{}, e
		}
	}
	if err := zw.Close(); err != nil {
		_ = file.Close()
		return Manifest{}, err
	}
	if err := file.Close(); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

func stringValue(value any) string { s, _ := value.(string); return s }

func add(zw *zip.Writer, path string, data []byte) error {
	h := &zip.FileHeader{Name: filepath.ToSlash(path), Method: zip.Store}
	h.SetModTime(time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC))
	h.SetMode(0o644)
	w, err := zw.CreateHeader(h)
	if err != nil {
		return err
	}
	_, err = io.Copy(w, bytes.NewReader(data))
	return err
}

// pathWithin reports whether candidate is the input directory itself or a
// descendant of it. The package must be written outside the walked tree so a
// failed/repeated package operation cannot turn its own output into input.
func pathWithin(root, candidate string) bool {
	rel, err := filepath.Rel(root, candidate)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !(len(rel) >= 3 && rel[:3] == ".."+string(filepath.Separator)))
}
