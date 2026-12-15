package bundle

import (
	"archive/zip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeRIAdmissionFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	assessment := map[string]any{"schema_family_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "assessment_document": map[string]any{"assessment": map[string]any{"id": "a-1", "version": 1}}, "bindings": map[string]any{}}
	rule := map[string]any{"rule": map[string]any{"id": "r-1", "version": "1", "assessment_choices": map[string]any{"automated": map[string]any{"assessment": "a-1"}}, "default_assessment_choice": "automated"}}
	benchmark := map[string]any{"benchmark": map[string]any{"id": "b-1", "ng_schema_version": "0.4.1", "version": map[string]any{"value": "1"}, "rules": []any{"r-1"}, "groups": []any{}}}
	write := func(rel string, value any) []byte {
		data, err := json.MarshalIndent(value, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		data = append(data, '\n')
		path := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return data
	}
	b := write("benchmark.json", benchmark)
	r := write("rules/r-1.json", rule)
	a := write("assessments/a-1.json", assessment)
	manifest := map[string]any{"format": "scap-ng-package-manifest", "format_version": "0.4.1", "benchmark_id": "b-1", "benchmark_version": map[string]any{"value": "1"}, "entrypoint": "benchmark.json", "objects": map[string]any{"benchmark": map[string]any{"type": "benchmark", "version": map[string]any{"value": "1"}, "path": "benchmark.json", "sha256": digest(b), "size": len(b)}, "rule:r-1": map[string]any{"type": "rule", "version": "1", "path": "rules/r-1.json", "sha256": digest(r), "size": len(r)}, "assessment:a-1": map[string]any{"type": "assessment", "version": 1, "path": "assessments/a-1.json", "sha256": digest(a), "size": len(a)}}, "integrity": map[string]any{"algorithm": "sha-256", "unexpected_members": "reject"}, "build_provenance": map[string]any{"schema_family_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "assessment_execution_family_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "flat_schema_family_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, "signature": map[string]any{"format": nil, "path": nil, "certificate_path": nil, "trust": nil}}
	write("manifest.json", manifest)
	return root
}

func TestValidateDirectoryAcceptsRI041Package(t *testing.T) {
	if err := ValidateDirectory(writeRIAdmissionFixture(t)); err != nil {
		t.Fatal(err)
	}
}

func TestValidateDirectoryRejectsEntrypointAndEnvelopeMutations(t *testing.T) {
	root := writeRIAdmissionFixture(t)
	manifestPath := filepath.Join(root, "manifest.json")
	var m map[string]any
	raw, _ := os.ReadFile(manifestPath)
	_ = json.Unmarshal(raw, &m)
	m["entrypoint"] = "benchmark-id"
	bad, _ := json.Marshal(m)
	if err := os.WriteFile(manifestPath, append(bad, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateDirectory(root); err == nil {
		t.Fatal("undeclared entrypoint accepted")
	}

	root = writeRIAdmissionFixture(t)
	assessmentPath := filepath.Join(root, "assessments/a-1.json")
	if err := os.WriteFile(assessmentPath, []byte(`{"assessment":{"id":"a-1","version":1}}\n`), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(filepath.Join(root, "manifest.json"))
	_ = json.Unmarshal(raw, &m)
	// Recompute the member digest so the failure is specifically the missing
	// execution envelope rather than a superficial hash mismatch.
	obj := m["objects"].(map[string]any)["assessment:a-1"].(map[string]any)
	data, _ := os.ReadFile(assessmentPath)
	obj["sha256"] = digest(data)
	obj["size"] = len(data)
	bad, _ = json.Marshal(m)
	if err := os.WriteFile(manifestPath, append(bad, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateDirectory(root); err == nil {
		t.Fatal("raw Assessment accepted without execution envelope")
	}
}

func TestValidateArchiveRejectsPrototypeManifestFilename(t *testing.T) {
	root := writeRIAdmissionFixture(t)
	manifest := filepath.Join(root, "manifest.json")
	raw, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(manifest); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "bundle-manifest.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(t.TempDir(), "bad.scapng")
	f, err := os.Create(archive)
	if err != nil {
		t.Fatal(err)
	}
	z := zip.NewWriter(f)
	entries, _ := filepath.Glob(filepath.Join(root, "**"))
	_ = entries // Walk explicitly because filepath.Glob does not recurse.
	_ = filepath.Walk(root, func(p string, info os.FileInfo, e error) error {
		if e != nil || info.IsDir() {
			return e
		}
		rel, _ := filepath.Rel(root, p)
		w, e := z.Create(filepath.ToSlash(rel))
		if e == nil {
			data, _ := os.ReadFile(p)
			_, e = w.Write(data)
		}
		return e
	})
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := ValidateArchive(archive); err == nil {
		t.Fatal("prototype bundle-manifest archive accepted")
	}
}

func TestValidateDirectoryRejectsInterchangedSchemaDigestsAndDanglingReferences(t *testing.T) {
	root := writeRIAdmissionFixture(t)
	manifestPath := filepath.Join(root, "manifest.json")
	raw, _ := os.ReadFile(manifestPath)
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	prov := m["build_provenance"].(map[string]any)
	prov["assessment_execution_family_sha256"] = prov["flat_schema_family_sha256"]
	bad, _ := json.Marshal(m)
	if err := os.WriteFile(manifestPath, append(bad, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateDirectory(root); err == nil {
		t.Fatal("complete schema digest was accepted at execution boundary")
	}

	root = writeRIAdmissionFixture(t)
	rulePath := filepath.Join(root, "rules/r-1.json")
	if err := os.WriteFile(rulePath, []byte(`{"rule":{"id":"r-1","version":"1","assessment_choices":{"automated":{"assessment":"missing"}},"default_assessment_choice":"automated"}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(filepath.Join(root, "manifest.json"))
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	obj := m["objects"].(map[string]any)["rule:r-1"].(map[string]any)
	data, _ := os.ReadFile(rulePath)
	obj["sha256"] = digest(data)
	obj["size"] = len(data)
	bad, _ = json.Marshal(m)
	if err := os.WriteFile(filepath.Join(root, "manifest.json"), append(bad, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateDirectory(root); err == nil {
		t.Fatal("dangling Assessment reference accepted")
	}
}

func TestValidateDirectoryRejectsUntypedManifestObjectKey(t *testing.T) {
	root := writeRIAdmissionFixture(t)
	manifestPath := filepath.Join(root, "manifest.json")
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	objects := m["objects"].(map[string]any)
	objects["r-1"] = objects["rule:r-1"]
	delete(objects, "rule:r-1")
	bad, _ := json.Marshal(m)
	if err := os.WriteFile(manifestPath, append(bad, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ValidateDirectory(root); err == nil {
		t.Fatal("untyped Rule manifest key accepted")
	} else if !strings.Contains(err.Error(), "not typed for rule") {
		t.Fatalf("unexpected untyped-key error: %v", err)
	}
}
