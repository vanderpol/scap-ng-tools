package authoringcompile

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateManifestShapeRejectsUnsafeAndMalformedObjects(t *testing.T) {
	base := map[string]any{
		"format": "scap-ng-package-manifest", "format_version": "0.4.1",
		"benchmark_id": "b", "entrypoint": "b", "integrity": map[string]any{},
		"build_provenance": map[string]any{}, "signature": map[string]any{},
		"objects": map[string]any{"b": map[string]any{"type": "benchmark", "path": "benchmark.json", "sha256": hex.EncodeToString(make([]byte, 32)), "size": 1}},
	}
	if err := validateManifestShape(base); err != nil {
		t.Fatalf("valid shape rejected: %v", err)
	}
	for _, path := range []string{"../outside.json", "/absolute.json", `dir\\escape.json"`} {
		copy := cloneManifest(base)
		copy["objects"].(map[string]any)["b"].(map[string]any)["path"] = path
		if err := validateManifestShape(copy); err == nil {
			t.Fatalf("unsafe path %q accepted", path)
		}
	}
	copy := cloneManifest(base)
	copy["objects"].(map[string]any)["b"].(map[string]any)["sha256"] = "not-a-digest"
	if err := validateManifestShape(copy); err == nil {
		t.Fatal("invalid digest accepted")
	}
}

func TestWriteZipIsDeterministicAndRejectsNoImplicitMembers(t *testing.T) {
	dir := t.TempDir()
	members := map[string][]byte{"z.json": []byte("z"), "a.json": []byte("a")}
	first := filepath.Join(dir, "first.zip")
	second := filepath.Join(dir, "second.zip")
	if _, err := writeZip(first, members); err != nil {
		t.Fatal(err)
	}
	if _, err := writeZip(second, members); err != nil {
		t.Fatal(err)
	}
	a, _ := os.ReadFile(first)
	b, _ := os.ReadFile(second)
	if !bytes.Equal(a, b) {
		t.Fatal("repeat ZIP build is not deterministic")
	}
	z, err := zip.OpenReader(first)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	if len(z.File) != 2 || z.File[0].Name != "a.json" || z.File[1].Name != "z.json" {
		t.Fatalf("unexpected member order: %+v", z.File)
	}
	sum := sha256.Sum256(a)
	if hex.EncodeToString(sum[:]) == "" {
		t.Fatal("unreachable digest check")
	}
}

func cloneManifest(in map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range in {
		out[k] = v
	}
	objects := map[string]any{}
	for k, v := range in["objects"].(map[string]any) {
		row := map[string]any{}
		for rk, rv := range v.(map[string]any) {
			row[rk] = rv
		}
		objects[k] = row
	}
	out["objects"] = objects
	return out
}

func TestValidatePackageReferencesRejectsDanglingNestedAssessment(t *testing.T) {
	objects := map[string]object{
		"rule-1": {ID: "rule-1", Kind: "rule", Doc: map[string]any{
			"rule": map[string]any{"assessment_choices": map[string]any{
				"source": map[string]any{"assessment": "missing"},
			}},
		}},
	}
	if err := validatePackageReferences(objects); err == nil || !bytes.Contains([]byte(err.Error()), []byte("missing Assessment missing")) {
		t.Fatalf("nested dangling Assessment was accepted: %v", err)
	}
}

func TestValidatePackageReferencesAcceptsNestedAssessmentClosure(t *testing.T) {
	objects := map[string]object{
		"rule-1": {ID: "rule-1", Kind: "rule", Doc: map[string]any{
			"rule": map[string]any{"assessment_choices": map[string]any{
				"source": map[string]any{"assessment": "assessment-1"},
			}},
		}},
		"assessment-1": {ID: "assessment-1", Kind: "assessment", Doc: map[string]any{
			"assessment": map[string]any{"id": "assessment-1"},
		}},
	}
	if err := validatePackageReferences(objects); err != nil {
		t.Fatal(err)
	}
}

func TestSafeMemberProducesBoundedPortableNames(t *testing.T) {
	for _, input := range []string{"../outside", `/absolute`, `windows\\path`, ""} {
		got := safeMember(input)
		if got == "" || strings.Contains(got, "/") || strings.Contains(got, "\\") || len(got) > 100 {
			t.Fatalf("unsafe member %q -> %q", input, got)
		}
	}
}
