package bundle

import (
	"archive/zip"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestCreateDeterministicBundleAndManifest(t *testing.T) {
	input := t.TempDir()
	if err := os.WriteFile(filepath.Join(input, "run.json"), []byte(`{"status":"qualified","profile":{"schema_version":"0.4.1","canonical_commit":"abc","schema_family_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","flat_schema_family_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","assessment_execution_family_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","assessment_execution_closure_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","compatibility_profile_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(input, "native"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(input, "native", "rule.json"), []byte(`{"id":"rule"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	one := filepath.Join(t.TempDir(), "one.scapng")
	two := filepath.Join(t.TempDir(), "two.scapng")
	m1, err := Create(input, one)
	if err != nil {
		t.Fatal(err)
	}
	m2, err := Create(input, two)
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := os.ReadFile(one)
	b2, _ := os.ReadFile(two)
	if string(b1) != string(b2) {
		t.Fatal("bundle output is not deterministic")
	}
	if len(m1.Entries) != 2 || len(m2.Entries) != 2 {
		t.Fatalf("entries=%d/%d", len(m1.Entries), len(m2.Entries))
	}
	z, err := zip.OpenReader(one)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	var got Manifest
	for _, f := range z.File {
		if f.Name == "bundle-manifest.json" {
			r, _ := f.Open()
			err = json.NewDecoder(r).Decode(&got)
			r.Close()
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	if got.CanonicalCommit != "abc" || got.Entries[0].Path != "native/rule.json" {
		t.Fatalf("manifest=%#v", got)
	}
	if got.SchemaFamilySHA256 != "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" ||
		got.SchemaFamilyScope != "assessment_ref_closure" ||
		got.FlatSchemaFamilySHA256 != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("manifest schema scopes=%#v", got)
	}
}

func TestBuildManifestRejectsUnqualifiedRun(t *testing.T) {
	input := t.TempDir()
	if err := os.WriteFile(filepath.Join(input, "run.json"), []byte(`{"status":"prototype_partial_native","profile":{"schema_version":"0.4.1","canonical_commit":"abc","schema_family_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","flat_schema_family_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","assessment_execution_family_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","assessment_execution_closure_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","compatibility_profile_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := BuildManifest(input); err == nil {
		t.Fatal("expected unqualified run rejection")
	}
}

func TestBuildManifestRequiresProfileIdentity(t *testing.T) {
	input := t.TempDir()
	if err := os.WriteFile(filepath.Join(input, "native.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := BuildManifest(input); err == nil {
		t.Fatal("expected profile identity hold")
	}
}

func TestCreateRefusesOutputInsideInputTree(t *testing.T) {
	input := t.TempDir()
	if err := os.WriteFile(filepath.Join(input, "run.json"), []byte(`{"status":"qualified","profile":{"schema_version":"0.4.1","canonical_commit":"abc","schema_family_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","flat_schema_family_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","assessment_execution_family_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","assessment_execution_closure_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","compatibility_profile_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Create(input, filepath.Join(input, "nested", "out.scapng")); err == nil {
		t.Fatal("expected output-inside-input rejection")
	}
}

func TestBuildManifestRefusesReservedManifestMember(t *testing.T) {
	input := t.TempDir()
	if err := os.WriteFile(filepath.Join(input, "run.json"), []byte(`{"status":"qualified","profile":{"schema_version":"0.4.1","canonical_commit":"abc","schema_family_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","flat_schema_family_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","assessment_execution_family_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","assessment_execution_closure_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","compatibility_profile_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(input, "bundle-manifest.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := BuildManifest(input); err == nil {
		t.Fatal("expected reserved manifest rejection")
	}
}

func TestBuildManifestRejectsCompleteFamilyAtRIExecutionBoundary(t *testing.T) {
	input := t.TempDir()
	run := `{"status":"qualified","profile":{"schema_version":"0.4.1","canonical_commit":"abc","schema_family_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","flat_schema_family_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","assessment_execution_family_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","assessment_execution_closure_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","compatibility_profile_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}}`
	if err := os.WriteFile(filepath.Join(input, "run.json"), []byte(run), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := BuildManifest(input); err == nil {
		t.Fatal("expected scope substitution rejection")
	}
}

func TestBuildManifestRejectsMismatchedExecutionFamilyAndClosure(t *testing.T) {
	input := t.TempDir()
	run := `{"status":"qualified","profile":{"schema_version":"0.4.1","canonical_commit":"abc","schema_family_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","flat_schema_family_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","assessment_execution_family_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","assessment_execution_closure_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","compatibility_profile_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}}`
	if err := os.WriteFile(filepath.Join(input, "run.json"), []byte(run), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := BuildManifest(input); err == nil {
		t.Fatal("expected execution family/closure mismatch rejection")
	}
}
