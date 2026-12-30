package authoringcompile

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vanderpol/scap-ng-tools/internal/profile"
)

func TestValidateManifestShapeRejectsUnsafeAndMalformedObjects(t *testing.T) {
	base := map[string]any{
		"format": "scap-ng-package-manifest", "format_version": "0.4.1",
		"benchmark_id": "b", "entrypoint": "b", "integrity": map[string]any{},
		"build_provenance": map[string]any{}, "signature": map[string]any{},
		"objects": map[string]any{"benchmark": map[string]any{"type": "benchmark", "path": "benchmark.json", "sha256": hex.EncodeToString(make([]byte, 32)), "size": 1}},
	}
	if err := validateManifestShape(base); err != nil {
		t.Fatalf("valid shape rejected: %v", err)
	}
	for _, path := range []string{"../outside.json", "/absolute.json", `dir\\escape.json"`} {
		copy := cloneManifest(base)
		copy["objects"].(map[string]any)["benchmark"].(map[string]any)["path"] = path
		if err := validateManifestShape(copy); err == nil {
			t.Fatalf("unsafe path %q accepted", path)
		}
	}
	copy := cloneManifest(base)
	copy["objects"].(map[string]any)["benchmark"].(map[string]any)["sha256"] = "not-a-digest"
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

// acceptingCompilerValidator isolates compiler graph and layout tests from
// schema fixture maintenance. Schema admission itself is covered by the
// production validator and the converter/normalizer integration tests.
type acceptingCompilerValidator struct{}

func (acceptingCompilerValidator) ValidateKind(string, map[string]any) error { return nil }

func writeCompilerJSON(t *testing.T, root, rel, value string) string {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(value), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func compilerProfile() profile.Loaded { return profile.Loaded{} }

func TestHistoricalCompilerParityResolvesRuleAndAssessmentPaths(t *testing.T) {
	root := t.TempDir()
	packageDir := filepath.Join(root, "example")
	writeCompilerJSON(t, packageDir, "native/benchmark.json", `{"benchmark":{"id":"example","rules":["rules/R1.rule.json"]}}`)
	writeCompilerJSON(t, packageDir, "native/rules/R1.rule.json", `{"rule":{"id":"R1","assessment_choices":{"automated":{"assessment":"../assessments/original.json"}},"default_assessment_choice":"automated"}}`)
	writeCompilerJSON(t, packageDir, "native/assessments/original.json", `{"assessment":{"id":"example.R1.automated","version":1}}`)
	result, members, err := buildBundle(root, packageDir, acceptingCompilerValidator{}, compilerProfile(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.BenchmarkID != "example" {
		t.Fatalf("benchmark=%q", result.BenchmarkID)
	}
	var benchmark map[string]any
	if err := json.Unmarshal(members["benchmark.json"], &benchmark); err != nil {
		t.Fatal(err)
	}
	if got := benchmark["benchmark"].(map[string]any)["rules"].([]any)[0]; got != "R1" {
		t.Fatalf("rule source path was not lowered to logical ID: %#v", got)
	}
	var rule map[string]any
	if err := json.Unmarshal(members["rules/R1.json"], &rule); err != nil {
		t.Fatal(err)
	}
	got := rule["rule"].(map[string]any)["assessment_choices"].(map[string]any)["automated"].(map[string]any)["assessment"]
	if got != "example.R1.automated" {
		t.Fatalf("assessment path was not lowered to logical ID: %#v", got)
	}
}

func TestHistoricalCompilerParityResolvesApplicabilityCatalogAndConditionPaths(t *testing.T) {
	root := t.TempDir()
	packageDir := filepath.Join(root, "example")
	writeCompilerJSON(t, packageDir, "native/benchmark.json", `{"benchmark":{"id":"example","applicability_catalog":"applicability.json","rules":[]}}`)
	writeCompilerJSON(t, packageDir, "native/applicability.json", `{"applicability":{"id":"example.platform","conditions":{"platform":{"assessment":"assessments/platform.json"}}}}`)
	writeCompilerJSON(t, packageDir, "native/assessments/platform.json", `{"assessment":{"id":"example.platform.assessment","version":1}}`)
	result, members, err := buildBundle(root, packageDir, acceptingCompilerValidator{}, compilerProfile(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.References != 1 {
		t.Fatalf("references=%d, want one resolved applicability Assessment", result.References)
	}
	var benchmark map[string]any
	if err := json.Unmarshal(members["benchmark.json"], &benchmark); err != nil {
		t.Fatal(err)
	}
	if got := benchmark["benchmark"].(map[string]any)["applicability_catalog"]; got != "example.platform" {
		t.Fatalf("catalog path was not lowered to logical identity: %#v", got)
	}
	var app map[string]any
	if err := json.Unmarshal(members["applicability.json"], &app); err != nil {
		t.Fatal(err)
	}
	got := app["applicability"].(map[string]any)["conditions"].(map[string]any)["platform"].(map[string]any)["assessment"]
	if got != "example.platform.assessment" {
		t.Fatalf("applicability Assessment path was not lowered: %#v", got)
	}
}

func TestHistoricalCompilerParityRejectsWrongCatalogAndMissingRule(t *testing.T) {
	root := t.TempDir()
	packageDir := filepath.Join(root, "example")
	writeCompilerJSON(t, packageDir, "native/benchmark.json", `{"benchmark":{"id":"example","applicability_catalog":"wrong.id","rules":["rules/missing.json"]}}`)
	writeCompilerJSON(t, packageDir, "native/applicability.json", `{"applicability":{"id":"example.platform","conditions":{}}}`)
	if _, _, err := buildBundle(root, packageDir, acceptingCompilerValidator{}, compilerProfile(), nil); err == nil || !strings.Contains(err.Error(), "unresolved Rule source reference") {
		t.Fatalf("missing Rule was not rejected first: %v", err)
	}
	writeCompilerJSON(t, packageDir, "native/rules/real.json", `{"rule":{"id":"R1"}}`)
	// Replace the missing Rule reference with a valid ID so the catalog error is reached.
	writeCompilerJSON(t, packageDir, "native/benchmark.json", `{"benchmark":{"id":"example","applicability_catalog":"wrong.id","rules":["R1"]}}`)
	if _, _, err := buildBundle(root, packageDir, acceptingCompilerValidator{}, compilerProfile(), nil); err == nil || !strings.Contains(err.Error(), "does not resolve to catalog identity") {
		t.Fatalf("wrong catalog reference was accepted: %v", err)
	}
}

func TestHistoricalCompilerParityRelocatedAssessmentKeepsLogicalIdentityAndRejectsConflict(t *testing.T) {
	root := t.TempDir()
	packageDir := filepath.Join(root, "example")
	writeCompilerJSON(t, packageDir, "native/benchmark.json", `{"benchmark":{"id":"example","rules":["R1"]}}`)
	writeCompilerJSON(t, packageDir, "native/rules/R1.json", `{"rule":{"id":"R1","assessment_choices":{"automated":{"assessment":"example.R1"}}}}`)
	assessmentPath := writeCompilerJSON(t, packageDir, "native/assessments/original.json", `{"assessment":{"id":"example.R1","version":1}}`)
	_, firstMembers, err := buildBundle(root, packageDir, acceptingCompilerValidator{}, compilerProfile(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(assessmentPath, filepath.Join(packageDir, "native/assessments/renamed.json")); err != nil {
		t.Fatal(err)
	}
	_, secondMembers, err := buildBundle(root, packageDir, acceptingCompilerValidator{}, compilerProfile(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if string(firstMembers["assessments/example.R1.json"]) != string(secondMembers["assessments/example.R1.json"]) {
		t.Fatal("relocating an Assessment changed the logical package object")
	}
	writeCompilerJSON(t, root, "shared/assessments/conflict.json", `{"assessment":{"id":"example.R1","version":2}}`)
	if _, _, err := buildBundle(root, packageDir, acceptingCompilerValidator{}, compilerProfile(), nil); err == nil || !strings.Contains(err.Error(), "conflicting Assessment identity") {
		t.Fatalf("conflicting shared Assessment identity was accepted: %v", err)
	}
}

func TestBuildBundleEmitsRIManifestAndAssessmentExecutionEnvelope(t *testing.T) {
	root := t.TempDir()
	packageDir := filepath.Join(root, "example")
	writeCompilerJSON(t, packageDir, "native/benchmark.json", `{"benchmark":{"id":"example","ng_schema_version":"0.4.1","version":{"value":"0.1"},"rules":["R1"],"groups":[]}}`)
	writeCompilerJSON(t, packageDir, "native/rules/R1.json", `{"rule":{"id":"R1","version":"1","assessment_choices":{"automated":{"assessment":"A1"}},"default_assessment_choice":"automated"}}`)
	writeCompilerJSON(t, packageDir, "native/assessments/A1.json", `{"assessment":{"id":"A1","version":1}}`)
	prof := profile.Loaded{Identity: profile.Identity{SchemaVersion: "0.4.1", CanonicalCommit: "canonical", SchemaFamilySHA: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", FlatSchemaFamilySHA: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", AssessmentExecutionFamilySHA: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", AssessmentExecutionClosureSHA: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", CompatibilityProfileSHA256: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"}}
	_, members, err := buildBundle(root, packageDir, acceptingCompilerValidator{}, prof, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := members["bundle-manifest.json"]; ok {
		t.Fatal("legacy prototype manifest was emitted")
	}
	manifest, ok := members["manifest.json"]
	if !ok {
		t.Fatal("RI manifest was not emitted")
	}
	var m map[string]any
	if err := json.Unmarshal(manifest, &m); err != nil {
		t.Fatal(err)
	}
	if m["entrypoint"] != "benchmark.json" {
		t.Fatalf("entrypoint=%v", m["entrypoint"])
	}
	raw := members["assessments/A1.json"]
	var env map[string]any
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	if env["schema_family_sha256"] != prof.Identity.AssessmentExecutionFamilySHA || env["bindings"] == nil {
		t.Fatalf("invalid execution envelope: %#v", env)
	}
	if _, ok := env["assessment_document"].(map[string]any); !ok {
		t.Fatalf("missing assessment_document: %#v", env)
	}
}

func TestManifestIsIndependentOfLocalAuthoringRoot(t *testing.T) {
	benchmark := map[string]any{"id": "example", "version": map[string]any{"value": "0.1"}}
	objects := map[string]object{"example": {ID: "example", Kind: "benchmark", Path: "benchmark.json", Doc: map[string]any{"benchmark": benchmark}}}
	build := func(root string) []byte {
		manifest, err := makeManifest(benchmark, objects, profile.Loaded{}, root, nil)
		if err != nil {
			t.Fatal(err)
		}
		provenance := manifest["build_provenance"].(map[string]any)
		if provenance["authoring_root"] != "authoring-repository" {
			t.Fatalf("authoring_root=%v", provenance["authoring_root"])
		}
		members := map[string][]byte{
			"benchmark.json": append(mustMarshalIndent(objects["example"].Doc), '\n'),
			"manifest.json":  append(mustMarshalIndent(manifest), '\n'),
		}
		path := filepath.Join(t.TempDir(), "package.scapng")
		if _, err := writeZip(path, members); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	first := build("/tmp/authoring-one")
	second := build("/tmp/authoring-two")
	if !bytes.Equal(first, second) {
		t.Fatalf("package archive depends on local authoring root")
	}
}

func TestManifestUsesTypedObjectKeys(t *testing.T) {
	objects := map[string]object{
		"benchmark-id":     {ID: "benchmark-id", Kind: "benchmark", Path: "benchmark.json", Doc: map[string]any{"benchmark": map[string]any{"id": "benchmark-id"}}},
		"rule-id":          {ID: "rule-id", Kind: "rule", Path: "rules/rule-id.json", Doc: map[string]any{"rule": map[string]any{"id": "rule-id"}}},
		"assessment-id":    {ID: "assessment-id", Kind: "assessment", Path: "assessments/assessment-id.json", Doc: map[string]any{"assessment": map[string]any{"id": "assessment-id"}}},
		"applicability-id": {ID: "applicability-id", Kind: "applicability_catalog", Path: "applicability.json", Doc: map[string]any{"applicability": map[string]any{"id": "applicability-id"}}},
	}
	manifest, err := makeManifest(map[string]any{"id": "benchmark-id", "version": map[string]any{"value": "1"}}, objects, profile.Loaded{}, "/tmp/authoring", nil)
	if err != nil {
		t.Fatal(err)
	}
	rows := manifest["objects"].(map[string]any)
	for _, key := range []string{"benchmark", "rule:rule-id", "assessment:assessment-id", "applicability_catalog:applicability-id"} {
		if _, ok := rows[key]; !ok {
			t.Fatalf("missing typed manifest key %q: %#v", key, rows)
		}
	}
	if len(rows) != 4 {
		t.Fatalf("manifest object count=%d, want 4", len(rows))
	}
	if err := validateManifestShape(manifest); err != nil {
		t.Fatalf("typed manifest rejected: %v", err)
	}
}

func TestConverterProvenanceIsRequiredAndEmbeddedForQualification(t *testing.T) {
	prof := profile.Loaded{Identity: profile.Identity{
		CanonicalCommit:              "1111111111111111111111111111111111111111",
		FlatSchemaFamilySHA:          "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		AssessmentExecutionFamilySHA: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
	}}
	valid := map[string]any{
		"format": "scap-ng-converter-provenance", "format_version": "1", "provenance_id": strings.Repeat("1", 64),
		"converter": map[string]any{"commit": strings.Repeat("2", 40), "tree_state": "clean", "tree_digest": strings.Repeat("3", 64), "status_sha256": strings.Repeat("4", 64),
			"executable": map[string]any{"sha256": strings.Repeat("5", 64)}, "run_receipt": map[string]any{"sha256": strings.Repeat("6", 64)}},
		"output": map[string]any{"tree_sha256": strings.Repeat("7", 64)},
		"schema": map[string]any{"commit": prof.Identity.CanonicalCommit, "assessment_execution_family_sha256": prof.Identity.AssessmentExecutionFamilySHA, "flat_schema_family_sha256": prof.Identity.FlatSchemaFamilySHA},
	}
	if err := validateConverterProvenance(valid, prof); err != nil {
		t.Fatalf("valid provenance rejected: %v", err)
	}
	invalid := map[string]any{}
	for key, value := range valid {
		invalid[key] = value
	}
	invalidConverter := map[string]any{}
	for key, value := range valid["converter"].(map[string]any) {
		invalidConverter[key] = value
	}
	invalidConverter["tree_state"] = "dirty"
	invalid["converter"] = invalidConverter
	if err := validateConverterProvenance(invalid, prof); err == nil {
		t.Fatal("dirty converter provenance accepted")
	}
}
