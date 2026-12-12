package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// These fixtures intentionally mirror the historical Python normalizer's
// contract, but assert the 0.4.1-safe identity vocabulary used by Go. They
// are executable parity tests, not a claim that Python's historical IDs are
// valid under the current schema.
func parityAssessmentJSON(id, title, literal, mode string) string {
	if mode == "manual" {
		return `{"assessment":{"id":"` + id + `","version":1,"assessment_title":"` + title + `","mode":"manual","class":"compliance","purpose":"assessment","procedure":"Verify the setting manually.","response":{"type":"compliance","choices":[{"value":"pass","label":"Pass","outcome":"true"},{"value":"fail","label":"Fail","outcome":"false"}],"allow_comment":true,"allow_evidence":true}}}`
	}
	return `{"assessment":{"id":"` + id + `","version":1,"assessment_title":"` + title + `","mode":"automated","class":"compliance","purpose":"assessment","objects":{"files":{"object_title":"files","capability":"unix.file","select":{"path":{"operation":"equals","datatype":"string","value":"` + literal + `"}}}},"states":{},"tests":{"test-file":{"test_title":"file","capability":"unix.file","object":"files","check_existence":"at_least_one_exists","check":"all"}},"evaluate":{"test":"test-file"}}}`
}

func parityRuleJSON(id, assessment, title string) string {
	return `{"rule":{"id":"` + id + `","title":"` + title + `","discussion":"The setting must be configured securely.","identifiers":[{"namespace":"cci","text":"CCI-000001"}],"assessment_choices":{"default":{"assessment":"` + assessment + `"},"automated":{"assessment":"` + assessment + `"}},"default_assessment_choice":"default"}}`
}

func parityBenchmarkJSON(id string) string {
	return `{"benchmark":{"id":"` + id + `","rules":[]}}`
}

func TestPythonParityExactMergeNearDuplicateAndRuleAdvisory(t *testing.T) {
	root := t.TempDir()
	jobs := []job{}
	for _, fixture := range []struct {
		pkg, rid, aid, literal, title string
	}{
		{"package-a", "R1", "R1.automated", "/etc/example", "Ensure /etc/example is configured"},
		{"package-b", "R2", "R2.automated", "/etc/example", "Ensure /etc/example is configured"},
		{"package-c", "R3", "R3.automated", "/etc/other", "Ensure /etc/other is configured"},
	} {
		jobs = append(jobs,
			writeNativeFixture(t, root, fixture.pkg+"/native/assessment-"+fixture.rid+".json", parityAssessmentJSON(fixture.aid, "file", fixture.literal, "automated")),
			writeNativeFixture(t, root, fixture.pkg+"/native/rule-"+fixture.rid+".json", parityRuleJSON(fixture.rid, fixture.aid, fixture.title)),
			writeNativeFixture(t, root, fixture.pkg+"/native/benchmark-"+fixture.pkg+".json", parityBenchmarkJSON(fixture.pkg)),
		)
	}
	result, err := applyAuthoringNormalizations(jobs, acceptingValidator{}, "", authoringOptions{sharedLayout: "flat", advisory: "all", topNear: 50})
	if err != nil {
		t.Fatal(err)
	}
	if result.sharedAssessments != 1 || result.authoringDuplicateAvoided != 1 || result.referencesRewritten != 4 {
		t.Fatalf("exact parity counts: shared=%d avoided=%d rewritten=%d bytes=%v", result.sharedAssessments, result.authoringDuplicateAvoided, result.referencesRewritten, result.bytes)
	}
	if result.nearDuplicateGroups != 1 || len(result.nearDuplicateReview) != 1 || !result.nearDuplicateReview[0].Parameterizable {
		t.Fatalf("near-duplicate parity: groups=%d review=%+v", result.nearDuplicateGroups, result.nearDuplicateReview)
	}
	if len(result.ruleCandidates) != 1 || result.ruleCandidates[0].Classification != "manual_overlap_review_only" {
		t.Fatalf("rule advisory parity: %+v", result.ruleCandidates)
	}
	if !strings.Contains(result.sharedPaths[0], "shared/assessments/file-") || strings.Contains(result.sharedPaths[0], "direct") {
		t.Fatalf("unsafe/non-readable shared path: %q", result.sharedPaths[0])
	}
	if !strings.Contains(string(result.bytes["package-a/native/rule-R1.json"]), "ng-shared-file-") {
		t.Fatal("Rule reference was not rewritten to schema-valid shared identity")
	}
}

func TestPythonParityManualSharedFilenameAndMode(t *testing.T) {
	root := t.TempDir()
	jobs := []job{}
	for _, fixture := range []struct{ pkg, rid, aid string }{{"package-a", "R1", "R1.manual"}, {"package-b", "R2", "R2.manual"}} {
		jobs = append(jobs,
			writeNativeFixture(t, root, fixture.pkg+"/native/manual-assessment-"+fixture.rid+".json", parityAssessmentJSON(fixture.aid, "Manual check", "", "manual")),
			writeNativeFixture(t, root, fixture.pkg+"/native/rule-"+fixture.rid+".json", parityRuleJSON(fixture.rid, fixture.aid, "Manual rule")),
			writeNativeFixture(t, root, fixture.pkg+"/native/benchmark-"+fixture.pkg+".json", parityBenchmarkJSON(fixture.pkg)),
		)
	}
	result, err := applyAuthoringNormalizations(jobs, acceptingValidator{}, "", authoringOptions{sharedLayout: "flat", advisory: "none"})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.sharedPaths) != 1 || !strings.HasSuffix(result.sharedPaths[0], ".manual.assessment.yaml") {
		t.Fatalf("manual shared filename=%v", result.sharedPaths)
	}
	shared := string(result.sharedBytes[result.sharedPaths[0]])
	if !strings.Contains(shared, "mode: manual") || !strings.Contains(shared, "response:") {
		t.Fatalf("manual semantics not retained: %s", shared)
	}
}

func TestPythonParityApplicabilityAssessmentRewriteAndClosure(t *testing.T) {
	root := t.TempDir()
	jobs := []job{}
	for _, fixture := range []struct{ pkg, aid string }{{"package-a", "platform-a"}, {"package-b", "platform-b"}} {
		jobs = append(jobs,
			writeNativeFixture(t, root, fixture.pkg+"/native/assessment-platform.json", parityAssessmentJSON(fixture.aid, "platform", "/etc/platform", "automated")),
			writeNativeFixture(t, root, fixture.pkg+"/native/applicability-platform.json", `{"applicability":{"id":"`+fixture.pkg+`.app","conditions":{"platform":{"assessment":"`+fixture.aid+`"}}}}`),
			writeNativeFixture(t, root, fixture.pkg+"/native/benchmark-"+fixture.pkg+".json", parityBenchmarkJSON(fixture.pkg)),
		)
	}
	result, err := applyAuthoringNormalizations(jobs, acceptingValidator{}, "", authoringOptions{sharedLayout: "flat", advisory: "none"})
	if err != nil {
		t.Fatal(err)
	}
	if result.sharedAssessments != 1 || result.referencesRewritten != 2 || !result.authoringClosureValidated {
		t.Fatalf("applicability parity: %+v", result)
	}
	for _, rel := range []string{"package-a/native/applicability-platform.json", "package-b/native/applicability-platform.json"} {
		if !strings.Contains(string(result.bytes[rel]), "ng-shared-file-") {
			t.Fatalf("applicability reference not rewritten in %s: bytes=%q paths=%v", rel, result.bytes[rel], result.sharedPaths)
		}
	}
}

func TestPythonParityOSSubjectClassificationAndConservativeFamilies(t *testing.T) {
	if family, subject := sharedAssessmentCategory(map[string]any{"tests": map[string]any{"x": map[string]any{"capability": "windows.registry"}}}, nil); family != "windows" || subject != "registry" {
		t.Fatalf("windows classification=%s/%s", family, subject)
	}
	if family, subject := sharedAssessmentCategory(map[string]any{"tests": map[string]any{"x": map[string]any{"capability": "linux.file"}, "y": map[string]any{"capability": "unix.file"}}}, nil); family != "linux" || subject != "files" {
		t.Fatalf("linux/unix classification=%s/%s", family, subject)
	}
	if family, subject := sharedAssessmentCategory(map[string]any{"tests": map[string]any{"x": map[string]any{"capability": "windows.registry"}, "y": map[string]any{"capability": "unix.file"}}}, nil); family != "common" || subject != "other" {
		t.Fatalf("mixed classification=%s/%s", family, subject)
	}
	if family, subject := sharedAssessmentCategory(map[string]any{"mode": "manual"}, map[string]bool{"ms_windows_11": true}); family != "windows" || subject != "manual" {
		t.Fatalf("manual classification=%s/%s", family, subject)
	}
}

func TestPythonParityGroupedLayoutIsStableAndIdempotent(t *testing.T) {
	root := t.TempDir()
	jobs := []job{}
	for _, fixture := range []struct{ pkg, rid, aid string }{{"package-a", "R1", "R1.automated"}, {"package-b", "R2", "R2.automated"}} {
		jobs = append(jobs,
			writeNativeFixture(t, root, fixture.pkg+"/native/assessment-"+fixture.rid+".json", parityAssessmentJSON(fixture.aid, "All local interactive user home directories are 0750 or less", "/home/example", "automated")),
			writeNativeFixture(t, root, fixture.pkg+"/native/rule-"+fixture.rid+".json", parityRuleJSON(fixture.rid, fixture.aid, "All local interactive user home directories are 0750 or less")),
			writeNativeFixture(t, root, fixture.pkg+"/native/benchmark-"+fixture.pkg+".json", parityBenchmarkJSON(fixture.pkg)),
		)
	}
	result, err := applyAuthoringNormalizations(jobs, acceptingValidator{}, "", authoringOptions{sharedLayout: "os-subject", advisory: "none"})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.sharedPaths) != 1 || !strings.Contains(result.sharedPaths[0], "shared/assessments/unix/files/") {
		t.Fatalf("grouped shared path=%v", result.sharedPaths)
	}
	if strings.Contains(result.sharedPaths[0], "windows") || strings.Contains(result.sharedPaths[0], "direct") {
		t.Fatalf("grouped path leaked platform-specific or old label: %v", result.sharedPaths)
	}
}

func TestPythonParityMissingApplicabilityReferenceFailsClosed(t *testing.T) {
	root := t.TempDir()
	jobs := []job{
		writeNativeFixture(t, root, "package-a/native/applicability-platform.json", `{"applicability":{"id":"a.app","conditions":{"platform":{"assessment":"missing-assessment"}}}}`),
		writeNativeFixture(t, root, "package-a/native/benchmark-package-a.json", parityBenchmarkJSON("package-a")),
	}
	_, err := applyAuthoringNormalizations(jobs, acceptingValidator{}, "", authoringOptions{sharedLayout: "flat", advisory: "none"})
	if err == nil || !strings.Contains(err.Error(), "closure") {
		t.Fatalf("missing applicability reference was accepted: %v", err)
	}
}

func TestPythonParityCacheInvalidatesChangedSource(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "package-a/native/assessment-a.json")
	jobA := writeNativeFixture(t, root, "package-a/native/assessment-a.json", parityAssessmentJSON("a", "file", "/etc/a", "automated"))
	cache := filepath.Join(t.TempDir(), "fingerprints.json")
	first, err := applyAuthoringNormalizations([]job{jobA}, acceptingValidator{}, "", authoringOptions{fingerprintCache: cache, advisory: "none"})
	if err != nil || first.cacheMisses != 1 || first.cacheHits != 0 {
		t.Fatalf("first cache result=%+v err=%v", first, err)
	}
	if err := os.WriteFile(path, []byte(parityAssessmentJSON("a", "file", "/etc/b", "automated")), 0o644); err != nil {
		t.Fatal(err)
	}
	jobA.path = path
	second, err := applyAuthoringNormalizations([]job{jobA}, acceptingValidator{}, "", authoringOptions{fingerprintCache: cache, advisory: "none"})
	if err != nil || second.cacheMisses != 1 || second.cacheHits != 0 {
		t.Fatalf("changed source reused stale cache: %+v err=%v", second, err)
	}
}

func copyParityTree(t *testing.T, source, destination string) {
	t.Helper()
	err := filepath.Walk(source, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(source, path)
		if err != nil {
			return err
		}
		target := filepath.Join(destination, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func treeParityBytes(t *testing.T, root string) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		out[filepath.ToSlash(rel)] = data
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestPythonParityAuthoringRewriteIsIdempotentAfterSharedPublication(t *testing.T) {
	source := t.TempDir()
	jobs := []job{
		writeNativeFixture(t, source, "package-a/native/assessment-a.json", parityAssessmentJSON("assessment-a", "file", "/etc/example", "automated")),
		writeNativeFixture(t, source, "package-b/native/assessment-b.json", parityAssessmentJSON("assessment-b", "file", "/etc/example", "automated")),
		writeNativeFixture(t, source, "package-a/native/rule-r1.json", parityRuleJSON("R1", "assessment-a", "Ensure /etc/example is configured")),
		writeNativeFixture(t, source, "package-b/native/rule-r2.json", parityRuleJSON("R2", "assessment-b", "Ensure /etc/example is configured")),
		writeNativeFixture(t, source, "package-a/native/benchmark-package-a.json", parityBenchmarkJSON("package-a")),
		writeNativeFixture(t, source, "package-b/native/benchmark-package-b.json", parityBenchmarkJSON("package-b")),
	}
	first := t.TempDir()
	copyParityTree(t, source, first)
	firstResult, err := applyAuthoringNormalizations(jobs, acceptingValidator{}, first, authoringOptions{sharedLayout: "flat", advisory: "none"})
	if err != nil {
		t.Fatal(err)
	}
	if firstResult.sharedAssessments != 1 || !firstResult.authoringClosureValidated {
		t.Fatalf("first normalization did not publish a closed shared repository: %+v", firstResult)
	}
	sharedJobsRoot, secondJobs, err := discover(first, true)
	if err != nil || sharedJobsRoot != first {
		t.Fatalf("rediscovery failed: root=%q err=%v", sharedJobsRoot, err)
	}
	foundShared := false
	for _, item := range secondJobs {
		if strings.HasPrefix(item.rel, "shared/assessments/") {
			foundShared = true
			if item.kind != "assessment" {
				t.Fatalf("shared document kind=%q for %s", item.kind, item.rel)
			}
		}
	}
	if !foundShared {
		t.Fatal("published shared Assessment was not rediscovered for authoring normalization")
	}
	second := t.TempDir()
	copyParityTree(t, first, second)
	secondResult, err := applyAuthoringNormalizations(secondJobs, acceptingValidator{}, second, authoringOptions{sharedLayout: "flat", advisory: "none"})
	if err != nil {
		t.Fatal(err)
	}
	if secondResult.sharedAssessments != 0 || secondResult.referencesRewritten != 0 || len(secondResult.removed) != 0 || !secondResult.authoringClosureValidated {
		t.Fatalf("second normalization was not idempotent: %+v", secondResult)
	}
	if got, want := treeParityBytes(t, second), treeParityBytes(t, first); len(got) != len(want) {
		t.Fatalf("idempotent trees differ in file count: got=%d want=%d", len(got), len(want))
	} else {
		for path, wantBytes := range want {
			if string(got[path]) != string(wantBytes) {
				t.Fatalf("idempotent tree changed %s\nfirst=%s\nsecond=%s", path, wantBytes, got[path])
			}
		}
	}
}

func TestPythonParityDryRunDoesNotMutateAuthoringRepository(t *testing.T) {
	root := t.TempDir()
	jobs := []job{
		writeNativeFixture(t, root, "package-a/native/assessment-a.json", parityAssessmentJSON("assessment-a", "file", "/etc/example", "automated")),
		writeNativeFixture(t, root, "package-b/native/assessment-b.json", parityAssessmentJSON("assessment-b", "file", "/etc/example", "automated")),
		writeNativeFixture(t, root, "package-a/native/rule-r1.json", parityRuleJSON("R1", "assessment-a", "Ensure /etc/example is configured")),
		writeNativeFixture(t, root, "package-b/native/rule-r2.json", parityRuleJSON("R2", "assessment-b", "Ensure /etc/example is configured")),
		writeNativeFixture(t, root, "package-a/native/benchmark-package-a.json", parityBenchmarkJSON("package-a")),
		writeNativeFixture(t, root, "package-b/native/benchmark-package-b.json", parityBenchmarkJSON("package-b")),
	}
	before := treeParityBytes(t, root)
	result, err := applyAuthoringNormalizations(jobs, acceptingValidator{}, "", authoringOptions{sharedLayout: "flat", advisory: "none"})
	if err != nil {
		t.Fatal(err)
	}
	if result.sharedAssessments != 1 || len(result.sharedBytes) != 1 || len(result.bytes) != 2 {
		t.Fatalf("dry-run did not produce an exact rewrite plan: %+v", result)
	}
	after := treeParityBytes(t, root)
	if len(before) != len(after) {
		t.Fatalf("dry-run changed file count: before=%d after=%d", len(before), len(after))
	}
	for path, want := range before {
		if string(after[path]) != string(want) {
			t.Fatalf("dry-run mutated %s", path)
		}
	}
}

func TestPythonParityFailedAuthoringValidationDoesNotMutateStaging(t *testing.T) {
	root := t.TempDir()
	jobs := []job{
		writeNativeFixture(t, root, "package-a/native/assessment-a.json", parityAssessmentJSON("assessment-a", "file", "/etc/a", "automated")),
		writeNativeFixture(t, root, "package-a/native/assessment-a-duplicate.json", parityAssessmentJSON("assessment-a", "file", "/etc/b", "automated")),
	}
	staging := t.TempDir()
	sentinel := filepath.Join(staging, "sentinel.txt")
	if err := os.WriteFile(sentinel, []byte("preserve me"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := applyAuthoringNormalizations(jobs, acceptingValidator{}, staging, authoringOptions{sharedLayout: "flat", advisory: "none"}); err == nil || !strings.Contains(err.Error(), "conflicting semantic bodies") {
		t.Fatalf("conflicting source was accepted: %v", err)
	}
	data, err := os.ReadFile(sentinel)
	if err != nil || string(data) != "preserve me" {
		t.Fatalf("failed normalization mutated staging sentinel: %q err=%v", data, err)
	}
}
