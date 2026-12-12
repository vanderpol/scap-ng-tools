package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuthoringNormalizationSharesAcrossBenchmarkPackages(t *testing.T) {
	root := t.TempDir()
	common := `{"assessment":{"id":"%s","version":1,"assessment_title":"Audit setting","mode":"manual","class":"compliance"}}`
	a := writeNativeFixture(t, root, "package-001/native/assessment-a.json", sprintf(common, "assessment-a"))
	b := writeNativeFixture(t, root, "package-002/native/assessment-b.json", sprintf(common, "assessment-b"))
	r1 := writeNativeFixture(t, root, "package-001/native/rule-r1.json", `{"rule":{"id":"rule-r1","assessment_choices":{"source":{"assessment":"assessment-a"}}}}`)
	r2 := writeNativeFixture(t, root, "package-002/native/rule-r2.json", `{"rule":{"id":"rule-r2","assessment_choices":{"source":{"assessment":"assessment-b"}}}}`)
	b1 := writeNativeFixture(t, root, "package-001/native/benchmark-b1.json", `{"benchmark":{"id":"benchmark-b1"}}`)
	b2 := writeNativeFixture(t, root, "package-002/native/benchmark-b2.json", `{"benchmark":{"id":"benchmark-b2"}}`)
	result, err := applyAuthoringNormalizations([]job{a, b, r1, r2, b1, b2}, acceptingValidator{}, "", authoringOptions{sharedLayout: "flat"})
	if err != nil {
		t.Fatal(err)
	}
	if result.sharedAssessments != 1 || len(result.sharedPaths) != 1 {
		t.Fatalf("shared result=%+v", result)
	}
	if !result.removed[a.rel] || !result.removed[b.rel] {
		t.Fatalf("local Assessment files were not removed: %+v", result.removed)
	}
	if result.referencesRewritten != 2 {
		t.Fatalf("references rewritten=%d, want 2", result.referencesRewritten)
	}
	shared := string(result.sharedBytes[result.sharedPaths[0]])
	if !strings.Contains(shared, "ng-shared-audit-setting-") {
		t.Fatalf("shared identity is not stable/readable: %s", shared)
	}
	if !strings.Contains(string(result.bytes[r1.rel]), "ng-shared-audit-setting-") || !strings.Contains(string(result.bytes[r2.rel]), "ng-shared-audit-setting-") {
		t.Fatalf("Rule references were not rewritten to shared identity")
	}
	if len(result.sharedProvenance) != 1 || len(result.sharedProvenance[0].Sources) != 2 || len(result.sharedProvenance[0].Consumers) != 2 {
		t.Fatalf("incomplete shared provenance: %+v", result.sharedProvenance)
	}
}

func TestAuthoringFingerprintCacheIsPersistent(t *testing.T) {
	root := t.TempDir()
	a := writeNativeFixture(t, root, "package-001/native/assessment-a.json", `{"assessment":{"id":"assessment-a","mode":"manual","class":"compliance"}}`)
	b := writeNativeFixture(t, root, "package-002/native/assessment-b.json", `{"assessment":{"id":"assessment-b","mode":"manual","class":"compliance"}}`)
	r1 := writeNativeFixture(t, root, "package-001/native/rule-r1.json", `{"rule":{"id":"rule-r1","assessment_choices":{"source":{"assessment":"assessment-a"}}}}`)
	r2 := writeNativeFixture(t, root, "package-002/native/rule-r2.json", `{"rule":{"id":"rule-r2","assessment_choices":{"source":{"assessment":"assessment-b"}}}}`)
	jobs := []job{a, b, r1, r2}
	cache := filepath.Join(t.TempDir(), "fingerprints.json")
	first, err := applyAuthoringNormalizations(jobs, acceptingValidator{}, "", authoringOptions{fingerprintCache: cache})
	if err != nil {
		t.Fatal(err)
	}
	if first.cacheMisses != 2 || first.cacheHits != 0 {
		t.Fatalf("first cache stats=%d/%d", first.cacheHits, first.cacheMisses)
	}
	second, err := applyAuthoringNormalizations(jobs, acceptingValidator{}, "", authoringOptions{fingerprintCache: cache})
	if err != nil {
		t.Fatal(err)
	}
	if second.cacheHits != 2 || second.cacheMisses != 0 {
		t.Fatalf("second cache stats=%d/%d", second.cacheHits, second.cacheMisses)
	}
	if _, err := os.Stat(cache); err != nil {
		t.Fatal(err)
	}
}

func sprintf(format, value string) string {
	return strings.Replace(format, "%s", value, 1)
}

func TestSemanticFingerprintMatchesLanguageNeutralJSON(t *testing.T) {
	assessment := map[string]any{
		"id": "local-id", "version": 1, "assessment_title": "ignored",
		"tests": map[string]any{"t": map[string]any{"test_title": "x < y & z", "value": "<literal>"}},
	}
	got := semanticAssessmentFingerprint(assessment, false)
	const want = "e8d573077923419cfb1dd7ea3f264852730cc1710c7d352602565d89f1cb772f"
	if got != want {
		t.Fatalf("fingerprint=%s, want language-neutral fixture digest %s", got, want)
	}
}

func TestAuthoringDoesNotPromoteOneLogicalSourceRepresentation(t *testing.T) {
	root := t.TempDir()
	aJSON := writeNativeFixture(t, root, "package-001/native/assessment-a.json", `{"assessment":{"id":"assessment-a","version":1,"mode":"manual","class":"compliance"}}`)
	aYAML := writeNativeFixture(t, root, "package-001/native/assessment-a.yaml", "assessment:\n  id: assessment-a\n  version: 1\n  mode: manual\n  class: compliance\n")
	rule := writeNativeFixture(t, root, "package-002/native/rule-r.json", `{"rule":{"id":"rule-r","assessment_choices":{"source":{"assessment":"assessment-a"}}}}`)
	b1 := writeNativeFixture(t, root, "package-001/native/benchmark-b1.json", `{"benchmark":{"id":"benchmark-b1"}}`)
	b2 := writeNativeFixture(t, root, "package-002/native/benchmark-b2.json", `{"benchmark":{"id":"benchmark-b2"}}`)
	result, err := applyAuthoringNormalizations([]job{aJSON, aYAML, rule, b1, b2}, acceptingValidator{}, "", authoringOptions{sharedLayout: "flat", advisory: "none"})
	if err != nil {
		t.Fatal(err)
	}
	if result.sharedAssessments != 0 || result.authoringDuplicateAvoided != 0 {
		t.Fatalf("one logical source was promoted: %+v", result)
	}
	if result.referencesRewritten != 0 {
		t.Fatalf("unexpected rewrite=%d", result.referencesRewritten)
	}
}

func TestAuthoringRejectsAmbiguousRemoteAssessmentIdentity(t *testing.T) {
	root := t.TempDir()
	a1 := writeNativeFixture(t, root, "package-001/native/assessment-a.json", `{"assessment":{"id":"assessment-a","version":1,"mode":"manual","class":"compliance","procedure":"one"}}`)
	a2 := writeNativeFixture(t, root, "package-002/native/assessment-a.json", `{"assessment":{"id":"assessment-a","version":1,"mode":"manual","class":"compliance","procedure":"one"}}`)
	a3 := writeNativeFixture(t, root, "package-003/native/assessment-a.json", `{"assessment":{"id":"assessment-a","version":1,"mode":"manual","class":"compliance","procedure":"two"}}`)
	a4 := writeNativeFixture(t, root, "package-004/native/assessment-a.json", `{"assessment":{"id":"assessment-a","version":1,"mode":"manual","class":"compliance","procedure":"two"}}`)
	r1 := writeNativeFixture(t, root, "package-001/native/rule-r1.json", `{"rule":{"id":"rule-r1","assessment_choices":{"source":{"assessment":"assessment-a"}}}}`)
	r2 := writeNativeFixture(t, root, "package-002/native/rule-r2.json", `{"rule":{"id":"rule-r2","assessment_choices":{"source":{"assessment":"assessment-a"}}}}`)
	r3 := writeNativeFixture(t, root, "package-003/native/rule-r3.json", `{"rule":{"id":"rule-r3","assessment_choices":{"source":{"assessment":"assessment-a"}}}}`)
	r4 := writeNativeFixture(t, root, "package-004/native/rule-r4.json", `{"rule":{"id":"rule-r4","assessment_choices":{"source":{"assessment":"assessment-a"}}}}`)
	r5 := writeNativeFixture(t, root, "package-005/native/rule-r5.json", `{"rule":{"id":"rule-r5","assessment_choices":{"source":{"assessment":"assessment-a"}}}}`)
	b1 := writeNativeFixture(t, root, "package-001/native/benchmark-b1.json", `{"benchmark":{"id":"benchmark-b1"}}`)
	b2 := writeNativeFixture(t, root, "package-002/native/benchmark-b2.json", `{"benchmark":{"id":"benchmark-b2"}}`)
	b3 := writeNativeFixture(t, root, "package-003/native/benchmark-b3.json", `{"benchmark":{"id":"benchmark-b3"}}`)
	b4 := writeNativeFixture(t, root, "package-004/native/benchmark-b4.json", `{"benchmark":{"id":"benchmark-b4"}}`)
	b5 := writeNativeFixture(t, root, "package-005/native/benchmark-b5.json", `{"benchmark":{"id":"benchmark-b5"}}`)
	_, err := applyAuthoringNormalizations([]job{a1, a2, a3, a4, r1, r2, r3, r4, r5, b1, b2, b3, b4, b5}, acceptingValidator{}, "", authoringOptions{sharedLayout: "flat", advisory: "none"})
	if err == nil || !strings.Contains(err.Error(), "ambiguous cross-package Assessment reference") {
		t.Fatalf("ambiguous identity was not rejected: %v", err)
	}
}

func TestSharedIdentityMatchesHistoricalNamingContract(t *testing.T) {
	assessment := map[string]any{
		"assessment_title": "Windows Server 2022 account lockout duration",
		"mode":             "manual",
	}
	labels := map[string]bool{"ms_windows_11": true, "ms_windows_server_2025": true}
	id, path := authoringSharedIdentity(assessment, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", labels, "os-subject", map[string]bool{})
	if id != "ng-shared-windows-account-lockout-duration-01234567" {
		t.Fatalf("id=%q", id)
	}
	if path != "shared/assessments/windows/manual/windows-account-lockout-duration-01234567.manual.assessment.yaml" {
		t.Fatalf("path=%q", path)
	}
}

func TestSemanticDifferencesRetainsScalarTypeDifferences(t *testing.T) {
	diffs := semanticDifferences(map[string]any{"value": int64(1)}, map[string]any{"value": "1"}, 20)
	if len(diffs) != 1 || diffs[0]["kind"] != "type_or_value" {
		t.Fatalf("diffs=%v", diffs)
	}
}

func TestSharedTitleIsPlatformNeutralOnlyAcrossVerifiedFamily(t *testing.T) {
	labels := map[string]bool{"ms_windows_11": true, "ms_windows_server_2025": true}
	got := neutralizeSharedTitle("Windows Server 2022 account lockout duration", labels)
	if got != "Windows account lockout duration" {
		t.Fatalf("title=%q", got)
	}
	mixed := neutralizeSharedTitle("Windows Server 2022 account lockout duration", map[string]bool{"ms_windows_11": true, "rhel_9": true})
	if mixed != "Windows Server 2022 account lockout duration" {
		t.Fatalf("mixed-family title was rewritten: %q", mixed)
	}
}
