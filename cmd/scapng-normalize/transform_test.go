package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type acceptingValidator struct{}

func (acceptingValidator) ValidateKind(string, map[string]any) error { return nil }

func writeNativeFixture(t *testing.T, root, rel string, value string) job {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(value), 0o644); err != nil {
		t.Fatal(err)
	}
	kind, err := kindForPath(path)
	if err != nil {
		t.Fatal(err)
	}
	return job{path: path, rel: rel, kind: kind}
}

func TestApplicabilitySingleChildIsIdentity(t *testing.T) {
	value := map[string]any{"applicability": map[string]any{
		"all_of": []any{map[string]any{"any_of": []any{map[string]any{"condition": "c"}}}},
	}}
	if !simplifyApplicabilityDocument(value) {
		t.Fatal("single-child applicability was not simplified")
	}
	want := map[string]any{"condition": "c"}
	got := value["applicability"].(map[string]any)
	if got["condition"] != want["condition"] || len(got) != 1 {
		t.Fatalf("got simplified expression %#v, want %#v", got, want)
	}
}

func TestApplicabilityDoesNotRewriteAssessmentRequirements(t *testing.T) {
	value := map[string]any{"assessment": map[string]any{"tests": map[string]any{
		"t": map[string]any{"require": map[string]any{"and": []any{map[string]any{"x": "one"}}}},
	}}}
	if simplifyApplicabilityDocument(value) {
		t.Fatal("non-applicability requirement was rewritten")
	}
}

func TestExactAssessmentDeduplicationRewritesReferences(t *testing.T) {
	root := t.TempDir()
	a := writeNativeFixture(t, root, "package-001/native/assessment-a.json", `{"assessment":{"id":"assessment-a","mode":"manual","version":1}}`)
	b := writeNativeFixture(t, root, "package-001/native/assessment-b.json", `{"assessment":{"id":"assessment-b","mode":"manual","version":1}}`)
	r := writeNativeFixture(t, root, "package-001/native/rule-r.json", `{"rule":{"id":"rule-r","assessment_choices":{"source":{"assessment":"assessment-b"}}}}`)
	result, err := applyQualifiedNormalizations([]job{a, b, r}, acceptingValidator{}, "")
	if err != nil {
		t.Fatal(err)
	}
	if result.assessmentsDeduplicated != 1 || !result.removed[b.rel] {
		t.Fatalf("dedup result=%+v", result)
	}
	if result.referencesRewritten != 1 || !result.rewritten[r.rel] {
		t.Fatalf("reference result=%+v", result)
	}
	if !strings.Contains(string(result.bytes[r.rel]), `"assessment": "assessment-a"`) {
		t.Fatalf("rewritten rule did not point at canonical Assessment: %s", result.bytes[r.rel])
	}
}

func TestAssessmentDeduplicationRejectsMetadataDifference(t *testing.T) {
	root := t.TempDir()
	a := writeNativeFixture(t, root, "package-001/native/assessment-a.json", `{"assessment":{"id":"assessment-a","mode":"manual","version":1}}`)
	b := writeNativeFixture(t, root, "package-001/native/assessment-b.json", `{"assessment":{"id":"assessment-b","mode":"manual","version":2}}`)
	result, err := applyQualifiedNormalizations([]job{a, b}, acceptingValidator{}, "")
	if err != nil {
		t.Fatal(err)
	}
	if result.assessmentsDeduplicated != 0 || len(result.removed) != 0 {
		t.Fatalf("metadata-different Assessments were merged: %+v", result)
	}
}

func TestAssessmentDeduplicationIsPackageLocal(t *testing.T) {
	root := t.TempDir()
	a := writeNativeFixture(t, root, "package-001/native/assessment-a.json", `{"assessment":{"id":"assessment-a","mode":"manual","version":1}}`)
	b := writeNativeFixture(t, root, "package-002/native/assessment-b.json", `{"assessment":{"id":"assessment-b","mode":"manual","version":1}}`)
	result, err := applyQualifiedNormalizations([]job{a, b}, acceptingValidator{}, "")
	if err != nil {
		t.Fatal(err)
	}
	if result.assessmentsDeduplicated != 0 {
		t.Fatalf("cross-package Assessment reuse was silently introduced: %+v", result)
	}
}

type applicabilityOutcome string

const (
	outcomeTrue       applicabilityOutcome = "true"
	outcomeFalse      applicabilityOutcome = "false"
	outcomeUnknown    applicabilityOutcome = "unknown"
	outcomeError      applicabilityOutcome = "error"
	outcomeNotChecked applicabilityOutcome = "not_evaluated"
)

// independentApplicabilityEval is intentionally separate from the rewrite
// implementation. It models the identity property over all outcomes carried
// by the qualification boundary, rather than checking only the serialized
// shape of the result.
func independentApplicabilityEval(value any, leaves map[string]applicabilityOutcome) applicabilityOutcome {
	object, ok := value.(map[string]any)
	if !ok {
		return outcomeError
	}
	if id, ok := object["condition"].(string); ok {
		return leaves[id]
	}
	for _, operator := range []string{"all_of", "any_of"} {
		if raw, ok := object[operator].([]any); ok && len(raw) == 1 {
			return independentApplicabilityEval(raw[0], leaves)
		}
	}
	return outcomeError
}

func TestSingleChildApplicabilityPreservesEveryOutcome(t *testing.T) {
	outcomes := []applicabilityOutcome{outcomeTrue, outcomeFalse, outcomeUnknown, outcomeError, outcomeNotChecked}
	for _, expected := range outcomes {
		for _, operator := range []string{"all_of", "any_of"} {
			original := map[string]any{operator: []any{map[string]any{"condition": "leaf"}}}
			simplified, changed := simplifyApplicabilityExpression(original)
			if !changed {
				t.Fatalf("%s was not simplified", operator)
			}
			leaves := map[string]applicabilityOutcome{"leaf": expected}
			before := independentApplicabilityEval(map[string]any{operator: []any{map[string]any{"condition": "leaf"}}}, leaves)
			after := independentApplicabilityEval(simplified, leaves)
			if before != after || after != expected {
				t.Fatalf("%s changed outcome %q to %q", operator, before, after)
			}
		}
	}
}

func TestSameIDJSONYAMLPairIsRetainedWhileDistinctDuplicateIsRemoved(t *testing.T) {
	root := t.TempDir()
	aJSON := writeNativeFixture(t, root, "package-001/native/assessment-a.json", `{"assessment":{"id":"assessment-a","mode":"manual","version":1}}`)
	aYAML := writeNativeFixture(t, root, "package-001/native/assessment-a.yaml", "assessment:\n  id: assessment-a\n  mode: manual\n  version: 1\n")
	b := writeNativeFixture(t, root, "package-001/native/assessment-b.json", `{"assessment":{"id":"assessment-b","mode":"manual","version":1}}`)
	result, err := applyQualifiedNormalizations([]job{aJSON, aYAML, b}, acceptingValidator{}, "")
	if err != nil {
		t.Fatal(err)
	}
	if result.assessmentsDeduplicated != 1 || !result.removed[b.rel] {
		t.Fatalf("unexpected pair/dedup disposition: %+v", result)
	}
	if result.removed[aJSON.rel] || result.removed[aYAML.rel] {
		t.Fatalf("same-ID JSON/YAML pair was removed: %+v", result.removed)
	}
}

func TestNestedApplicabilitySimplificationIsMaterialized(t *testing.T) {
	value := map[string]any{"applicability": map[string]any{
		"all_of": []any{
			map[string]any{"any_of": []any{map[string]any{"condition": "a"}}},
			map[string]any{"condition": "b"},
		},
	}}
	if !simplifyApplicabilityDocument(value) {
		t.Fatal("nested single-child applicability was not reported as changed")
	}
	root := value["applicability"].(map[string]any)
	children := root["all_of"].([]any)
	if got := children[0].(map[string]any)["condition"]; got != "a" {
		t.Fatalf("nested simplification was not materialized: %#v", value)
	}
}

func TestConflictingSameAssessmentIDFailsClosed(t *testing.T) {
	root := t.TempDir()
	a := writeNativeFixture(t, root, "package-001/native/assessment-a.json", `{"assessment":{"id":"assessment-a","mode":"manual","version":1}}`)
	b := writeNativeFixture(t, root, "package-001/native/assessment-a.yaml", "assessment:\n  id: assessment-a\n  mode: manual\n  version: 2\n")
	if _, err := applyQualifiedNormalizations([]job{a, b}, acceptingValidator{}, ""); err == nil || !strings.Contains(err.Error(), "conflicting document bodies") {
		t.Fatalf("conflicting Assessment ID was not rejected: %v", err)
	}
}
