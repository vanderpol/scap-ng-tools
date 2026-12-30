package convert

import (
	"fmt"
	"sort"

	"github.com/vanderpol/scap-ng-tools/internal/profile"
	"github.com/vanderpol/scap-ng-tools/internal/source"
	nativevalidate "github.com/vanderpol/scap-ng-tools/internal/validate"
)

// SourceTestBinding records one source Test and all native Tests emitted for
// it. A one-to-many binding is required for finite Variable Object expansion.
// This is provenance only; source expectations never enter the evaluator.
type SourceTestBinding struct {
	SourceDefinition string   `json:"source_definition"`
	SourceTest       string   `json:"source_test"`
	NativeTest       string   `json:"native_test,omitempty"`
	NativeTests      []string `json:"native_tests"`
	SourceObject     string   `json:"source_object,omitempty"`
	SourceStates     []string `json:"source_states,omitempty"`
}

// StandaloneOVALResult is a source-identity-bound native conversion probe for
// OVAL Self-Assertion files. It is intentionally separate from the XCCDF
// Benchmark package result: standalone OVAL has no XCCDF Rule/Profile policy
// to invent. Runtime execution and expected-result comparison remain external
// qualification stages.
type StandaloneOVALResult struct {
	SourcePath      string
	SourceSHA256    string
	DefinitionCount int
	ConvertedCount  int
	HeldCount       int
	Status          string
	Holds           []string
	// SourceRuleHashes contains canonical hashes of each source Definition
	// node for the external source-to-native crosswalk.
	SourceRuleHashes map[string]string
	// TestBindings is the converter-authored source Test -> native Test
	// crosswalk. Downstream package and qualification stages must consume this
	// identity rather than reconstructing it from titles or iteration order.
	TestBindings []SourceTestBinding
	Documents    []NativeDocument
}

// ConvertStandaloneOVAL converts each source Definition in one standalone
// OVAL 5.x document through the same schema/profile-driven OVAL lowerer used
// by XCCDF-linked Rules. It emits complete native Rule/Assessment pairs or an
// explicit hold; it never adds a direct/observation fallback.
func ConvertStandaloneOVAL(pkg source.Package, schema profile.Loaded, sourceDefaults *source.OVALSchemaDefaults) (StandaloneOVALResult, error) {
	if !source.IsOVALDefinitions(pkg) {
		return StandaloneOVALResult{}, fmt.Errorf("source document %q is not standalone OVAL definitions", pkg.SourceDocument.XMLName)
	}
	validator, err := nativevalidate.LoadNative(schema.Root)
	if err != nil {
		return StandaloneOVALResult{}, fmt.Errorf("load pinned native schemas: %w", err)
	}
	index := source.IndexOVAL(pkg)
	ids := make([]string, 0, len(index.Definitions))
	for id := range index.Definitions {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	result := StandaloneOVALResult{SourcePath: pkg.SourcePath, SourceSHA256: pkg.SourceSHA256, DefinitionCount: len(ids), Status: "converted_with_holds", SourceRuleHashes: make(map[string]string, len(ids))}
	benchmark := source.Benchmark{ID: stableNativeID("oval-source", pkg.SourceSHA256, "-benchmark")}
	for _, id := range ids {
		result.SourceRuleHashes[id] = source.CanonicalNodeSHA256(index.Definitions[id])
		rule := source.Rule{ID: id, Titles: ovalDefinitionTitles(index.Definitions[id]), CheckRefs: []source.CheckRef{{System: "http://oval.mitre.org", Name: id}}}
		lowered := LowerRuleWithDefaults(pkg, benchmark, rule, index, schema.Mappings, sourceDefaults)
		if lowered.Status == "held" || len(lowered.Documents) == 0 {
			result.HeldCount++
			result.Holds = append(result.Holds, id+": "+lowered.Reason)
			continue
		}
		result.TestBindings = append(result.TestBindings, lowered.SourceTestBindings...)
		candidate := append([]NativeDocument(nil), lowered.Documents...)
		if err := completeRuleDocumentSet(candidate, id); err != nil {
			result.HeldCount++
			result.Holds = append(result.Holds, id+": "+err.Error())
			continue
		}
		if err := validateNativeDocuments(candidate, validator); err != nil {
			result.HeldCount++
			result.Holds = append(result.Holds, id+": "+err.Error())
			continue
		}
		result.Documents = append(result.Documents, candidate...)
		result.ConvertedCount++
	}
	if result.HeldCount == 0 {
		result.Status = "converted_unqualified_runtime"
	}
	return result, nil
}

func ovalDefinitionTitles(definition *source.Node) []source.Text {
	if definition == nil {
		return nil
	}
	var titles []source.Text
	for _, title := range source.Children(definition, "title") {
		titles = append(titles, source.Text{Value: source.NodeText(title), Language: source.AttributeValue(title, "lang")})
	}
	return titles
}
