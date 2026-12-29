package convert

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/vanderpol/scap-ng-tools/internal/profile"
	"github.com/vanderpol/scap-ng-tools/internal/source"
	nativevalidate "github.com/vanderpol/scap-ng-tools/internal/validate"
)

type Record struct {
	SourceRuleID         string                `json:"source_rule_id"`
	SourceRuleASTSHA256  string                `json:"source_rule_ast_sha256,omitempty"`
	SourceRulePath       string                `json:"source_rule_path,omitempty"`
	SourceBenchmarkID    string                `json:"source_benchmark_id"`
	Status               string                `json:"status"`
	NativeID             *string               `json:"native_id"`
	AssessmentID         *string               `json:"assessment_id,omitempty"`
	NativeSHA256         string                `json:"native_sha256,omitempty"`
	Reason               string                `json:"reason"`
	HoldClass            string                `json:"hold_class,omitempty"`
	SourceCheckIDs       []string              `json:"source_check_ids,omitempty"`
	SourceDefinitionIDs  []string              `json:"source_definition_ids,omitempty"`
	SourceTestIDs        []string              `json:"source_test_ids,omitempty"`
	SourceObjectIDs      []string              `json:"source_object_ids,omitempty"`
	SourceStateIDs       []string              `json:"source_state_ids,omitempty"`
	SourceVariableIDs    []string              `json:"source_variable_ids,omitempty"`
	SelectorTranslations []SelectorTranslation `json:"selector_translations,omitempty"`
}
type Sidecar struct {
	Format         string                `json:"format"`
	Status         string                `json:"status"`
	SourcePath     string                `json:"source_path"`
	SourceSHA256   string                `json:"source_sha256"`
	XMLSHA256      string                `json:"xml_sha256"`
	XMLMembers     []string              `json:"xml_members"`
	SourceDocument source.DocumentInfo   `json:"source_document"`
	SourceEntities []source.SourceEntity `json:"source_entities"`
	// SourceTree is the XCCDF Benchmark subtree, not the full datastream.
	// OVAL/CPE identities remain in SourceEntities and referenced component
	// provenance remains in SourceComponents; do not duplicate the full OVAL
	// AST into every compatibility sidecar.
	SourceTree                 *source.Node             `json:"source_tree,omitempty"`
	SourceComponents           []source.SourceComponent `json:"source_components,omitempty"`
	BenchmarkID                string                   `json:"benchmark_id"`
	BenchmarkVersion           string                   `json:"benchmark_version,omitempty"`
	BenchmarkTitles            []source.Text            `json:"benchmark_titles,omitempty"`
	Benchmark                  source.Benchmark         `json:"benchmark"`
	CompatibilityProfileSHA256 string                   `json:"compatibility_profile_sha256,omitempty"`
	Links                      []source.EntityLink      `json:"links"`
	NativeMappings             []Record                 `json:"native_mappings"`
}
type Result struct {
	SourcePath           string             `json:"source_path"`
	SourceSHA256         string             `json:"source_sha256"`
	Status               string             `json:"status"`
	Reason               string             `json:"reason"`
	Benchmarks           []source.Benchmark `json:"benchmarks"`
	Records              []Record           `json:"records"`
	Sidecars             []Sidecar          `json:"sidecars"`
	NativeDocuments      []NativeDocument   `json:"-"`
	SourceComponentHolds []string           `json:"source_component_holds,omitempty"`
	BenchmarkHolds       []string           `json:"benchmark_holds,omitempty"`
	DurationMS           int64              `json:"-"`
}
type BenchmarkSummary struct {
	ID           string          `json:"id"`
	Version      string          `json:"version,omitempty"`
	VersionValue string          `json:"version_value,omitempty"`
	Titles       []source.Text   `json:"titles,omitempty"`
	Statuses     []source.Status `json:"statuses,omitempty"`
	RuleCount    int             `json:"rule_count"`
	GroupCount   int             `json:"group_count"`
	ProfileCount int             `json:"profile_count"`
	ValueCount   int             `json:"value_count"`
}
type PackageSummary struct {
	SourcePath           string         `json:"source_path"`
	SourceSHA256         string         `json:"source_sha256"`
	Status               string         `json:"status"`
	Reason               string         `json:"reason"`
	BenchmarkCount       int            `json:"benchmark_count"`
	RuleCount            int            `json:"rule_count"`
	EntityCount          int            `json:"source_entity_count"`
	LinkCount            int            `json:"link_count"`
	DurationMS           int64          `json:"duration_ms"`
	NativeCount          int            `json:"native_count"`
	HeldCount            int            `json:"held_count"`
	SourceComponentHolds []string       `json:"source_component_holds,omitempty"`
	BenchmarkHolds       []string       `json:"benchmark_holds,omitempty"`
	HoldClassCounts      map[string]int `json:"hold_class_counts,omitempty"`
}
type InventoryReport struct {
	Format                     string              `json:"format"`
	CompatibilityProfileSHA256 string              `json:"compatibility_profile_sha256,omitempty"`
	SourcePath                 string              `json:"source_path"`
	SourceSHA256               string              `json:"source_sha256"`
	XMLSHA256                  string              `json:"xml_sha256"`
	XMLMembers                 []string            `json:"xml_members"`
	SourceDocument             source.DocumentInfo `json:"source_document"`
	Status                     string              `json:"status"`
	Reason                     string              `json:"reason"`
	Benchmarks                 []BenchmarkSummary  `json:"benchmarks"`
	Records                    []Record            `json:"records"`
}
type RunReport struct {
	Format           string           `json:"format"`
	Tool             string           `json:"tool"`
	Profile          profile.Identity `json:"profile"`
	OVALSchemaRoot   string           `json:"oval_schema_root,omitempty"`
	OVALSchemaCommit string           `json:"oval_schema_commit,omitempty"`
	Inputs           []string         `json:"inputs"`
	Workers          int              `json:"workers"`
	Packages         int              `json:"packages"`
	Status           string           `json:"status"`
	Results          []PackageSummary `json:"results"`
	DurationMS       int64            `json:"duration_ms"`
}

type nativeDocumentValidator interface {
	ValidateKind(kind string, document map[string]any) error
}

type Options struct {
	SourceRoot     string
	OVALSchemaRoot string
	Strict         bool
	InventoryOnly  bool
	// validatorOverride is test-only dependency injection for exercising the
	// complete package pipeline with adversarial validation failures. Normal
	// callers always use the pinned local schemas loaded below.
	validatorOverride nativeDocumentValidator
}

func makeCompatibilitySidecar(p source.Package, b source.Benchmark, status string, links []source.EntityLink, mappings []Record, compatibilityProfileSHA256 string) Sidecar {
	return Sidecar{
		Format:                     "scap-ng-tools/xccdf-1.2-compatibility/3",
		Status:                     status,
		SourcePath:                 p.SourcePath,
		SourceSHA256:               p.SourceSHA256,
		XMLSHA256:                  p.XMLSHA256,
		XMLMembers:                 p.XMLMembers,
		SourceDocument:             p.SourceDocument,
		SourceEntities:             p.SourceEntities,
		SourceTree:                 b.SourceTree,
		SourceComponents:           p.SourceComponents,
		BenchmarkID:                b.ID,
		BenchmarkVersion:           b.Version,
		BenchmarkTitles:            b.Titles,
		Benchmark:                  b,
		CompatibilityProfileSHA256: compatibilityProfileSHA256,
		Links:                      links,
		NativeMappings:             mappings,
	}
}

func Run(paths []string, schema profile.Loaded, out string, workers int) error {
	return RunWithOptions(paths, schema, out, workers, Options{})
}

func RunWithOptions(paths []string, schema profile.Loaded, out string, workers int, options Options) error {
	sort.Strings(paths)
	if workers < 1 {
		workers = 1
	}
	if workers > len(paths) && len(paths) > 0 {
		workers = len(paths)
	}
	if len(paths) == 0 {
		return fmt.Errorf("no SCAP 1.4 ZIP/XML inputs found")
	}
	var validator nativeDocumentValidator = options.validatorOverride
	if validator == nil {
		loadedValidator, err := nativevalidate.LoadNative(schema.Root)
		if err != nil {
			return fmt.Errorf("load pinned native schemas: %w", err)
		}
		validator = loadedValidator
	}
	var ovalDefaults *source.OVALSchemaDefaults
	if options.OVALSchemaRoot != "" {
		if schema.Pin.OVALCommit == "" {
			return fmt.Errorf("profile pin has no OVAL commit for --oval-schema-root")
		}
		loaded, err := source.LoadOVALSchemaDefaults(options.OVALSchemaRoot, schema.Pin.OVALCommit)
		if err != nil {
			return fmt.Errorf("load pinned OVAL schema defaults: %w", err)
		}
		ovalDefaults = &loaded
	}
	deprecatedConstructs := deprecatedConstructNames(schema, ovalDefaults)
	start := time.Now()
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	summaries := make([]PackageSummary, len(paths))
	writeErrors := make([]error, len(paths))
	jobs := make(chan int)
	var wg sync.WaitGroup
	if workers < 1 {
		workers = 1
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				t := time.Now()
				p, err := source.ParsePathWithSources(paths[i], options.SourceRoot)
				if err != nil {
					result := Result{SourcePath: paths[i], Status: "blocked", Reason: err.Error(), DurationMS: time.Since(t).Milliseconds()}
					summaries[i] = summarize(result)
					writeErrors[i] = writePackage(out, i, result)
					continue
				}
				var recs []Record
				var sidecars []Sidecar
				var nativeDocuments []NativeDocument
				var sourceComponentHolds []string
				var benchmarkHolds []string
				for _, component := range p.SourceComponents {
					if !component.Present {
						sourceComponentHolds = append(sourceComponentHolds, "source component unavailable: "+component.Path)
					}
				}
				oval := source.IndexOVAL(p)
				for _, b := range p.Benchmarks {
					nativeBefore := len(nativeDocuments)
					benchmarkInputParameters := map[string]map[string]any{}
					benchmarkRecords := make([]Record, 0, len(b.Rules))
					nativeIDs := map[string]string{}
					var applicability *applicabilityLowering
					applicabilityBlocked := false
					if !options.InventoryOnly {
						var applicabilityErr error
						applicability, applicabilityErr = buildApplicability(p, b, oval, schema.Mappings, ovalDefaults)
						if applicabilityErr != nil {
							benchmarkHolds = append(benchmarkHolds, "Benchmark "+b.ID+" applicability: "+applicabilityErr.Error())
							applicabilityBlocked = true
						} else if applicability != nil {
							benchmarkHolds = append(benchmarkHolds, applicability.Holds...)
							// Validate and append the complete applicability document set
							// before any Rule receives a reference to its catalog or
							// condition. A failed set must not leave dangling refs.
							if validationErr := validateNativeDocuments(applicability.Documents, validator); validationErr != nil {
								benchmarkHolds = append(benchmarkHolds, "Benchmark "+b.ID+" applicability document set validation failed: "+validationErr.Error())
								applicabilityBlocked = true
							} else {
								nativeDocuments = append(nativeDocuments, applicability.Documents...)
							}
						}
					}
					if applicabilityBlocked {
						reason := "applicability document set failed validation; complete Rule/Benchmark native emission suppressed"
						for _, r := range b.Rules {
							refs := sourceRuleRefs(r, oval)
							record := Record{SourceRuleID: r.ID, SourceRuleASTSHA256: source.CanonicalNodeSHA256(r.SourceTree), SourceRulePath: r.SourcePath, SourceBenchmarkID: b.ID, Status: "held", Reason: reason, HoldClass: "native-schema-gap", SourceCheckIDs: refs.CheckIDs, SourceDefinitionIDs: refs.DefinitionIDs, SourceTestIDs: refs.TestIDs, SourceObjectIDs: refs.ObjectIDs, SourceStateIDs: refs.StateIDs, SourceVariableIDs: refs.VariableIDs}
							benchmarkRecords = append(benchmarkRecords, record)
							recs = append(recs, record)
						}
						links := entityLinks(p, b)
						sidecars = append(sidecars, makeCompatibilitySidecar(p, b, "incomplete", links, benchmarkRecords, schema.Identity.CompatibilityProfileSHA256))
						continue
					}
					for _, r := range b.Rules {
						if options.InventoryOnly {
							refs := sourceRuleRefs(r, oval)
							record := Record{SourceRuleID: r.ID, SourceRuleASTSHA256: source.CanonicalNodeSHA256(r.SourceTree), SourceRulePath: r.SourcePath, SourceBenchmarkID: b.ID, Status: "inventory_only", Reason: "inventory-only discovery; native lowering was not attempted", SourceCheckIDs: refs.CheckIDs, SourceDefinitionIDs: refs.DefinitionIDs, SourceTestIDs: refs.TestIDs, SourceObjectIDs: refs.ObjectIDs, SourceStateIDs: refs.StateIDs, SourceVariableIDs: refs.VariableIDs}
							benchmarkRecords = append(benchmarkRecords, record)
							recs = append(recs, record)
							continue
						}
						lowered := LowerRuleWithDefaults(p, b, r, oval, schema.Mappings, ovalDefaults)
						acceptedNative := false
						if len(lowered.Documents) > 0 {
							candidate := append([]NativeDocument(nil), lowered.Documents...)
							if expression := applicabilityRuleExpression(applicability, r.ID); expression != nil {
								if err := applyApplicabilityToRuleDocuments(candidate, r.ID, expression); err != nil {
									lowered.Documents = nil
									lowered.Document = nil
									lowered.NativeIDs = map[string]string{}
									lowered.AssessmentIDs = map[string]string{}
									lowered.Status = "held"
									lowered.Reason = "applicability attachment failed: " + err.Error()
									candidate = nil
								}
							}
							if candidate != nil {
								validationErr := completeRuleDocumentSet(candidate, r.ID)
								if validationErr == nil {
									validationErr = validateNativeDocuments(candidate, validator)
								}
								if validationErr != nil {
									lowered.Documents = nil
									lowered.Document = nil
									lowered.NativeIDs = map[string]string{}
									lowered.AssessmentIDs = map[string]string{}
									lowered.Status = "held"
									lowered.Reason = "atomic Rule/Assessment emission failed: " + validationErr.Error()
								} else {
									nativeDocuments = append(nativeDocuments, candidate...)
									// Input parameters belong to the Benchmark only after the
									// complete Rule/Assessment closure has passed validation.
									// The previous path left this flag false unconditionally,
									// silently dropping required SQL organizational Inputs.
									acceptedNative = true
								}
							}
						}
						var nativeID *string
						var assessmentID *string
						nativeHash := ""
						if id := lowered.NativeIDs[r.ID]; id != "" {
							nativeID = &id
						}
						if id := lowered.AssessmentIDs[r.ID]; id != "" {
							assessmentID = &id
						}
						for _, native := range lowered.Documents {
							if native.Kind == "assessment" || native.Kind == "manual-assessment" {
								nativeHash = native.DocumentSHA256
								break
							}
						}
						for sourceID, id := range lowered.NativeIDs {
							nativeIDs[sourceID] = id
						}
						if acceptedNative {
							for parameterID, parameter := range lowered.InputParameters {
								benchmarkInputParameters[parameterID] = parameter
							}
						}
						if id := lowered.NativeIDs[r.ID]; id != "" {
							nativeID = &id
						}
						refs := sourceRuleRefs(r, oval)
						record := Record{SourceRuleID: r.ID, SourceRuleASTSHA256: source.CanonicalNodeSHA256(r.SourceTree), SourceRulePath: r.SourcePath, SourceBenchmarkID: b.ID, Status: lowered.Status, NativeID: nativeID, AssessmentID: assessmentID, NativeSHA256: nativeHash, Reason: lowered.Reason, HoldClass: holdClass(lowered.Status, lowered.Reason, deprecatedConstructs), SourceCheckIDs: refs.CheckIDs, SourceDefinitionIDs: refs.DefinitionIDs, SourceTestIDs: refs.TestIDs, SourceObjectIDs: refs.ObjectIDs, SourceStateIDs: refs.StateIDs, SourceVariableIDs: refs.VariableIDs, SelectorTranslations: append([]SelectorTranslation(nil), lowered.SelectorTranslations...)}
						benchmarkRecords = append(benchmarkRecords, record)
						recs = append(recs, record)
					}
					if options.InventoryOnly {
						sidecars = append(sidecars, makeCompatibilitySidecar(p, b, "inventory_only", entityLinks(p, b), benchmarkRecords, schema.Identity.CompatibilityProfileSHA256))
						continue
					}
					hasAutomatedAssessments := false
					for _, native := range nativeDocuments[nativeBefore:] {
						if native.Kind == "assessment" {
							hasAutomatedAssessments = true
							break
						}
					}

					benchmarkNative, benchmarkErr := makeNativeBenchmark(b, p.SourceSHA256, nativeIDs, hasAutomatedAssessments, benchmarkInputParameters)
					if benchmarkErr != nil {
						benchmarkHolds = append(benchmarkHolds, "Benchmark "+b.ID+": "+benchmarkErr.Error())
					} else if err := validator.ValidateKind(benchmarkNative.Kind, benchmarkNative.Document); err != nil {
						benchmarkHolds = append(benchmarkHolds, "Benchmark "+b.ID+" native schema validation failed: "+err.Error())
					} else {
						if applicability != nil {
							if err := applyApplicabilityToBenchmarkDocument(benchmarkNative, b, applicability); err != nil {
								benchmarkHolds = append(benchmarkHolds, "Benchmark "+b.ID+" applicability attachment failed: "+err.Error())
							} else if err := validator.ValidateKind(benchmarkNative.Kind, benchmarkNative.Document); err != nil {
								benchmarkHolds = append(benchmarkHolds, "Benchmark "+b.ID+" native schema validation failed after applicability attachment: "+err.Error())
							} else {
								nativeDocuments = append(nativeDocuments, *benchmarkNative)
							}
						} else {
							nativeDocuments = append(nativeDocuments, *benchmarkNative)
						}
					}
					links := entityLinks(p, b)
					applyNativeIDs(links, nativeIDs)
					status := "incomplete"
					if len(nativeDocuments) > nativeBefore {
						status = "partial"
					}
					sidecars = append(sidecars, makeCompatibilitySidecar(p, b, status, links, benchmarkRecords, schema.Identity.CompatibilityProfileSHA256))
				}
				status := "prototype_inventory_only"
				reason := "source AST, identity, provenance, and compatibility sidecar only; no native authoring documents emitted"
				if len(nativeDocuments) > 0 {
					status = "prototype_partial_native"
					reason = "one schema-directed native lowering slice emitted; unresolved source constructs remain held and native/runtime equivalence is not qualified"
				}
				holds := append(append([]string{}, sourceComponentHolds...), benchmarkHolds...)
				if len(holds) > 0 {
					reason += "; " + strings.Join(holds, "; ")
				}
				if closureErr := validateReferenceClosure(nativeDocuments); closureErr != nil {
					closureReason := "package reference closure failed: " + closureErr.Error()
					benchmarkHolds = append(benchmarkHolds, closureReason)
					reason += "; " + closureReason
					nativeDocuments = nil
					for i := range recs {
						if recs[i].Status != "inventory_only" {
							recs[i].Status = "held"
							recs[i].Reason = closureReason
							recs[i].NativeID = nil
							recs[i].AssessmentID = nil
							recs[i].NativeSHA256 = ""
							recs[i].HoldClass = "native-schema-gap"
						}
					}
					for i := range sidecars {
						for j := range sidecars[i].Links {
							sidecars[i].Links[j].NativeID = nil
							sidecars[i].Links[j].Status = "unmapped"
						}
					}
					status = "incomplete"
				}
				result := Result{SourcePath: p.SourcePath, SourceSHA256: p.SourceSHA256, Status: status, Reason: reason, Benchmarks: p.Benchmarks, Records: recs, Sidecars: sidecars, NativeDocuments: nativeDocuments, SourceComponentHolds: sourceComponentHolds, BenchmarkHolds: benchmarkHolds, DurationMS: time.Since(t).Milliseconds()}
				summaries[i] = summarize(result)
				writeErrors[i] = writePackage(out, i, result)
			}
		}()
	}
	for i := range paths {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	for _, err := range writeErrors {
		if err != nil {
			return err
		}
	}
	if options.Strict {
		if err := strictGateError(summaries); err != nil {
			return err
		}
	}
	runStatus := "prototype_inventory_only"
	for _, summary := range summaries {
		if summary.NativeCount > 0 {
			runStatus = "prototype_partial_native"
			break
		}
	}
	run := RunReport{Format: "scap-ng-tools/schema-first-go-converter/1", Tool: "scapng-go", Profile: schema.Identity, Inputs: paths, Workers: workers, Packages: len(paths), Status: runStatus, Results: summaries, DurationMS: time.Since(start).Milliseconds()}
	if ovalDefaults != nil {
		run.OVALSchemaRoot = ovalDefaults.Root
		run.OVALSchemaCommit = ovalDefaults.GitCommit
	}
	if err := writeRun(out, run); err != nil {
		return err
	}
	return nil
}
func applicabilityRuleExpression(applicability *applicabilityLowering, ruleID string) map[string]any {
	if applicability == nil {
		return nil
	}
	return applicability.RuleExpressions[ruleID]
}

func completeRuleDocumentSet(documents []NativeDocument, sourceRuleID string) error {
	hasRule, hasAssessment := false, false
	for _, document := range documents {
		if document.SourceRule != sourceRuleID {
			continue
		}
		switch document.Kind {
		case "rule":
			hasRule = true
		case "assessment", "manual-assessment":
			hasAssessment = true
		}
	}
	if !hasRule || !hasAssessment {
		return fmt.Errorf("source Rule %q did not produce both Rule and Assessment documents", sourceRuleID)
	}
	return nil
}

func validateNativeDocuments(documents []NativeDocument, validator nativeDocumentValidator) error {
	for _, document := range documents {
		if err := validator.ValidateKind(document.Kind, document.Document); err != nil {
			return fmt.Errorf("%s: %w", document.Kind, err)
		}
	}
	return nil
}

func appendValidatedApplicability(target *[]NativeDocument, applicability *applicabilityLowering, validator nativeDocumentValidator) error {
	if applicability == nil {
		return nil
	}
	if err := validateNativeDocuments(applicability.Documents, validator); err != nil {
		return err
	}
	*target = append(*target, applicability.Documents...)
	return nil
}

func countHeldRecords(records []Record) int {
	count := 0
	for _, record := range records {
		if record.Status == "held" {
			count++
		}
	}
	return count
}

func strictGateError(summaries []PackageSummary) error {
	totalHeld := 0
	totalSourceComponents := 0
	totalBenchmarkHolds := 0
	packageCount := 0
	classes := map[string]int{}
	for _, summary := range summaries {
		if summary.HeldCount == 0 && len(summary.SourceComponentHolds) == 0 && len(summary.BenchmarkHolds) == 0 {
			continue
		}
		packageCount++
		totalHeld += summary.HeldCount
		totalSourceComponents += len(summary.SourceComponentHolds)
		totalBenchmarkHolds += len(summary.BenchmarkHolds)
		for class, count := range summary.HoldClassCounts {
			classes[class] += count
		}
	}
	if totalHeld == 0 && totalSourceComponents == 0 && totalBenchmarkHolds == 0 {
		return nil
	}
	classNames := make([]string, 0, len(classes))
	for class := range classes {
		classNames = append(classNames, class)
	}
	sort.Strings(classNames)
	disposition := make([]string, 0, len(classNames))
	for _, class := range classNames {
		disposition = append(disposition, fmt.Sprintf("%s=%d", class, classes[class]))
	}
	detail := fmt.Sprintf("%d source Rules remain held", totalHeld)
	if totalSourceComponents > 0 {
		detail += fmt.Sprintf("; %d source components unavailable", totalSourceComponents)
	}
	if totalBenchmarkHolds > 0 {
		detail += fmt.Sprintf("; %d benchmark holds", totalBenchmarkHolds)
	}
	return fmt.Errorf("strict conversion gate: %s across %d package(s) (%s)", detail, packageCount, strings.Join(disposition, ", "))
}

func deprecatedConstructNames(schema profile.Loaded, ovalDefaults *source.OVALSchemaDefaults) map[string]bool {
	names := map[string]bool{}
	if ovalDefaults != nil {
		for name := range ovalDefaults.DeprecatedConstructs {
			names[name] = true
		}
	}
	for _, mapping := range schema.Mappings {
		for name := range mapping.MigrationCrosswalk.Deprecated {
			names[name] = true
		}
	}
	return names
}

func holdClass(status, reason string, deprecatedConstructs map[string]bool) string {
	if status != "held" {
		return ""
	}
	reason = strings.ToLower(reason)
	// Deprecation names come from the pinned OVAL XSD annotations and the
	// schema-owned mapping crosswalk. Match quoted source tokens so a generic
	// alias such as "wmi" cannot accidentally classify unrelated prose.
	deprecatedNames := make([]string, 0, len(deprecatedConstructs))
	for name := range deprecatedConstructs {
		if name != "" {
			deprecatedNames = append(deprecatedNames, strings.ToLower(name))
		}
	}
	sort.Slice(deprecatedNames, func(i, j int) bool {
		if len(deprecatedNames[i]) != len(deprecatedNames[j]) {
			return len(deprecatedNames[i]) > len(deprecatedNames[j])
		}
		return deprecatedNames[i] < deprecatedNames[j]
	})
	for _, name := range deprecatedNames {
		if strings.Contains(reason, `"`+name+`"`) {
			return "deprecated-source-construct"
		}
	}
	if strings.Contains(reason, "native schema validation failed") {
		return "native-schema-gap"
	}
	if strings.Contains(reason, "check-export") ||
		strings.Contains(reason, "external oval variable") ||
		strings.Contains(reason, "datatype mismatch") {
		return "source-binding-gap"
	}
	if strings.Contains(reason, "source-invalid:") ||
		strings.Contains(reason, "duplicate") ||
		strings.Contains(reason, "no object_ref") ||
		strings.Contains(reason, "has no var_ref") ||
		strings.Contains(reason, "invalid ") ||
		strings.Contains(reason, "source rule") {
		return "source-invalid"
	}
	if strings.Contains(reason, "type guard") ||
		strings.Contains(reason, "numeric lowering") ||
		strings.Contains(reason, "canonical decimal literal") ||
		strings.Contains(reason, "context=") ||
		strings.Contains(reason, "not supported") {
		return "unsupported-source-construct"
	}
	if strings.Contains(reason, "unsupported") ||
		strings.Contains(reason, "not represented") ||
		strings.Contains(reason, "not representable") ||
		strings.Contains(reason, "deprecated") {
		return "unsupported-source-construct"
	}
	// Typed compatibility adaptations are only valid when the pinned profile
	// explicitly admits the source Test/state cardinality. A source OR (or
	// other unprofiled boundary) is therefore a mapping/profile hold, not a
	// converter defect and never a reason to infer a cast.
	if strings.Contains(reason, "requires a profiled") ||
		strings.Contains(reason, "profiled source") {
		return "schema-mapping-gap"
	}
	if strings.Contains(reason, "pinned") ||
		strings.Contains(reason, "mapping") ||
		strings.Contains(reason, "default") ||
		strings.Contains(reason, "collection parameter") {
		return "schema-mapping-gap"
	}
	return "unclassified-hold"
}

func entityLinks(p source.Package, b source.Benchmark) []source.EntityLink {
	links := make([]source.EntityLink, 0, len(p.SourceEntities)+len(b.Rules)+len(b.Groups)+len(b.Profiles)+len(b.Values))
	seen := map[string]bool{}
	add := func(kind, xmlName, namespace, id, version, versionValue, targetKind string) {
		if id == "" {
			return
		}
		key := kind + "\x00" + namespace + "\x00" + id + "\x00" + version + "\x00" + versionValue
		if seen[key] {
			return
		}
		seen[key] = true
		links = append(links, source.EntityLink{SourceKind: kind, SourceXMLName: xmlName, SourceNamespace: namespace, SourceID: id, SourceVersion: version, SourceVersionValue: versionValue, NativeKind: targetKind, NativeID: nil, Status: "unmapped", SourcePath: p.SourcePath, SourceSHA256: p.SourceSHA256, SourceBenchmark: b.ID})
	}
	for _, e := range p.SourceEntities {
		add(entityKind(e.XMLName), e.XMLName, e.Namespace, e.ID, e.Version, e.VersionValue, nativeKind(e.XMLName))
	}
	for _, r := range b.Rules {
		for _, c := range r.CheckRefs {
			id := c.Name
			if id == "" {
				id = c.IDRef
			}
			add("check", "check-content-ref", c.System, id, "", "", "assessment")
		}
	}
	for _, platform := range b.Platforms {
		if idref := source.AttributeValue(platform, "idref"); idref != "" {
			add("platform", "platform", platform.Namespace, idref, "", "", "applicability")
		}
	}
	return links
}

func applyNativeIDs(links []source.EntityLink, nativeIDs map[string]string) {
	for i := range links {
		if id := nativeIDs[links[i].SourceID]; id != "" {
			links[i].NativeID = &id
			links[i].Status = "converted_with_hold"
		}
	}
}

func entityKind(xmlName string) string {
	switch strings.ToLower(xmlName) {
	case "benchmark":
		return "benchmark"
	case "rule":
		return "rule"
	case "group":
		return "group"
	case "profile":
		return "profile"
	case "value":
		return "value"
	case "definition":
		return "definition"
	case "test":
		return "test"
	case "object":
		return "object"
	case "state":
		return "state"
	case "variable":
		return "variable"
	case "questionnaire":
		return "questionnaire"
	default:
		lower := strings.ToLower(xmlName)
		if strings.HasSuffix(lower, "_test") {
			return "test"
		}
		if strings.HasSuffix(lower, "_object") {
			return "object"
		}
		if strings.HasSuffix(lower, "_state") {
			return "state"
		}
		if strings.HasSuffix(lower, "_variable") {
			return "variable"
		}
		return "source-entity"
	}
}

func nativeKind(xmlName string) string {
	switch entityKind(xmlName) {
	case "benchmark":
		return "benchmark"
	case "rule":
		return "rule"
	case "group":
		return "group"
	case "profile":
		return "profile"
	case "value":
		return "input"
	case "definition":
		return "assessment"
	case "test":
		return "test"
	case "questionnaire":
		return "manual-assessment"
	default:
		return "source-dependency"
	}
}

func entityCount(result Result) int {
	if len(result.Sidecars) == 0 {
		return 0
	}
	return len(result.Sidecars[0].SourceEntities)
}

func summarize(result Result) PackageSummary {
	rules, links := 0, 0
	for _, benchmark := range result.Benchmarks {
		rules += len(benchmark.Rules)
	}
	for _, sidecar := range result.Sidecars {
		links += len(sidecar.Links)
	}
	holdCounts := map[string]int{}
	held := 0
	for _, record := range result.Records {
		if record.Status != "held" {
			continue
		}
		held++
		class := record.HoldClass
		if class == "" {
			class = "unclassified-hold"
		}
		holdCounts[class]++
	}
	return PackageSummary{SourcePath: result.SourcePath, SourceSHA256: result.SourceSHA256, Status: result.Status, Reason: result.Reason, BenchmarkCount: len(result.Benchmarks), RuleCount: rules, EntityCount: entityCount(result), LinkCount: links, NativeCount: len(result.NativeDocuments), HeldCount: held, SourceComponentHolds: append([]string{}, result.SourceComponentHolds...), BenchmarkHolds: append([]string{}, result.BenchmarkHolds...), HoldClassCounts: holdCounts, DurationMS: result.DurationMS}
}

func writeRun(out string, run RunReport) error {
	return writeJSONFile(filepath.Join(out, "run.json"), run)
}

func firstSidecarCompatibilityDigest(sidecars []Sidecar) string {
	if len(sidecars) == 0 {
		return ""
	}
	return sidecars[0].CompatibilityProfileSHA256
}

func writePackage(out string, index int, r Result) error {
	name := fmt.Sprintf("package-%03d", index+1)
	dir := filepath.Join(out, name)
	if err := os.MkdirAll(filepath.Join(dir, "compatibility", "xccdf-1.2"), 0o755); err != nil {
		return err
	}
	inventory := InventoryReport{Format: "scap-ng-tools/schema-first-go-converter/inventory/1", CompatibilityProfileSHA256: firstSidecarCompatibilityDigest(r.Sidecars), SourcePath: r.SourcePath, SourceSHA256: r.SourceSHA256, Status: r.Status, Reason: r.Reason, Records: r.Records}
	for _, benchmark := range r.Benchmarks {
		inventory.Benchmarks = append(inventory.Benchmarks, BenchmarkSummary{ID: benchmark.ID, Version: benchmark.Version, VersionValue: benchmark.VersionValue, Titles: benchmark.Titles, Statuses: benchmark.Statuses, RuleCount: len(benchmark.Rules), GroupCount: len(benchmark.Groups), ProfileCount: len(benchmark.Profiles), ValueCount: len(benchmark.Values)})
	}
	if len(r.Sidecars) > 0 {
		inventory.XMLSHA256 = r.Sidecars[0].XMLSHA256
		inventory.XMLMembers = r.Sidecars[0].XMLMembers
		inventory.SourceDocument = r.Sidecars[0].SourceDocument
	}
	if err := writeJSONFile(filepath.Join(dir, "source-inventory.json"), inventory); err != nil {
		return err
	}
	if len(r.NativeDocuments) > 0 {
		if err := os.MkdirAll(filepath.Join(dir, "native"), 0o755); err != nil {
			return err
		}
		for _, native := range r.NativeDocuments {
			if err := writeNativeDocumentPair(filepath.Join(dir, "native"), native); err != nil {
				return fmt.Errorf("write native %s: %w", native.Path, err)
			}
		}
	}
	for j, sidecar := range r.Sidecars {
		path := filepath.Join(dir, "compatibility", "xccdf-1.2", fmt.Sprintf("metadata-%03d.json", j+1))
		if err := writeJSONFile(path, sidecar); err != nil {
			return err
		}
	}
	return nil
}
func writeJSONFile(path string, value any) error {
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if err := enc.Encode(value); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

func DefaultWorkers() int { return runtime.GOMAXPROCS(0) }
func FindInputs(path string) ([]string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return []string{path}, nil
	}
	var out []string
	err = filepath.Walk(path, func(p string, info os.FileInfo, e error) error {
		if e != nil {
			return e
		}
		if info.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(p))
		if ext == ".zip" || ext == ".xml" {
			out = append(out, p)
		}
		return nil
	})
	sort.Strings(out)
	return out, err
}
