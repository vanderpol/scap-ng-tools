// scapng-diff compares schema-first output with a historical 0.4.1 corpus.
//
// The historical corpus is read-only comparison evidence. This command joins
// records by the original source Benchmark/Rule identity and source archive
// hash; it never imports its native IDs, labels, lowering code, or output
// paths into the candidate. It reports differences and holds rather than
// declaring semantic equivalence.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type candidateMapping struct {
	SourceRuleID        string  `json:"source_rule_id"`
	SourceRuleASTSHA256 string  `json:"source_rule_ast_sha256"`
	SourceRulePath      string  `json:"source_rule_path"`
	Status              string  `json:"status"`
	NativeID            *string `json:"native_id"`
	AssessmentID        *string `json:"assessment_id"`
	NativeSHA256        string  `json:"native_sha256"`
	HoldClass           string  `json:"hold_class"`
	Reason              string  `json:"reason"`
}

type candidateRule struct {
	ID string `json:"id"`
}

type candidateBenchmark struct {
	ID     string          `json:"id"`
	Rules  []candidateRule `json:"rules"`
	Groups []any           `json:"groups"`
}

type candidateSidecar struct {
	Format       string             `json:"format"`
	Status       string             `json:"status"`
	SourceSHA256 string             `json:"source_sha256"`
	XMLSHA256    string             `json:"xml_sha256"`
	BenchmarkID  string             `json:"benchmark_id"`
	Benchmark    candidateBenchmark `json:"benchmark"`
	Mappings     []candidateMapping `json:"native_mappings"`
}

type baselineCoverageRule struct {
	SourceRuleID string `json:"source_rule"`
	SourceHash   string `json:"source_rule_sha256"`
	Status       string `json:"status"`
}

type baselineCoverage struct {
	SourceZIPSHA string                 `json:"source_zip_sha256"`
	SourceXMLSHA string                 `json:"source_xml_sha256"`
	Rules        []baselineCoverageRule `json:"rules"`
}

type baselineTraceRule struct {
	SourceRuleID string `json:"source_rule"`
	SourceHash   string `json:"source_rule_sha256"`
	NativeRule   string `json:"native_rule"`
	Assessment   string `json:"assessment"`
}

type baselineTrace struct {
	SourceBenchmarkID string              `json:"source_benchmark_id"`
	Rules             []baselineTraceRule `json:"rules"`
	OmittedRules      json.RawMessage     `json:"omitted_rules"`
}

type baselineRule struct {
	SourceRuleID string `json:"source_rule_id"`
	SourceHash   string `json:"source_rule_sha256,omitempty"`
	Status       string `json:"status,omitempty"`
	NativeRule   string `json:"historical_native_rule,omitempty"`
	Assessment   string `json:"historical_assessment,omitempty"`
}

type candidatePackage struct {
	Package      string
	SidecarPath  string
	SourceSHA    string
	XMLSHA       string
	BenchmarkID  string
	Rules        []string
	Mappings     map[string]candidateMapping
	DuplicateIDs []string
}

type baselinePackage struct {
	Root         string
	SourceZIPSHA string
	SourceXMLSHA string
	BenchmarkID  string
	Rules        map[string]baselineRule
	DuplicateIDs []string
}

type ruleDiff struct {
	SourceRuleID        string   `json:"source_rule_id"`
	SourceRuleSHA256    string   `json:"historical_source_rule_sha256,omitempty"`
	CandidateRuleASTSHA string   `json:"candidate_source_rule_ast_sha256,omitempty"`
	CandidateRulePath   string   `json:"candidate_source_rule_path,omitempty"`
	CandidateStatus     string   `json:"candidate_status,omitempty"`
	BaselineStatus      string   `json:"historical_status,omitempty"`
	CandidateNativeID   *string  `json:"candidate_native_id,omitempty"`
	CandidateAssessID   *string  `json:"candidate_assessment_id,omitempty"`
	HistoricalNativeID  string   `json:"historical_native_id,omitempty"`
	HistoricalAssessID  string   `json:"historical_assessment_id,omitempty"`
	Classifications     []string `json:"classifications"`
}

type packageDiff struct {
	Package               string         `json:"package"`
	CandidateSidecar      string         `json:"candidate_sidecar"`
	BaselineRoot          string         `json:"historical_baseline,omitempty"`
	CandidateSourceSHA256 string         `json:"candidate_source_sha256"`
	BaselineSourceSHA256  string         `json:"historical_source_sha256,omitempty"`
	SourceSHA256Match     bool           `json:"source_sha256_match"`
	CandidateXMLSHA256    string         `json:"candidate_xml_sha256"`
	BaselineXMLSHA256     string         `json:"historical_xml_sha256,omitempty"`
	BenchmarkID           string         `json:"candidate_benchmark_id"`
	BaselineBenchmarkID   string         `json:"historical_benchmark_id,omitempty"`
	RuleCounts            map[string]int `json:"rule_counts"`
	MissingSourceRuleIDs  []string       `json:"missing_source_rule_ids,omitempty"`
	AddedSourceRuleIDs    []string       `json:"added_source_rule_ids,omitempty"`
	CandidateDuplicateIDs []string       `json:"candidate_duplicate_source_rule_ids,omitempty"`
	BaselineDuplicateIDs  []string       `json:"historical_duplicate_source_rule_ids,omitempty"`
	ClassificationCounts  map[string]int `json:"classification_counts"`
	Rows                  []ruleDiff     `json:"rows"`
	Issues                []string       `json:"issues,omitempty"`
}

type report struct {
	Format              string         `json:"format"`
	Status              string         `json:"status"`
	CandidateRoot       string         `json:"candidate_root"`
	HistoricalRoot      string         `json:"historical_root"`
	JoinContract        string         `json:"join_contract"`
	Packages            []packageDiff  `json:"packages"`
	ClassificationCount map[string]int `json:"classification_counts"`
}

func main() {
	candidate := flag.String("candidate", "", "schema-first converter output directory")
	historical := flag.String("historical", "", "read-only historical 0.4.1 comparison corpus")
	output := flag.String("output", "", "JSON report path; omit to write to stdout")
	flag.Parse()
	if *candidate == "" || *historical == "" {
		fmt.Fprintln(os.Stderr, "--candidate and --historical are required")
		os.Exit(2)
	}
	result, err := compare(*candidate, *historical)
	if err != nil {
		fatal(err)
	}
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		fatal(err)
	}
	data = append(data, '\n')
	if *output == "" || *output == "-" {
		_, _ = os.Stdout.Write(data)
		return
	}
	if err := os.MkdirAll(filepath.Dir(*output), 0o755); err != nil {
		fatal(err)
	}
	if err := os.WriteFile(*output, data, 0o644); err != nil {
		fatal(err)
	}
}

func compare(candidateRoot, historicalRoot string) (report, error) {
	candidatePackages, err := loadCandidate(candidateRoot)
	if err != nil {
		return report{}, err
	}
	baselineBySHA, err := loadHistorical(historicalRoot)
	if err != nil {
		return report{}, err
	}
	result := report{
		Format:              "scap-ng-tools/schema-first-differential/1",
		Status:              "completed_with_differences",
		CandidateRoot:       candidateRoot,
		HistoricalRoot:      historicalRoot,
		JoinContract:        "source archive SHA-256, then original XCCDF Benchmark/Rule IDs; historical native IDs and pipeline labels are never reused",
		ClassificationCount: map[string]int{},
	}
	for _, candidate := range candidatePackages {
		baseline, ok := baselineBySHA[candidate.SourceSHA]
		diff := comparePackage(candidate, baseline, ok)
		result.Packages = append(result.Packages, diff)
		for key, count := range diff.ClassificationCounts {
			result.ClassificationCount[key] += count
		}
	}
	if len(result.Packages) == 0 {
		result.Status = "incomplete_no_candidate_packages"
	}
	return result, nil
}

func loadCandidate(root string) ([]candidatePackage, error) {
	matches, err := filepath.Glob(filepath.Join(root, "package-*", "compatibility", "xccdf-1.2", "metadata-*.json"))
	if err != nil {
		return nil, err
	}
	sort.Strings(matches)
	out := make([]candidatePackage, 0, len(matches))
	for _, path := range matches {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var sidecar candidateSidecar
		if err := json.Unmarshal(data, &sidecar); err != nil {
			return nil, fmt.Errorf("parse candidate sidecar %s: %w", path, err)
		}
		if sidecar.SourceSHA256 == "" || sidecar.Benchmark.ID == "" {
			return nil, fmt.Errorf("candidate sidecar %s lacks source SHA or Benchmark identity", path)
		}
		if containsPipelineLabel(sidecar.Benchmark.ID) {
			return nil, fmt.Errorf("candidate sidecar %s uses a pipeline label in Benchmark identity %q", path, sidecar.Benchmark.ID)
		}
		seen := map[string]bool{}
		duplicates := []string{}
		ruleIDs := make([]string, 0, len(sidecar.Benchmark.Rules))
		for _, rule := range sidecar.Benchmark.Rules {
			if rule.ID == "" {
				continue
			}
			if containsPipelineLabel(rule.ID) {
				return nil, fmt.Errorf("candidate sidecar %s uses a pipeline label in Rule identity %q", path, rule.ID)
			}
			if seen[rule.ID] {
				duplicates = append(duplicates, rule.ID)
			}
			seen[rule.ID] = true
			ruleIDs = append(ruleIDs, rule.ID)
		}
		mappings := map[string]candidateMapping{}
		for _, mapping := range sidecar.Mappings {
			if mapping.SourceRuleID != "" {
				if containsPipelineLabel(mapping.SourceRuleID) {
					return nil, fmt.Errorf("candidate sidecar %s uses a pipeline label in source Rule identity %q", path, mapping.SourceRuleID)
				}
				if mapping.NativeID != nil && containsPipelineLabel(*mapping.NativeID) {
					return nil, fmt.Errorf("candidate sidecar %s uses a pipeline label in native Rule identity %q", path, *mapping.NativeID)
				}
				mappings[mapping.SourceRuleID] = mapping
			}
		}
		sort.Strings(ruleIDs)
		sort.Strings(duplicates)
		out = append(out, candidatePackage{
			Package:      filepath.Base(filepath.Dir(filepath.Dir(filepath.Dir(path)))),
			SidecarPath:  path,
			SourceSHA:    sidecar.SourceSHA256,
			XMLSHA:       sidecar.XMLSHA256,
			BenchmarkID:  sidecar.Benchmark.ID,
			Rules:        ruleIDs,
			Mappings:     mappings,
			DuplicateIDs: duplicates,
		})
	}
	return out, nil
}

func loadHistorical(root string) (map[string]baselinePackage, error) {
	out := map[string]baselinePackage{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || entry.Name() != "coverage.json" {
			return nil
		}
		coverageData, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var coverage baselineCoverage
		if err := json.Unmarshal(coverageData, &coverage); err != nil {
			return fmt.Errorf("parse historical coverage %s: %w", path, err)
		}
		if coverage.SourceZIPSHA == "" {
			return nil
		}
		tracePath := filepath.Join(filepath.Dir(path), "source-trace.json")
		traceData, err := os.ReadFile(tracePath)
		if err != nil {
			return fmt.Errorf("read historical source trace %s: %w", tracePath, err)
		}
		var trace baselineTrace
		if err := json.Unmarshal(traceData, &trace); err != nil {
			return fmt.Errorf("parse historical source trace %s: %w", tracePath, err)
		}
		pkg := baselinePackage{Root: filepath.Dir(path), SourceZIPSHA: coverage.SourceZIPSHA, SourceXMLSHA: coverage.SourceXMLSHA, BenchmarkID: trace.SourceBenchmarkID, Rules: map[string]baselineRule{}}
		for _, rule := range coverage.Rules {
			if rule.SourceRuleID == "" {
				continue
			}
			if _, exists := pkg.Rules[rule.SourceRuleID]; exists {
				pkg.DuplicateIDs = append(pkg.DuplicateIDs, rule.SourceRuleID)
			}
			pkg.Rules[rule.SourceRuleID] = baselineRule{SourceRuleID: rule.SourceRuleID, SourceHash: rule.SourceHash, Status: rule.Status}
		}
		for _, rule := range trace.Rules {
			if rule.SourceRuleID == "" {
				continue
			}
			item := pkg.Rules[rule.SourceRuleID]
			item.SourceRuleID = rule.SourceRuleID
			if item.SourceHash == "" {
				item.SourceHash = rule.SourceHash
			}
			item.NativeRule = rule.NativeRule
			item.Assessment = rule.Assessment
			if item.Status == "" {
				item.Status = "converted"
			}
			pkg.Rules[rule.SourceRuleID] = item
		}
		for _, id := range rawStringIDs(trace.OmittedRules) {
			if id == "" {
				continue
			}
			if _, exists := pkg.Rules[id]; !exists {
				pkg.Rules[id] = baselineRule{SourceRuleID: id, Status: "blocked"}
			}
		}
		sort.Strings(pkg.DuplicateIDs)
		if previous, exists := out[coverage.SourceZIPSHA]; exists && previous.Root != pkg.Root {
			return fmt.Errorf("historical source SHA %s has multiple baselines: %s and %s", coverage.SourceZIPSHA, previous.Root, pkg.Root)
		}
		out[coverage.SourceZIPSHA] = pkg
		return nil
	})
	return out, err
}

func rawStringIDs(raw json.RawMessage) []string {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var stringsValue []string
	if json.Unmarshal(raw, &stringsValue) == nil {
		return stringsValue
	}
	var objects []map[string]any
	if json.Unmarshal(raw, &objects) == nil {
		var out []string
		for _, object := range objects {
			for _, key := range []string{"source_rule", "source_rule_id", "id"} {
				if value, ok := object[key].(string); ok && value != "" {
					out = append(out, value)
					break
				}
			}
		}
		return out
	}
	return nil
}

func comparePackage(candidate candidatePackage, baseline baselinePackage, hasBaseline bool) packageDiff {
	diff := packageDiff{
		Package:               candidate.Package,
		CandidateSidecar:      candidate.SidecarPath,
		CandidateSourceSHA256: candidate.SourceSHA,
		CandidateXMLSHA256:    candidate.XMLSHA,
		BenchmarkID:           candidate.BenchmarkID,
		RuleCounts:            map[string]int{"candidate": len(candidate.Rules)},
		ClassificationCounts:  map[string]int{},
		CandidateDuplicateIDs: candidate.DuplicateIDs,
	}
	if !hasBaseline {
		diff.Issues = []string{"no historical baseline matched the candidate source archive SHA-256"}
		for _, id := range candidate.Rules {
			row := ruleDiff{SourceRuleID: id, Classifications: []string{"historical-baseline-missing"}}
			diff.Rows = append(diff.Rows, row)
			diff.ClassificationCounts["historical-baseline-missing"]++
		}
		return diff
	}
	diff.BaselineRoot = baseline.Root
	diff.BaselineSourceSHA256 = baseline.SourceZIPSHA
	diff.SourceSHA256Match = candidate.SourceSHA == baseline.SourceZIPSHA
	diff.BaselineXMLSHA256 = baseline.SourceXMLSHA
	diff.BaselineBenchmarkID = baseline.BenchmarkID
	diff.RuleCounts["historical"] = len(baseline.Rules)
	diff.BaselineDuplicateIDs = baseline.DuplicateIDs
	candidateSet := map[string]bool{}
	for _, id := range candidate.Rules {
		candidateSet[id] = true
	}
	baselineSet := map[string]bool{}
	for id := range baseline.Rules {
		baselineSet[id] = true
	}
	for id := range baselineSet {
		if !candidateSet[id] {
			diff.MissingSourceRuleIDs = append(diff.MissingSourceRuleIDs, id)
		}
	}
	for id := range candidateSet {
		if !baselineSet[id] {
			diff.AddedSourceRuleIDs = append(diff.AddedSourceRuleIDs, id)
		}
	}
	sort.Strings(diff.MissingSourceRuleIDs)
	sort.Strings(diff.AddedSourceRuleIDs)
	allIDs := make([]string, 0, len(candidateSet)+len(baselineSet))
	seen := map[string]bool{}
	for id := range candidateSet {
		seen[id] = true
		allIDs = append(allIDs, id)
	}
	for id := range baselineSet {
		if !seen[id] {
			allIDs = append(allIDs, id)
		}
	}
	sort.Strings(allIDs)
	for _, id := range allIDs {
		row := ruleDiff{SourceRuleID: id}
		if old, ok := baseline.Rules[id]; ok {
			row.SourceRuleSHA256, row.BaselineStatus = old.SourceHash, old.Status
			row.HistoricalNativeID, row.HistoricalAssessID = old.NativeRule, old.Assessment
		}
		mapping, candidateExists := candidate.Mappings[id]
		if candidateExists {
			row.CandidateRuleASTSHA, row.CandidateRulePath = mapping.SourceRuleASTSHA256, mapping.SourceRulePath
			row.CandidateStatus, row.CandidateNativeID, row.CandidateAssessID = mapping.Status, mapping.NativeID, mapping.AssessmentID
		}
		if !candidateSet[id] {
			row.Classifications = append(row.Classifications, "source-rule-missing")
		}
		if !baselineSet[id] {
			row.Classifications = append(row.Classifications, "source-rule-added")
		}
		if candidateSet[id] && baselineSet[id] {
			row.Classifications = append(row.Classifications, "source-identity-preserved")
			if row.CandidateStatus != row.BaselineStatus {
				row.Classifications = append(row.Classifications, "conversion-status-diff")
			}
			if !candidateExists {
				row.Classifications = append(row.Classifications, "candidate-mapping-missing")
			}
			if row.CandidateNativeID == nil {
				row.Classifications = append(row.Classifications, "candidate-native-rule-missing")
			}
			if row.HistoricalNativeID != "" && row.CandidateNativeID != nil && *row.CandidateNativeID != row.HistoricalNativeID {
				row.Classifications = append(row.Classifications, "native-id-not-reused-expected")
			}
		}
		if len(row.Classifications) == 0 {
			row.Classifications = append(row.Classifications, "unclassified")
		}
		for _, class := range row.Classifications {
			diff.ClassificationCounts[class]++
		}
		diff.Rows = append(diff.Rows, row)
	}
	if !diff.SourceSHA256Match {
		diff.Issues = append(diff.Issues, "candidate and historical source archive SHA-256 differ")
	}
	if candidate.BenchmarkID != "" && baseline.BenchmarkID != "" && candidate.BenchmarkID != baseline.BenchmarkID {
		diff.Issues = append(diff.Issues, "candidate and historical source Benchmark IDs differ")
	}
	return diff
}

func containsPipelineLabel(value string) bool {
	lower := strings.ToLower(value)
	for _, label := range []string{"direct slice", "inventory", "unverified", "manual", "legacy"} {
		if strings.Contains(lower, label) {
			return true
		}
	}
	return false
}

func fatal(err error) {
	if err == nil {
		err = errors.New("unknown error")
	}
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
