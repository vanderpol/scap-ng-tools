// scapng-results-probe emits a synthetic XCCDF 1.2 TestResult projection from
// converter compatibility sidecars. It is deliberately not an RI exporter:
// every rule result is notchecked, and the report records native-linkage gaps
// instead of fabricating PASS/FAIL or scanner evidence.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

const xccdfNamespace = "http://checklists.nist.gov/xccdf/1.2"

// The fixed time makes this probe deterministic. It is not an execution
// timestamp and must not be interpreted as an RI execution receipt.
const syntheticEndTime = "2026-12-13T00:00:00Z"

type validation struct {
	Tool        string `json:"tool"`
	Status      string `json:"status"`
	ExitCode    int    `json:"exit_code,omitempty"`
	Diagnostics string `json:"diagnostics,omitempty"`
}

type packageReport struct {
	Package                   string      `json:"package"`
	XMLPath                   string      `json:"xml_path"`
	TestResultPath            string      `json:"test_result_path"`
	SourceBenchmarkID         string      `json:"source_benchmark_id"`
	SourceRules               int         `json:"source_rules"`
	RuleResults               int         `json:"rule_results"`
	RulesWithoutNativeMapping int         `json:"rules_without_native_mapping"`
	XMLWellFormed             bool        `json:"xml_well_formed"`
	StructuralValidation      string      `json:"structural_validation"`
	XCCDFValidation           *validation `json:"xccdf_validation,omitempty"`
	TestResultValidation      *validation `json:"test_result_validation,omitempty"`
	ResultStatus              string      `json:"result_status"`
	Qualification             string      `json:"qualification"`
}

type report struct {
	Format              string          `json:"format"`
	Status              string          `json:"status"`
	Packages            []packageReport `json:"packages"`
	AllNotChecked       bool            `json:"all_results_notchecked"`
	RuntimeEvidence     string          `json:"runtime_evidence"`
	ComplianceEvidence  string          `json:"compliance_evidence"`
	SourceLinkageStatus string          `json:"source_linkage_status"`
}

func main() {
	input := flag.String("input", "", "converter output directory")
	output := flag.String("output", "", "synthetic result output directory")
	validator := flag.String("xccdf-validator", "", "optional XCCDF validator executable (for example /usr/bin/oscap)")
	flag.Parse()
	if *input == "" || *output == "" {
		fmt.Fprintln(os.Stderr, "--input and --output are required")
		os.Exit(2)
	}
	if err := os.MkdirAll(*output, 0o755); err != nil {
		fatal(err)
	}
	packages, err := packageDirs(*input)
	if err != nil {
		fatal(err)
	}
	result := report{
		Format:              "scap-ng-tools/synthetic-xccdf-1.2-results-probe/1",
		Status:              "incomplete",
		AllNotChecked:       true,
		RuntimeEvidence:     "not_run",
		ComplianceEvidence:  "not_generated",
		SourceLinkageStatus: "sidecar_linkage_only",
	}
	for _, packageDir := range packages {
		item, err := projectPackage(packageDir, *output, *validator)
		if err != nil {
			fatal(err)
		}
		result.Packages = append(result.Packages, item)
	}
	result.Status = probeStatus(result.Packages)
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		fatal(err)
	}
	if err := os.WriteFile(filepath.Join(*output, "results-probe-report.json"), append(data, '\n'), 0o644); err != nil {
		fatal(err)
	}
}

func probeStatus(packages []packageReport) string {
	if len(packages) == 0 {
		return "incomplete"
	}
	for _, item := range packages {
		if item.XCCDFValidation != nil && item.XCCDFValidation.Status != "valid" {
			return "synthetic_notchecked_probe_with_schema_hold"
		}
	}
	return "synthetic_notchecked_probe"
}

func packageDirs(input string) ([]string, error) {
	var packages []string
	err := filepath.WalkDir(input, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() && strings.HasPrefix(entry.Name(), "package-") {
			packages = append(packages, path)
			return filepath.SkipDir
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(packages)
	return packages, nil
}

func projectPackage(packageDir, output, validator string) (packageReport, error) {
	matches, err := filepath.Glob(filepath.Join(packageDir, "compatibility", "xccdf-1.2", "metadata-*.json"))
	if err != nil || len(matches) == 0 {
		return packageReport{Package: filepath.Base(packageDir), ResultStatus: "notchecked", Qualification: "blocked_missing_sidecar"}, nil
	}
	sidecarBytes, err := os.ReadFile(matches[0])
	if err != nil {
		return packageReport{}, err
	}
	var sidecar map[string]any
	if err := json.Unmarshal(sidecarBytes, &sidecar); err != nil {
		return packageReport{}, err
	}
	benchmark, _ := sidecar["benchmark"].(map[string]any)
	benchmarkID, _ := benchmark["id"].(string)
	rules, _ := benchmark["rules"].([]any)
	mappings := map[string]bool{}
	if raw, ok := sidecar["native_mappings"].([]any); ok {
		for _, item := range raw {
			mapping, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if id, ok := mapping["source_rule_id"].(string); ok && mapping["native_id"] != nil {
				mappings[id] = true
			}
		}
	}
	name := filepath.Base(packageDir)
	resultDir := filepath.Join(output, name)
	if err := os.MkdirAll(resultDir, 0o755); err != nil {
		return packageReport{}, err
	}
	testResultPath := filepath.Join(resultDir, "test-result.xml")
	if err := writeResultXML(testResultPath, sidecar, benchmark, rules); err != nil {
		return packageReport{}, err
	}
	benchmarkResultPath := filepath.Join(resultDir, "benchmark-with-test-result.xml")
	sourceTree, _ := sidecar["source_tree"].(map[string]any)
	if err := writeBenchmarkResultXML(benchmarkResultPath, sourceTree, sidecar, benchmark, rules); err != nil {
		return packageReport{}, err
	}
	data, err := os.ReadFile(benchmarkResultPath)
	if err != nil {
		return packageReport{}, err
	}
	var parsed any
	wellFormed := xml.Unmarshal(data, &parsed) == nil
	structural := "failed"
	if wellFormed && syntheticResultShape(data, len(rules)) {
		structural = "passed_notchecked_only"
	}
	var external *validation
	var testResultExternal *validation
	if validator != "" {
		// The Benchmark wrapper is the independent XCCDF validation surface:
		// it validates the nested TestResult against the authoritative XCCDF
		// content model. Validate the standalone result separately because
		// OpenSCAP's command-line surface may apply Benchmark-only policy to it.
		external = validateXML(validator, benchmarkResultPath)
		testResultExternal = validateXML(validator, testResultPath)
	}
	qualification := "synthetic linkage probe; no RI execution or compliance result"
	if external != nil && external.Status != "valid" {
		qualification += "; XCCDF TestResult schema validation hold"
	}
	return packageReport{
		Package:                   name,
		XMLPath:                   benchmarkResultPath,
		TestResultPath:            testResultPath,
		SourceBenchmarkID:         benchmarkID,
		SourceRules:               len(rules),
		RuleResults:               len(rules),
		RulesWithoutNativeMapping: len(rules) - len(mappings),
		XMLWellFormed:             wellFormed,
		StructuralValidation:      structural,
		XCCDFValidation:           external,
		TestResultValidation:      testResultExternal,
		ResultStatus:              "notchecked",
		Qualification:             qualification,
	}, nil
}

func writeBenchmarkResultXML(path string, sourceTree, sidecar, benchmark map[string]any, rules []any) error {
	if sourceTree == nil || sourceTree["name"] != "Benchmark" {
		return fmt.Errorf("compatibility sidecar has no XCCDF Benchmark subtree")
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := xml.NewEncoder(f)
	enc.Indent("", "  ")
	start := nodeStart(sourceTree)
	if err := enc.EncodeToken(start); err != nil {
		return err
	}
	if err := emitNodeContents(enc, sourceTree); err != nil {
		return err
	}
	if err := emitSyntheticTestResult(enc, sidecar, benchmark, rules); err != nil {
		return err
	}
	if err := enc.EncodeToken(start.End()); err != nil {
		return err
	}
	return enc.Flush()
}

func writeResultXML(path string, sidecar, benchmark map[string]any, rules []any) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := xml.NewEncoder(f)
	enc.Indent("", "  ")
	benchmarkID, _ := benchmark["id"].(string)
	id := "xccdf_scapng_testresult_" + shortHash(benchmarkID+"\x00"+fmt.Sprint(sidecar["source_sha256"]))
	root := xml.StartElement{Name: xml.Name{Space: xccdfNamespace, Local: "TestResult"}, Attr: []xml.Attr{
		{Name: xml.Name{Local: "id"}, Value: id},
		{Name: xml.Name{Local: "end-time"}, Value: syntheticEndTime},
		{Name: xml.Name{Local: "test-system"}, Value: "scapng-go-results-probe"},
	}}
	if err := enc.EncodeToken(root); err != nil {
		return err
	}
	if err := emitSyntheticTestResultBody(enc, sidecar, benchmark, rules); err != nil {
		return err
	}
	if err := enc.EncodeToken(root.End()); err != nil {
		return err
	}
	return enc.Flush()
}

func emitSyntheticTestResult(enc *xml.Encoder, sidecar, benchmark map[string]any, rules []any) error {
	root := xml.StartElement{Name: xml.Name{Space: xccdfNamespace, Local: "TestResult"}, Attr: []xml.Attr{
		{Name: xml.Name{Local: "id"}, Value: "xccdf_scapng_testresult_" + shortHash(fmt.Sprint(benchmark["id"])+"\x00"+fmt.Sprint(sidecar["source_sha256"]))},
		{Name: xml.Name{Local: "end-time"}, Value: syntheticEndTime},
		{Name: xml.Name{Local: "test-system"}, Value: "scapng-go-results-probe"},
	}}
	if err := enc.EncodeToken(root); err != nil {
		return err
	}
	if err := emitSyntheticTestResultBody(enc, sidecar, benchmark, rules); err != nil {
		return err
	}
	return enc.EncodeToken(root.End())
}

func emitSyntheticTestResultBody(enc *xml.Encoder, sidecar, benchmark map[string]any, rules []any) error {
	benchmarkID, _ := benchmark["id"].(string)
	href, _ := sidecar["source_path"].(string)
	benchmarkRef := xml.StartElement{Name: xml.Name{Space: xccdfNamespace, Local: "benchmark"}, Attr: []xml.Attr{{Name: xml.Name{Local: "href"}, Value: href}, {Name: xml.Name{Local: "id"}, Value: benchmarkID}}}
	if err := enc.EncodeToken(benchmarkRef); err != nil {
		return err
	}
	if err := enc.EncodeToken(benchmarkRef.End()); err != nil {
		return err
	}
	if profiles, ok := benchmark["profiles"].([]any); ok && len(profiles) > 0 {
		if profile, ok := profiles[0].(map[string]any); ok {
			if profileID, ok := profile["id"].(string); ok && profileID != "" {
				profileElement := xml.StartElement{Name: xml.Name{Space: xccdfNamespace, Local: "profile"}, Attr: []xml.Attr{{Name: xml.Name{Local: "idref"}, Value: profileID}}}
				if err := enc.EncodeToken(profileElement); err != nil {
					return err
				}
				if err := enc.EncodeToken(profileElement.End()); err != nil {
					return err
				}
			}
		}
	}
	if err := enc.EncodeElement("synthetic-not-run-target", xml.StartElement{Name: xml.Name{Space: xccdfNamespace, Local: "target"}}); err != nil {
		return err
	}
	for _, raw := range rules {
		rule, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		ruleID, _ := rule["id"].(string)
		if ruleID == "" {
			continue
		}
		attrs := []xml.Attr{{Name: xml.Name{Local: "idref"}, Value: ruleID}}
		for _, field := range []struct{ key, name string }{{"role", "role"}, {"severity", "severity"}, {"weight", "weight"}, {"version", "version"}} {
			if value, ok := rule[field.key].(string); ok && value != "" {
				attrs = append(attrs, xml.Attr{Name: xml.Name{Local: field.name}, Value: value})
			}
		}
		ruleResult := xml.StartElement{Name: xml.Name{Space: xccdfNamespace, Local: "rule-result"}, Attr: attrs}
		if err := enc.EncodeToken(ruleResult); err != nil {
			return err
		}
		if err := enc.EncodeElement("notchecked", xml.StartElement{Name: xml.Name{Space: xccdfNamespace, Local: "result"}}); err != nil {
			return err
		}
		if err := enc.EncodeToken(ruleResult.End()); err != nil {
			return err
		}
	}
	return nil
}

func nodeStart(node map[string]any) xml.StartElement {
	name, _ := node["name"].(string)
	namespace, _ := node["namespace"].(string)
	if namespace == "" {
		namespace = xccdfNamespace
	}
	start := xml.StartElement{Name: xml.Name{Space: namespace, Local: name}}
	if attrs, ok := node["attributes"].([]any); ok {
		for _, raw := range attrs {
			attr, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			attributeName, _ := attr["name"].(string)
			attributeValue, _ := attr["value"].(string)
			if attributeName == "" {
				continue
			}
			attributeNamespace, _ := attr["namespace"].(string)
			// encoding/xml cannot faithfully emit source xmlns declarations
			// supplied as ordinary attributes. Element namespaces below provide
			// the required declarations; dropping duplicate declarations avoids
			// invalid _xmlns prefixes in the wrapper.
			if attributeNamespace == "xmlns" || attributeName == "xmlns" {
				continue
			}
			start.Attr = append(start.Attr, xml.Attr{Name: xml.Name{Space: attributeNamespace, Local: attributeName}, Value: attributeValue})
		}
	}
	return start
}

func emitNode(enc *xml.Encoder, node map[string]any) error {
	name, _ := node["name"].(string)
	if name == "" {
		return nil
	}
	start := nodeStart(node)
	if err := enc.EncodeToken(start); err != nil {
		return err
	}
	if err := emitNodeContents(enc, node); err != nil {
		return err
	}
	return enc.EncodeToken(start.End())
}

func emitNodeContents(enc *xml.Encoder, node map[string]any) error {
	if text, ok := node["text"].(string); ok && text != "" {
		if err := enc.EncodeToken(xml.CharData([]byte(text))); err != nil {
			return err
		}
	}
	if children, ok := node["children"].([]any); ok {
		for _, raw := range children {
			child, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			if err := emitNode(enc, child); err != nil {
				return err
			}
		}
	}
	return nil
}

func shortHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])[:16]
}

type syntheticRuleResult struct {
	Result string `xml:"result"`
}

type syntheticTestResult struct {
	RuleResults []syntheticRuleResult `xml:"rule-result"`
}

type syntheticResultDocument struct {
	RuleResults []syntheticRuleResult `xml:"rule-result"`
	TestResults []syntheticTestResult `xml:"TestResult"`
}

func syntheticResultShape(data []byte, expectedRules int) bool {
	var doc syntheticResultDocument
	if err := xml.Unmarshal(data, &doc); err != nil {
		return false
	}
	results := append([]syntheticRuleResult{}, doc.RuleResults...)
	for _, test := range doc.TestResults {
		results = append(results, test.RuleResults...)
	}
	if len(results) != expectedRules || len(results) == 0 {
		return false
	}
	for _, result := range results {
		if result.Result != "notchecked" {
			return false
		}
	}
	return true
}

func validateXML(tool, path string) *validation {
	cmd := exec.Command(tool, "xccdf", "validate", path)
	out, err := cmd.CombinedOutput()
	result := &validation{Tool: tool, Status: "valid", Diagnostics: truncate(string(out))}
	if err == nil {
		return result
	}
	result.Status = "invalid"
	if exitErr, ok := err.(*exec.ExitError); ok {
		result.ExitCode = exitErr.ExitCode()
	}
	return result
}

func truncate(value string) string {
	const limit = 16384
	if len(value) <= limit {
		return value
	}
	return value[:limit] + "\n[diagnostics truncated]"
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}
