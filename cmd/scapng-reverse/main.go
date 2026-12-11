// scapng-reverse is an independent conformance probe. It does not import the
// converter or reuse its lowering code. It deliberately reconstructs only the
// XCCDF surface that is available from native/sidecar artifacts and reports
// every omitted source feature instead of treating the result as equivalent.
package main

import (
	"encoding/json"
	"encoding/xml"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const xccdfNamespace = "http://checklists.nist.gov/xccdf/1.2"

type issue struct {
	Kind        string `json:"kind"`
	SourceID    string `json:"source_id,omitempty"`
	Detail      string `json:"detail"`
	Disposition string `json:"disposition"`
}

type packageReport struct {
	Package       string  `json:"package"`
	SourceRules   int     `json:"source_rules"`
	NativeRules   int     `json:"native_rules"`
	EmittedRules  int     `json:"emitted_rules"`
	XMLPath       string  `json:"xml_path"`
	XMLWellFormed bool    `json:"xml_well_formed"`
	Equivalent    bool    `json:"equivalent"`
	Issues        []issue `json:"issues"`
}

type report struct {
	Format   string          `json:"format"`
	Status   string          `json:"status"`
	Packages []packageReport `json:"packages"`
}

func main() {
	input := flag.String("input", "", "converter output directory")
	output := flag.String("output", "", "reverse XML output directory")
	flag.Parse()
	if *input == "" || *output == "" {
		fmt.Fprintln(os.Stderr, "--input and --output are required")
		os.Exit(2)
	}
	if err := os.MkdirAll(*output, 0o755); err != nil {
		fatal(err)
	}
	var packages []string
	err := filepath.WalkDir(*input, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && strings.HasPrefix(d.Name(), "package-") {
			packages = append(packages, path)
			return filepath.SkipDir
		}
		return nil
	})
	if err != nil {
		fatal(err)
	}
	sort.Strings(packages)
	result := report{Format: "scap-ng-tools/independent-reverse-xccdf-probe/1", Status: "incomplete"}
	for _, packageDir := range packages {
		p, err := probePackage(packageDir, *output)
		if err != nil {
			fatal(err)
		}
		result.Packages = append(result.Packages, p)
	}
	if len(result.Packages) > 0 {
		result.Status = "partial_probe"
		all := true
		for _, p := range result.Packages {
			all = all && p.Equivalent
		}
		if all {
			result.Status = "equivalent"
		}
	}
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		fatal(err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(filepath.Join(*output, "reverse-report.json"), data, 0o644); err != nil {
		fatal(err)
	}
}

func probePackage(packageDir, output string) (packageReport, error) {
	var sidecar map[string]any
	matches, _ := filepath.Glob(filepath.Join(packageDir, "compatibility", "xccdf-1.2", "metadata-*.json"))
	if len(matches) == 0 {
		return packageReport{Package: filepath.Base(packageDir), Equivalent: false, Issues: []issue{{Kind: "missing_sidecar", Detail: "no XCCDF compatibility sidecar", Disposition: "blocked"}}}, nil
	}
	sidecarBytes, err := os.ReadFile(matches[0])
	if err != nil {
		return packageReport{}, err
	}
	if err := json.Unmarshal(sidecarBytes, &sidecar); err != nil {
		return packageReport{}, err
	}
	benchmark, _ := sidecar["benchmark"].(map[string]any)
	rules, _ := benchmark["rules"].([]any)
	records := map[string]map[string]any{}
	if raw, ok := sidecar["native_mappings"].([]any); ok {
		for _, item := range raw {
			if m, ok := item.(map[string]any); ok {
				if id, ok := m["source_rule_id"].(string); ok {
					records[id] = m
				}
			}
		}
	}
	converted := make([]map[string]any, 0)
	for _, raw := range rules {
		rule, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		id, _ := rule["id"].(string)
		rec := records[id]
		if rec == nil || rec["native_id"] == nil {
			continue
		}
		converted = append(converted, rule)
	}
	name := filepath.Base(packageDir)
	reverseDir := filepath.Join(output, name)
	if err := os.MkdirAll(reverseDir, 0o755); err != nil {
		return packageReport{}, err
	}
	xmlPath := filepath.Join(reverseDir, "benchmark.xml")
	f, err := os.Create(xmlPath)
	if err != nil {
		return packageReport{}, err
	}
	enc := xml.NewEncoder(f)
	enc.Indent("", "  ")
	if err := emitBenchmark(enc, benchmark, converted); err != nil {
		_ = f.Close()
		return packageReport{}, err
	}
	if err := enc.Flush(); err != nil {
		_ = f.Close()
		return packageReport{}, err
	}
	if err := f.Close(); err != nil {
		return packageReport{}, err
	}
	wellFormed := false
	if data, err := os.ReadFile(xmlPath); err == nil {
		var v any
		wellFormed = xml.Unmarshal(data, &v) == nil
	}
	issues := []issue{}
	if len(converted) != len(rules) {
		issues = append(issues, issue{Kind: "source_rules_not_emitted", Detail: fmt.Sprintf("%d of %d source Rules had no native Rule mapping", len(rules)-len(converted), len(rules)), Disposition: "held"})
	}
	for _, field := range []string{"metadata", "front_matter", "rear_matter", "notices", "references", "profiles", "groups", "values"} {
		if value, ok := sidecar["benchmark"].(map[string]any)[field]; ok && value != nil {
			issues = append(issues, issue{Kind: "metadata_surface_not_reconstructed", Detail: field + " is retained in the sidecar but not projected by this independent probe", Disposition: "expected-noninvertible"})
		}
	}
	issues = append(issues, issue{Kind: "oval_semantics_not_reconstructed", Detail: "The probe emits XCCDF check references but does not synthesize OVAL Definitions/Tests/Objects/States from native Assessments.", Disposition: "unsupported"})
	return packageReport{Package: name, SourceRules: len(rules), NativeRules: len(converted), EmittedRules: len(converted), XMLPath: xmlPath, XMLWellFormed: wellFormed, Equivalent: false, Issues: issues}, nil
}

func emitBenchmark(enc *xml.Encoder, benchmark map[string]any, rules []map[string]any) error {
	id, _ := benchmark["id"].(string)
	version, _ := benchmark["version"].(string)
	start := xml.StartElement{Name: xml.Name{Space: xccdfNamespace, Local: "Benchmark"}, Attr: []xml.Attr{{Name: xml.Name{Local: "id"}, Value: id}}}
	if version != "" {
		start.Attr = append(start.Attr, xml.Attr{Name: xml.Name{Local: "version"}, Value: version})
	}
	if err := enc.EncodeToken(start); err != nil {
		return err
	}
	for _, raw := range titleValues(benchmark["titles"]) {
		if err := enc.EncodeElement(raw, xml.StartElement{Name: xml.Name{Space: xccdfNamespace, Local: "title"}}); err != nil {
			return err
		}
	}
	for _, rule := range rules {
		if err := emitRule(enc, rule); err != nil {
			return err
		}
	}
	return enc.EncodeToken(start.End())
}

func titleValues(value any) []string {
	var out []string
	if list, ok := value.([]any); ok {
		for _, raw := range list {
			if m, ok := raw.(map[string]any); ok {
				if text, ok := m["value"].(string); ok {
					out = append(out, text)
				}
			}
		}
	}
	return out
}

func emitRule(enc *xml.Encoder, rule map[string]any) error {
	id, _ := rule["id"].(string)
	start := xml.StartElement{Name: xml.Name{Space: xccdfNamespace, Local: "Rule"}, Attr: []xml.Attr{{Name: xml.Name{Local: "id"}, Value: id}}}
	for _, attr := range []struct{ key, name string }{{"version", "version"}, {"role", "role"}, {"severity", "severity"}, {"weight", "weight"}} {
		if value, ok := rule[attr.key]; ok {
			start.Attr = append(start.Attr, xml.Attr{Name: xml.Name{Local: attr.name}, Value: fmt.Sprint(value)})
		}
	}
	if err := enc.EncodeToken(start); err != nil {
		return err
	}
	for _, title := range titleValues([]any{map[string]any{"value": ruleTitle(rule)}}) {
		if err := enc.EncodeElement(title, xml.StartElement{Name: xml.Name{Space: xccdfNamespace, Local: "title"}}); err != nil {
			return err
		}
	}
	if refs, ok := rule["check_refs"].([]any); ok && len(refs) > 0 {
		check := xml.StartElement{Name: xml.Name{Space: xccdfNamespace, Local: "check"}}
		if err := enc.EncodeToken(check); err != nil {
			return err
		}
		for _, raw := range refs {
			if m, ok := raw.(map[string]any); ok {
				attrs := []xml.Attr{}
				for _, a := range []struct{ key, name string }{{"system", "system"}, {"selector", "selector"}, {"name", "name"}, {"href", "href"}} {
					if value, ok := m[a.key].(string); ok && value != "" {
						attrs = append(attrs, xml.Attr{Name: xml.Name{Local: a.name}, Value: value})
					}
				}
				if err := enc.EncodeToken(xml.StartElement{Name: xml.Name{Space: xccdfNamespace, Local: "check-content-ref"}, Attr: attrs}); err != nil {
					return err
				}
				if err := enc.EncodeToken(xml.EndElement{Name: xml.Name{Space: xccdfNamespace, Local: "check-content-ref"}}); err != nil {
					return err
				}
			}
		}
		if err := enc.EncodeToken(check.End()); err != nil {
			return err
		}
	}
	return enc.EncodeToken(start.End())
}

func ruleTitle(rule map[string]any) string {
	if titles, ok := rule["titles"].([]any); ok && len(titles) > 0 {
		if m, ok := titles[0].(map[string]any); ok {
			if v, ok := m["value"].(string); ok {
				return v
			}
		}
	}
	return ""
}

func fatal(err error) { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
