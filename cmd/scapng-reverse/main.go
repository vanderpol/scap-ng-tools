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
	sourceTree, _ := sidecar["source_tree"].(map[string]any)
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
	if err := emitBenchmark(enc, benchmark, sourceTree, converted); err != nil {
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
	if value, ok := sidecar["benchmark"].(map[string]any)["groups"]; ok && value != nil {
		issues = append(issues, issue{Kind: "group_membership_not_reconstructed", Detail: "Group records are projected as empty Groups; source Rule membership is retained in the sidecar but not rebuilt", Disposition: "expected-noninvertible"})
	}
	if value, ok := sidecar["benchmark"].(map[string]any)["profiles"]; ok && value != nil {
		issues = append(issues, issue{Kind: "profile_selection_partial", Detail: "Profile selections are projected only when their source Rule was converted", Disposition: "held"})
	}
	if value, ok := sidecar["benchmark"].(map[string]any)["values"]; ok && value != nil {
		issues = append(issues, issue{Kind: "value_content_not_reconstructed", Detail: "Value declarations are not projected by this independent probe", Disposition: "expected-noninvertible"})
	}
	issues = append(issues, issue{Kind: "oval_semantics_not_reconstructed", Detail: "The probe emits XCCDF check references but does not synthesize OVAL Definitions/Tests/Objects/States from native Assessments.", Disposition: "unsupported"})
	issues = append(issues, issue{Kind: "xccdf_schema_validation_unavailable", Detail: "The output is checked for XML well-formedness only; an authoritative XCCDF 1.2 XSD/Schematron was not supplied to this probe.", Disposition: "unqualified"})
	return packageReport{Package: name, SourceRules: len(rules), NativeRules: len(converted), EmittedRules: len(converted), XMLPath: xmlPath, XMLWellFormed: wellFormed, Equivalent: false, Issues: issues}, nil
}

func emitBenchmark(enc *xml.Encoder, benchmark, sourceTree map[string]any, rules []map[string]any) error {
	id, _ := benchmark["id"].(string)
	version, _ := benchmark["version"].(string)
	start := xml.StartElement{Name: xml.Name{Space: xccdfNamespace, Local: "Benchmark"}, Attr: []xml.Attr{{Name: xml.Name{Local: "id"}, Value: id}}}
	if version != "" {
		start.Attr = append(start.Attr, xml.Attr{Name: xml.Name{Local: "version"}, Value: version})
	}
	if err := enc.EncodeToken(start); err != nil {
		return err
	}
	if err := emitStatuses(enc, benchmark["statuses"]); err != nil {
		return err
	}
	for _, raw := range titleValues(benchmark["titles"]) {
		if err := enc.EncodeElement(raw, xml.StartElement{Name: xml.Name{Space: xccdfNamespace, Local: "title"}}); err != nil {
			return err
		}
	}
	if err := emitSourceChildren(enc, sourceTree, "description"); err != nil {
		return err
	}
	if err := emitNodeList(enc, benchmark["notices"]); err != nil {
		return err
	}
	if err := emitNodeList(enc, benchmark["front_matter"]); err != nil {
		return err
	}
	if err := emitNodeList(enc, benchmark["rear_matter"]); err != nil {
		return err
	}
	if err := emitNodeList(enc, benchmark["references"]); err != nil {
		return err
	}
	if versionValue, ok := benchmark["version_value"].(string); ok && versionValue != "" {
		if err := enc.EncodeElement(versionValue, xml.StartElement{Name: xml.Name{Space: xccdfNamespace, Local: "version"}}); err != nil {
			return err
		}
	}
	if err := emitNodeList(enc, benchmark["metadata"]); err != nil {
		return err
	}
	emittedRuleIDs := make(map[string]bool, len(rules))
	for _, rule := range rules {
		if id, ok := rule["id"].(string); ok {
			emittedRuleIDs[id] = true
		}
	}
	if err := emitProfiles(enc, benchmark["profiles"], emittedRuleIDs); err != nil {
		return err
	}
	if err := emitValues(enc, benchmark["values"]); err != nil {
		return err
	}
	for _, group := range groupsFromBenchmark(benchmark["groups"]) {
		if err := emitGroup(enc, group); err != nil {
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

func emitStatuses(enc *xml.Encoder, value any) error {
	list, ok := value.([]any)
	if !ok || len(list) == 0 {
		return nil
	}
	for _, raw := range list {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		attrs := []xml.Attr{}
		if date, ok := m["date"].(string); ok && date != "" {
			attrs = append(attrs, xml.Attr{Name: xml.Name{Local: "date"}, Value: date})
		}
		status, _ := m["value"].(string)
		if err := enc.EncodeElement(status, xml.StartElement{Name: xml.Name{Space: xccdfNamespace, Local: "status"}, Attr: attrs}); err != nil {
			return err
		}
	}
	return nil
}

func emitProfiles(enc *xml.Encoder, value any, emittedRuleIDs map[string]bool) error {
	list, ok := value.([]any)
	if !ok {
		return nil
	}
	for _, raw := range list {
		profile, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		id, _ := profile["id"].(string)
		start := xml.StartElement{Name: xml.Name{Space: xccdfNamespace, Local: "Profile"}, Attr: []xml.Attr{{Name: xml.Name{Local: "id"}, Value: id}}}
		if err := enc.EncodeToken(start); err != nil {
			return err
		}
		title, _ := profile["title"].(string)
		if title == "" {
			title = id
		}
		if err := enc.EncodeElement(title, xml.StartElement{Name: xml.Name{Space: xccdfNamespace, Local: "title"}}); err != nil {
			return err
		}
		if selected, ok := profile["selected_rule_ids"].([]any); ok {
			for _, rawID := range selected {
				if ruleID, ok := rawID.(string); ok && ruleID != "" && emittedRuleIDs[ruleID] {
					selectStart := xml.StartElement{Name: xml.Name{Space: xccdfNamespace, Local: "select"}, Attr: []xml.Attr{{Name: xml.Name{Local: "idref"}, Value: ruleID}, {Name: xml.Name{Local: "selected"}, Value: "true"}}}
					if err := enc.EncodeToken(selectStart); err != nil {
						return err
					}
					if err := enc.EncodeToken(selectStart.End()); err != nil {
						return err
					}
				}
			}
		}
		if err := enc.EncodeToken(start.End()); err != nil {
			return err
		}
	}
	return nil
}

func emitValues(enc *xml.Encoder, value any) error {
	list, ok := value.([]any)
	if !ok {
		return nil
	}
	for _, raw := range list {
		item, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		id, _ := item["id"].(string)
		attrs := []xml.Attr{{Name: xml.Name{Local: "id"}, Value: id}}
		if typ, ok := item["type"].(string); ok && typ != "" {
			attrs = append(attrs, xml.Attr{Name: xml.Name{Local: "type"}, Value: typ})
		}
		start := xml.StartElement{Name: xml.Name{Space: xccdfNamespace, Local: "Value"}, Attr: attrs}
		if err := enc.EncodeToken(start); err != nil {
			return err
		}
		title, _ := item["title"].(string)
		if title != "" {
			if err := enc.EncodeElement(title, xml.StartElement{Name: xml.Name{Space: xccdfNamespace, Local: "title"}}); err != nil {
				return err
			}
		}
		valueStart := xml.StartElement{Name: xml.Name{Space: xccdfNamespace, Local: "value"}}
		if err := enc.EncodeToken(valueStart); err != nil {
			return err
		}
		if err := enc.EncodeToken(valueStart.End()); err != nil {
			return err
		}
		if err := enc.EncodeToken(start.End()); err != nil {
			return err
		}
	}
	return nil
}

func groupsFromBenchmark(value any) []map[string]any {
	list, _ := value.([]any)
	out := make([]map[string]any, 0, len(list))
	for _, raw := range list {
		if group, ok := raw.(map[string]any); ok {
			out = append(out, group)
		}
	}
	return out
}

func emitGroup(enc *xml.Encoder, group map[string]any) error {
	id, _ := group["id"].(string)
	start := xml.StartElement{Name: xml.Name{Space: xccdfNamespace, Local: "Group"}, Attr: []xml.Attr{{Name: xml.Name{Local: "id"}, Value: id}}}
	if err := enc.EncodeToken(start); err != nil {
		return err
	}
	title, _ := group["title"].(string)
	if title != "" {
		if err := enc.EncodeElement(title, xml.StartElement{Name: xml.Name{Space: xccdfNamespace, Local: "title"}}); err != nil {
			return err
		}
	}
	return enc.EncodeToken(start.End())
}

func emitSourceChildren(enc *xml.Encoder, parent map[string]any, wanted string) error {
	children, _ := parent["children"].([]any)
	for _, raw := range children {
		child, ok := raw.(map[string]any)
		if !ok || child["name"] != wanted {
			continue
		}
		if err := emitNode(enc, child); err != nil {
			return err
		}
	}
	return nil
}

func emitNodeList(enc *xml.Encoder, value any) error {
	list, ok := value.([]any)
	if !ok {
		return nil
	}
	for _, raw := range list {
		if node, ok := raw.(map[string]any); ok {
			if err := emitNode(enc, node); err != nil {
				return err
			}
		}
	}
	return nil
}

func emitNode(enc *xml.Encoder, node map[string]any) error {
	name, _ := node["name"].(string)
	if name == "" {
		return nil
	}
	start := xml.StartElement{Name: xml.Name{Space: xccdfNamespace, Local: name}}
	if attrs, ok := node["attributes"].([]any); ok {
		for _, raw := range attrs {
			attr, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			attributeName, _ := attr["name"].(string)
			attributeValue, _ := attr["value"].(string)
			if attributeName != "" {
				start.Attr = append(start.Attr, xml.Attr{Name: xml.Name{Local: attributeName}, Value: attributeValue})
			}
		}
	}
	if err := enc.EncodeToken(start); err != nil {
		return err
	}
	if text, ok := node["text"].(string); ok && text != "" {
		if err := enc.EncodeToken(xml.CharData([]byte(text))); err != nil {
			return err
		}
	}
	if children, ok := node["children"].([]any); ok {
		for _, raw := range children {
			if child, ok := raw.(map[string]any); ok {
				if err := emitNode(enc, child); err != nil {
					return err
				}
			}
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
