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
	"os/exec"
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

type xccdfValidation struct {
	Tool        string `json:"tool"`
	Status      string `json:"status"`
	ExitCode    int    `json:"exit_code,omitempty"`
	Diagnostics string `json:"diagnostics,omitempty"`
}

type packageReport struct {
	Package         string           `json:"package"`
	SourceRules     int              `json:"source_rules"`
	NativeRules     int              `json:"native_rules"`
	EmittedRules    int              `json:"emitted_rules"`
	XMLPath         string           `json:"xml_path"`
	XMLWellFormed   bool             `json:"xml_well_formed"`
	XCCDFValidation *xccdfValidation `json:"xccdf_validation,omitempty"`
	Equivalent      bool             `json:"equivalent"`
	Equivalence     string           `json:"equivalence"`
	Issues          []issue          `json:"issues"`
}

type report struct {
	Format   string          `json:"format"`
	Status   string          `json:"status"`
	Packages []packageReport `json:"packages"`
}

func main() {
	input := flag.String("input", "", "converter output directory")
	output := flag.String("output", "", "reverse XML output directory")
	validator := flag.String("xccdf-validator", "", "optional XCCDF validator executable (for example /usr/bin/oscap)")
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
		p, err := probePackage(packageDir, *output, *validator)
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

func probePackage(packageDir, output, validator string) (packageReport, error) {
	var sidecar map[string]any
	matches, _ := filepath.Glob(filepath.Join(packageDir, "compatibility", "xccdf-1.2", "metadata-*.json"))
	if len(matches) == 0 {
		return packageReport{Package: filepath.Base(packageDir), Equivalent: false, Equivalence: "unsupported", Issues: []issue{{Kind: "missing_sidecar", Detail: "no XCCDF compatibility sidecar", Disposition: "blocked"}}}, nil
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
	if missing := missingSourceComponentPaths(sidecar["source_components"]); len(missing) > 0 {
		issues = append(issues, issue{Kind: "source_components_missing", Detail: fmt.Sprintf("%d referenced source components are unavailable: %s", len(missing), strings.Join(missing, ", ")), Disposition: "held"})
	}
	if len(converted) != len(rules) {
		issues = append(issues, issue{Kind: "source_rules_not_emitted", Detail: fmt.Sprintf("%d of %d source Rules had no native Rule mapping", len(rules)-len(converted), len(rules)), Disposition: "held"})
	}
	emittedIDs := make(map[string]bool, len(converted))
	for _, rule := range converted {
		if id, ok := rule["id"].(string); ok {
			emittedIDs[id] = true
		}
	}
	groups := groupsFromBenchmark(benchmark["groups"])
	missingGroupMembers := 0
	availableProfileIDs := make(map[string]bool, len(emittedIDs)+len(groups))
	for id := range emittedIDs {
		availableProfileIDs[id] = true
	}
	for _, group := range groups {
		if id, ok := group["id"].(string); ok {
			availableProfileIDs[id] = true
		}
		if ruleIDs, ok := group["rule_ids"].([]any); ok {
			for _, rawID := range ruleIDs {
				if id, ok := rawID.(string); ok && !emittedIDs[id] {
					missingGroupMembers++
				}
			}
		}
	}
	if missingGroupMembers > 0 {
		issues = append(issues, issue{Kind: "group_membership_partial", Detail: fmt.Sprintf("%d source Group Rule memberships refer to held or omitted Rules", missingGroupMembers), Disposition: "held"})
	}
	missingProfileSelections := 0
	if profiles, ok := benchmark["profiles"].([]any); ok {
		for _, rawProfile := range profiles {
			profile, ok := rawProfile.(map[string]any)
			if !ok {
				continue
			}
			if selected, ok := profile["selected_rule_ids"].([]any); ok {
				for _, rawID := range selected {
					if id, ok := rawID.(string); ok && !availableProfileIDs[id] {
						missingProfileSelections++
					}
				}
			}
		}
	}
	if missingProfileSelections > 0 {
		issues = append(issues, issue{Kind: "profile_selection_partial", Detail: fmt.Sprintf("%d source Profile selections refer to omitted items", missingProfileSelections), Disposition: "held"})
	}
	appendSourceProjectionIssues(&issues, benchmark, converted, emittedIDs)

	issues = append(issues, issue{Kind: "oval_semantics_not_reconstructed", Detail: "The probe emits XCCDF check references but does not synthesize OVAL Definitions/Tests/Objects/States from native Assessments.", Disposition: "unsupported"})
	var validation *xccdfValidation
	if validator == "" {
		issues = append(issues, issue{Kind: "xccdf_schema_validation_unavailable", Detail: "The output is checked for XML well-formedness only; supply --xccdf-validator (for example /usr/bin/oscap) for independent XCCDF validation.", Disposition: "unqualified"})
	} else {
		validation = validateXCCDF(xmlPath, validator)
		if validation.Status != "valid" {
			detail := fmt.Sprintf("%s reported %s", validation.Tool, validation.Status)
			if validation.Diagnostics != "" {
				detail += ": " + validation.Diagnostics
			}
			disposition := "defect"
			if validation.Status == "unavailable" {
				disposition = "unqualified"
			}
			issues = append(issues, issue{Kind: "xccdf_schema_validation_" + validation.Status, Detail: detail, Disposition: disposition})
		}
	}
	equivalence := equivalenceStatus(validation, issues)
	return packageReport{Package: name, SourceRules: len(rules), NativeRules: len(converted), EmittedRules: len(converted), XMLPath: xmlPath, XMLWellFormed: wellFormed, XCCDFValidation: validation, Equivalent: false, Equivalence: equivalence, Issues: issues}, nil
}

func missingSourceComponentPaths(value any) []string {
	list, ok := value.([]any)
	if !ok {
		return nil
	}
	missing := make([]string, 0)
	for _, raw := range list {
		component, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		present, _ := component["present"].(bool)
		if present {
			continue
		}
		path, _ := component["path"].(string)
		if path != "" {
			missing = append(missing, path)
		}
	}
	sort.Strings(missing)
	return missing
}

func equivalenceStatus(validation *xccdfValidation, issues []issue) string {
	if validation != nil && validation.Status != "valid" {
		return "invalid"
	}
	for _, item := range issues {
		if item.Disposition == "held" || item.Disposition == "blocked" {
			return "unsupported"
		}
	}
	for _, item := range issues {
		if item.Kind == "oval_semantics_not_reconstructed" ||
			strings.HasSuffix(item.Kind, "_not_reconstructed") {
			return "expected-noninvertible"
		}
	}
	return "representable-but-normalized"
}

func appendSourceProjectionIssues(issues *[]issue, benchmark map[string]any, converted []map[string]any, emittedIDs map[string]bool) {
	ruleCount, ruleNames, checkCount, checkNames := 0, map[string]bool{}, 0, map[string]bool{}
	for _, rule := range converted {
		tree, ok := rule["source_tree"].(map[string]any)
		if !ok {
			continue
		}
		metadata := false
		for _, child := range sourceNodeChildren(tree) {
			name, _ := child["name"].(string)
			switch name {
			case "title", "version", "requires", "conflicts":
				continue
			case "check":
				for _, nested := range sourceNodeChildren(child) {
					nestedName, _ := nested["name"].(string)
					if nestedName != "check-content-ref" {
						checkCount++
						checkNames[nestedName] = true
					}
				}
			default:
				metadata = true
				ruleNames[name] = true
			}
		}
		if metadata {
			ruleCount++
		}
	}
	if ruleCount > 0 {
		*issues = append(*issues, issue{Kind: "rule_metadata_not_reconstructed", Detail: fmt.Sprintf("%d emitted source Rules contain metadata children omitted by the reverse surface projection (%s)", ruleCount, sortedNames(ruleNames)), Disposition: "unsupported"})
	}
	if checkCount > 0 {
		*issues = append(*issues, issue{Kind: "check_content_not_reconstructed", Detail: fmt.Sprintf("%d source check child elements are not reconstructed from native Assessments (%s)", checkCount, sortedNames(checkNames)), Disposition: "unsupported"})
	}

	groupCount, groupNames := 0, map[string]bool{}
	if groups, ok := benchmark["groups"].([]any); ok {
		for _, raw := range groups {
			group, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			tree, ok := group["source_tree"].(map[string]any)
			if !ok {
				continue
			}
			metadata := false
			for _, child := range sourceNodeChildren(tree) {
				name, _ := child["name"].(string)
				if name != "title" && name != "Rule" {
					metadata = true
					groupNames[name] = true
				}
			}
			if metadata {
				groupCount++
			}
		}
	}
	if groupCount > 0 {
		*issues = append(*issues, issue{Kind: "group_metadata_not_reconstructed", Detail: fmt.Sprintf("%d source Groups contain children omitted by the reverse surface projection (%s)", groupCount, sortedNames(groupNames)), Disposition: "unsupported"})
	}

	profileCount, profileNames := 0, map[string]bool{}
	if profiles, ok := benchmark["profiles"].([]any); ok {
		for _, raw := range profiles {
			profile, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			tree, ok := profile["source_tree"].(map[string]any)
			if !ok {
				continue
			}
			metadata := false
			for _, child := range sourceNodeChildren(tree) {
				name, _ := child["name"].(string)
				if name == "title" {
					continue
				}
				if name == "select" && sourceNodeAttribute(child, "selected") == "true" && emittedIDs[sourceNodeAttribute(child, "idref")] {
					continue
				}
				metadata = true
				profileNames[name] = true
			}
			if metadata {
				profileCount++
			}
		}
	}
	if profileCount > 0 {
		*issues = append(*issues, issue{Kind: "profile_controls_not_reconstructed", Detail: fmt.Sprintf("%d source Profiles contain controls or metadata omitted by the reverse surface projection (%s)", profileCount, sortedNames(profileNames)), Disposition: "unsupported"})
	}

	valueCount, valueNames := 0, map[string]bool{}
	if values, ok := benchmark["values"].([]any); ok {
		for _, raw := range values {
			value, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			tree, ok := value["source_tree"].(map[string]any)
			if !ok {
				valueCount++
				valueNames["source_tree"] = true
				continue
			}
			metadata := false
			for _, child := range sourceNodeChildren(tree) {
				name, _ := child["name"].(string)
				if name != "title" {
					metadata = true
					valueNames[name] = true
				}
			}
			if metadata {
				valueCount++
			}
		}
	}
	if valueCount > 0 {
		*issues = append(*issues, issue{Kind: "value_content_not_reconstructed", Detail: fmt.Sprintf("%d source Value declarations contain content omitted by the reverse surface projection (%s)", valueCount, sortedNames(valueNames)), Disposition: "unsupported"})
	}
}

func sourceNodeChildren(node map[string]any) []map[string]any {
	var out []map[string]any
	children, _ := node["children"].([]any)
	for _, raw := range children {
		if child, ok := raw.(map[string]any); ok {
			out = append(out, child)
		}
	}
	return out
}

func sourceNodeAttribute(node map[string]any, wanted string) string {
	attrs, _ := node["attributes"].([]any)
	for _, raw := range attrs {
		attr, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		name, _ := attr["name"].(string)
		if name == wanted {
			value, _ := attr["value"].(string)
			return value
		}
	}
	return ""
}

func sortedNames(names map[string]bool) string {
	values := make([]string, 0, len(names))
	for name := range names {
		if name != "" {
			values = append(values, name)
		}
	}
	sort.Strings(values)
	return strings.Join(values, ", ")
}

func validateXCCDF(path, validator string) *xccdfValidation {
	result := &xccdfValidation{Tool: validator, Status: "unavailable"}
	cmd := exec.Command(validator, "xccdf", "validate", path)
	output, err := cmd.CombinedOutput()
	result.Diagnostics = truncateDiagnostics(strings.TrimSpace(string(output)))
	if err == nil {
		result.Status = "valid"
		return result
	}
	if exitErr, ok := err.(*exec.ExitError); ok {
		result.Status = "invalid"
		result.ExitCode = exitErr.ExitCode()
	}
	return result
}

func truncateDiagnostics(value string) string {
	const limit = 16384
	if len(value) <= limit {
		return value
	}
	return value[:limit] + "\n[diagnostics truncated]"
}

func emitBenchmark(enc *xml.Encoder, benchmark, sourceTree map[string]any, rules []map[string]any) error {
	id, _ := benchmark["id"].(string)
	version, _ := benchmark["version"].(string)
	start := xml.StartElement{Name: xml.Name{Space: xccdfNamespace, Local: "Benchmark"}, Attr: []xml.Attr{{Name: xml.Name{Local: "id"}, Value: id}}}
	if version != "" {
		start.Attr = append(start.Attr, xml.Attr{Name: xml.Name{Local: "version"}, Value: version})
	}
	if style, ok := benchmark["style"].(string); ok && style != "" {
		start.Attr = append(start.Attr, xml.Attr{Name: xml.Name{Local: "style"}, Value: style})
	}
	if resolved, ok := benchmark["resolved"].(string); ok && resolved != "" {
		start.Attr = append(start.Attr, xml.Attr{Name: xml.Name{Local: "resolved"}, Value: resolved})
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
	if err := emitNodeList(enc, benchmark["platforms"]); err != nil {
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
	for _, group := range groupsFromBenchmark(benchmark["groups"]) {
		if id, ok := group["id"].(string); ok {
			emittedRuleIDs[id] = true
		}
	}
	if err := emitProfiles(enc, benchmark["profiles"], emittedRuleIDs); err != nil {
		return err
	}
	if err := emitValues(enc, benchmark["values"]); err != nil {
		return err
	}
	rulesByID := make(map[string]map[string]any, len(rules))
	for _, rule := range rules {
		if id, ok := rule["id"].(string); ok {
			rulesByID[id] = rule
		}
	}
	groupedRuleIDs := map[string]bool{}
	for _, group := range groupsFromBenchmark(benchmark["groups"]) {
		if err := emitGroup(enc, group, rulesByID, groupedRuleIDs); err != nil {
			return err
		}
	}
	for _, rule := range rules {
		id, _ := rule["id"].(string)
		if groupedRuleIDs[id] {
			continue
		}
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

func emitGroup(enc *xml.Encoder, group map[string]any, rulesByID map[string]map[string]any, groupedRuleIDs map[string]bool) error {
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
	if ruleIDs, ok := group["rule_ids"].([]any); ok {
		for _, rawID := range ruleIDs {
			ruleID, ok := rawID.(string)
			if !ok || groupedRuleIDs[ruleID] {
				continue
			}
			if rule := rulesByID[ruleID]; rule != nil {
				if err := emitRule(enc, rule); err != nil {
					return err
				}
				groupedRuleIDs[ruleID] = true
			}
		}
	}
	return enc.EncodeToken(start.End())
}

func emitSourceChildren(enc *xml.Encoder, parent map[string]any, wanted string) error {
	parentName, _ := parent["name"].(string)
	children, _ := parent["children"].([]any)
	if parentName == "Benchmark" {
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
	for _, raw := range children {
		child, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if err := emitSourceChildren(enc, child, wanted); err != nil {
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
			if attributeName != "" {
				attributeNamespace, _ := attr["namespace"].(string)
				start.Attr = append(start.Attr, xml.Attr{Name: xml.Name{Space: attributeNamespace, Local: attributeName}, Value: attributeValue})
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
	if version := sourceRuleVersionValue(rule); version != "" {
		if err := enc.EncodeElement(version, xml.StartElement{Name: xml.Name{Space: xccdfNamespace, Local: "version"}}); err != nil {
			return err
		}
	}
	for _, title := range titleValues([]any{map[string]any{"value": ruleTitle(rule)}}) {
		if err := enc.EncodeElement(title, xml.StartElement{Name: xml.Name{Space: xccdfNamespace, Local: "title"}}); err != nil {
			return err
		}
	}
	if refs, ok := rule["check_refs"].([]any); ok && len(refs) > 0 {
		type checkKey struct{ system, selector string }
		groups := make(map[checkKey][]map[string]any)
		order := make([]checkKey, 0)
		for _, raw := range refs {
			m, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			key := checkKey{}
			key.system, _ = m["system"].(string)
			key.selector, _ = m["selector"].(string)
			if _, exists := groups[key]; !exists {
				order = append(order, key)
			}
			groups[key] = append(groups[key], m)
		}
		for _, key := range order {
			attrs := []xml.Attr{}
			if key.system != "" {
				attrs = append(attrs, xml.Attr{Name: xml.Name{Local: "system"}, Value: key.system})
			}
			if key.selector != "" {
				attrs = append(attrs, xml.Attr{Name: xml.Name{Local: "selector"}, Value: key.selector})
			}
			check := xml.StartElement{Name: xml.Name{Space: xccdfNamespace, Local: "check"}, Attr: attrs}
			if err := enc.EncodeToken(check); err != nil {
				return err
			}
			for _, m := range groups[key] {
				refAttrs := []xml.Attr{}
				for _, a := range []struct{ key, name string }{{"name", "name"}, {"href", "href"}} {
					if value, ok := m[a.key].(string); ok && value != "" {
						refAttrs = append(refAttrs, xml.Attr{Name: xml.Name{Local: a.name}, Value: value})
					}
				}
				ref := xml.StartElement{Name: xml.Name{Space: xccdfNamespace, Local: "check-content-ref"}, Attr: refAttrs}
				if err := enc.EncodeToken(ref); err != nil {
					return err
				}
				if err := enc.EncodeToken(ref.End()); err != nil {
					return err
				}
			}
			if err := enc.EncodeToken(check.End()); err != nil {
				return err
			}
		}
	}
	if err := emitRuleRelationships(enc, rule); err != nil {
		return err
	}
	return enc.EncodeToken(start.End())
}

func emitRuleRelationships(enc *xml.Encoder, rule map[string]any) error {
	for _, raw := range []struct {
		key  string
		name string
	}{
		{key: "requires", name: "requires"},
		{key: "conflicts", name: "conflicts"},
	} {
		values, ok := rule[raw.key].([]any)
		if !ok {
			continue
		}
		for _, value := range values {
			idref, ok := value.(string)
			if !ok || idref == "" {
				continue
			}
			start := xml.StartElement{Name: xml.Name{Space: xccdfNamespace, Local: raw.name}, Attr: []xml.Attr{{Name: xml.Name{Local: "idref"}, Value: idref}}}
			if err := enc.EncodeToken(start); err != nil {
				return err
			}
			if err := enc.EncodeToken(start.End()); err != nil {
				return err
			}
		}
	}
	return nil
}

func sourceRuleVersionValue(rule map[string]any) string {
	if value, ok := rule["version_value"].(string); ok && value != "" {
		return value
	}
	if tree, ok := rule["source_tree"].(map[string]any); ok {
		for _, child := range sourceNodeChildren(tree) {
			name, _ := child["name"].(string)
			if name == "version" {
				value, _ := child["text"].(string)
				return value
			}
		}
	}
	return ""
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
