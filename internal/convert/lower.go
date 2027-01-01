package convert

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/vanderpol/scap-ng-tools/internal/profile"
	"github.com/vanderpol/scap-ng-tools/internal/source"
)

// NativeDocument is an authoring document emitted by the schema-directed
// lowering pass. Content is kept as a JSON value until the writer serializes
// it, so byte output is deterministic and independent of worker scheduling.
type NativeDocument struct {
	Kind           string         `json:"kind"`
	Path           string         `json:"path"`
	SourceRule     string         `json:"source_rule"`
	SourceHash     string         `json:"source_hash"`
	DocumentSHA256 string         `json:"document_sha256,omitempty"`
	Document       map[string]any `json:"document"`
}

type SelectorTranslation struct {
	SourceObjectID   string `json:"source_object_id"`
	SourceVariableID string `json:"source_variable_id,omitempty"`
	SourceField      string `json:"source_field"`
	SourceOperation  string `json:"source_operation"`
	SourceValue      string `json:"source_value"`
	NativeOperation  string `json:"native_operation"`
	NativeValue      string `json:"native_value"`
}

type Lowered struct {
	Document             *NativeDocument
	Documents            []NativeDocument
	NativeIDs            map[string]string
	AssessmentIDs        map[string]string
	InputParameters      map[string]map[string]any
	SelectorTranslations []SelectorTranslation
	Status               string
	Reason               string
}

type loweredTest struct {
	ID        string
	Document  map[string]any
	NativeIDs map[string]string
	// Components contains the concrete native Tests used when one source
	// OVAL Test addresses a finite Variable Object Set.  OVAL keeps each
	// Object operand as one Item (including its own multi-valued Variable),
	// whereas a flat native literal would lose that Item grouping.
	Components []loweredTest
	// Expression is the source Test cardinality over Components.
	Expression map[string]any
}

func lowerManualRule(pkg source.Package, benchmark source.Benchmark, rule source.Rule) Lowered {
	result := Lowered{NativeIDs: map[string]string{}, AssessmentIDs: map[string]string{}}
	manualRefs := nonOVALCheckRefs(rule.CheckRefs)
	if len(manualRefs) == 0 {
		return held(result, "Rule has no non-OVAL check reference")
	}
	assessmentID := ""
	assessments := make([]NativeDocument, 0, len(manualRefs))
	for i, ref := range manualRefs {
		suffix := "-manual-assessment"
		if i > 0 {
			suffix = fmt.Sprintf("-manual-assessment-%d", i+1)
		}
		idSource := benchmark.ID + "\x00" + rule.ID
		if i > 0 {
			idSource += "\x00" + ref.Name + "\x00" + ref.Selector
		}
		id := stableNativeID("assessment", idSource, suffix)
		if i == 0 {
			assessmentID = id
		}
		assessment, err := makeManualAssessmentDocumentForRefs(pkg, benchmark, rule, id, []source.CheckRef{ref})
		if err != nil {
			return held(result, err.Error())
		}
		assessments = append(assessments, assessment)
	}
	ruleID := stableNativeID("rule", rule.ID, "")
	ruleDocument, err := makeNativeRule(rule, ruleID, assessmentID, pkg.SourceSHA256, nil)
	if err != nil {
		return held(result, err.Error())
	}
	result.Document = &assessments[0]
	result.Documents = append(result.Documents, assessments...)
	result.Documents = append(result.Documents, *ruleDocument)
	for i, check := range manualRefs {
		result.NativeIDs[check.Name] = assessments[i].Document["assessment"].(map[string]any)["id"].(string)
	}
	result.NativeIDs[rule.ID] = ruleID
	result.AssessmentIDs[rule.ID] = assessmentID
	result.Status = "converted_with_hold"
	result.Reason = fmt.Sprintf("schema-directed manual Assessments preserved %d non-OVAL source check alternatives; source equivalence and RI qualification remain unqualified", len(manualRefs))
	return result
}

func makeManualAssessmentDocument(pkg source.Package, benchmark source.Benchmark, rule source.Rule, assessmentID string) (NativeDocument, error) {
	return makeManualAssessmentDocumentForRefs(pkg, benchmark, rule, assessmentID, rule.CheckRefs)
}

func makeManualAssessmentDocumentForRefs(pkg source.Package, benchmark source.Benchmark, rule source.Rule, assessmentID string, refs []source.CheckRef) (NativeDocument, error) {
	procedure := ""
	for _, check := range source.Children(rule.SourceTree, "check") {
		matches := false
		for _, ref := range source.Children(check, "check-content-ref") {
			candidate := source.CheckRef{System: source.AttributeValue(check, "system"), Selector: source.AttributeValue(check, "selector"), Name: source.AttributeValue(ref, "name"), Href: source.AttributeValue(ref, "href"), IDRef: source.AttributeValue(ref, "idref")}
			for _, wanted := range refs {
				if sourceCheckRefEqual(candidate, wanted) {
					matches = true
					break
				}
			}
		}
		if matches {
			if text := source.NodeText(source.Child(check, "check-content")); text != "" {
				procedure = text
				break
			}
		}
	}
	if procedure == "" {
		procedure = source.NodeText(source.Child(rule.SourceTree, "description"))
	}
	if procedure == "" {
		procedure = "Follow the source manual assessment procedure preserved in the compatibility metadata."
	}
	choices := []any{
		map[string]any{"value": "true", "label": "Pass", "outcome": "true"},
		map[string]any{"value": "false", "label": "Fail", "outcome": "false"},
		map[string]any{"value": "not_applicable", "label": "Not applicable", "outcome": "not_applicable"},
		map[string]any{"value": "unknown", "label": "Unable to determine", "outcome": "unknown"},
	}
	references := make([]any, 0, len(refs))
	for _, check := range refs {
		references = append(references, map[string]any{"source_check_ref": check.Name, "system": check.System, "selector": check.Selector, "href": check.Href})
	}
	document := map[string]any{"assessment": map[string]any{
		"id": assessmentID, "version": 1, "assessment_title": firstTitle(rule.Titles), "mode": "manual", "class": "compliance",
		"procedure": procedure, "response": map[string]any{"type": "source-manual", "choices": choices, "allow_comment": true, "allow_evidence": true},
		"references": references,
	}}
	canonical, err := json.Marshal(document)
	if err != nil {
		return NativeDocument{}, heldError("marshal manual native document for hashing: " + err.Error())
	}
	sum := sha256.Sum256(canonical)
	return NativeDocument{Kind: "manual-assessment", Path: "assessments/" + assessmentID + ".json", SourceRule: rule.ID, SourceHash: pkg.SourceSHA256, DocumentSHA256: hex.EncodeToString(sum[:]), Document: document}, nil
}

func sourceCheckRefEqual(a, b source.CheckRef) bool {
	return a.System == b.System && a.Selector == b.Selector && a.Name == b.Name && a.Href == b.Href && a.IDRef == b.IDRef
}

func nonOVALCheckRefs(refs []source.CheckRef) []source.CheckRef {
	out := make([]source.CheckRef, 0, len(refs))
	seen := map[string]bool{}
	for _, ref := range refs {
		if isOVALCheckRef(ref) {
			continue
		}
		key := ref.System + "\x00" + ref.Selector + "\x00" + ref.Name + "\x00" + ref.Href + "\x00" + ref.IDRef
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, ref)
	}
	return out
}

func heldError(reason string) error { return fmt.Errorf("%s", reason) }

func makeNativeRule(rule source.Rule, ruleID, assessmentID, sourceHash string, inputBindings map[string]string) (*NativeDocument, error) {
	// XCCDF carries Rule policy version as an element. The optional @version
	// attribute remains separate source metadata; prefer the element for the
	// native Rule version and only fall back to the attribute for sources that
	// do not provide the element.
	version := rule.VersionValue
	if version == "" {
		version = rule.Version
	}
	if version == "" {
		version = "1"
	}
	weight := 1.0
	if rule.Weight != "" {
		parsed, err := strconv.ParseFloat(rule.Weight, 64)
		if err != nil {
			return nil, fmt.Errorf("source Rule %q has invalid weight %q: %w", rule.ID, rule.Weight, err)
		}
		weight = parsed
	}
	choice := map[string]any{"assessment": assessmentID}
	if len(inputBindings) > 0 {
		inputs := map[string]any{}
		for inputName, parameterID := range inputBindings {
			inputs[inputName] = map[string]any{"parameter": parameterID}
		}
		choice["inputs"] = inputs
	}
	requires := make([]any, 0, len(rule.Requires))
	for _, clause := range rule.Requires {
		ids := strings.Fields(clause)
		if len(ids) == 1 {
			requires = append(requires, ids[0])
		} else if len(ids) > 1 {
			anyOf := make([]any, 0, len(ids))
			for _, id := range ids {
				anyOf = append(anyOf, id)
			}
			requires = append(requires, map[string]any{"any_of": anyOf})
		}
	}
	conflicts := make([]any, 0, len(rule.Conflicts))
	for _, id := range rule.Conflicts {
		for _, token := range strings.Fields(id) {
			conflicts = append(conflicts, token)
		}
	}
	ruleValue := map[string]any{
		"id": ruleID, "version": version, "title": firstTitle(rule.Titles), "severity": rule.Severity,
		"role": rule.Role, "weight": weight, "requires": requires, "conflicts": conflicts, "parameters": map[string]any{},
		"assessment_choices": map[string]any{"source": choice}, "default_assessment_choice": "source",
	}
	if ruleValue["severity"] == "" {
		ruleValue["severity"] = "unknown"
	}
	if ruleValue["role"] == "" {
		ruleValue["role"] = "full"
	}
	// These fields are native Rule policy, not scanner evidence. Preserve the
	// source-facing XCCDF content in the canonical fields while retaining the
	// exact source tree in the compatibility sidecar.
	if tree := rule.SourceTree; tree != nil {
		if description := source.Child(tree, "description"); description != nil {
			ruleValue["discussion"] = deepNodeText(description)
		}
		if rationale := source.Child(tree, "rationale"); rationale != nil {
			ruleValue["rationale"] = deepNodeText(rationale)
		}
		if identifiers := nodeValues(source.Children(tree, "ident")); len(identifiers) > 0 {
			ruleValue["identifiers"] = identifiers
		}
		if references := nodeValues(source.Children(tree, "reference")); len(references) > 0 {
			ruleValue["references"] = references
		}
		if warnings := nodeValues(source.Children(tree, "warning")); len(warnings) > 0 {
			ruleValue["warnings"] = warnings
		}
		fix, fixtext := source.Child(tree, "fix"), source.Child(tree, "fixtext")
		if fix != nil || fixtext != nil {
			remediation := map[string]any{}
			if fix != nil {
				remediation["fix"] = nodeValue(fix)
			}
			if fixtext != nil {
				remediation["fixtext"] = nodeValue(fixtext)
			}
			ruleValue["remediation"] = remediation
		}
	}
	document := map[string]any{"rule": ruleValue}
	canonical, err := json.Marshal(document)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(canonical)
	return &NativeDocument{Kind: "rule", Path: "rules/" + ruleID + ".json", SourceRule: rule.ID, SourceHash: sourceHash, DocumentSHA256: hex.EncodeToString(sum[:]), Document: document}, nil
}

func makeNativeBenchmark(benchmark source.Benchmark, sourceHash string, nativeIDs map[string]string, hasAutomatedAssessments bool, inputParameters map[string]map[string]any) (*NativeDocument, error) {
	benchmarkID := benchmark.ID
	if benchmarkID == "" {
		return nil, fmt.Errorf("source Benchmark has no id")
	}
	for _, group := range benchmark.Groups {
		if len(group.Requires) > 0 || len(group.Conflicts) > 0 {
			return nil, fmt.Errorf("source Group %q requires/conflicts are not represented by the pinned 0.4.1 Group contract", group.ID)
		}
	}
	nativeIDs[benchmarkID] = benchmarkID
	rules := make([]any, 0, len(benchmark.Rules))
	for _, rule := range benchmark.Rules {
		if id := nativeIDs[rule.ID]; id != "" {
			rules = append(rules, id)
		}
	}
	groups := nativeBenchmarkGroups(benchmark, nativeIDs)
	profiles, err := nativeBenchmarkProfiles(benchmark, nativeIDs)
	if err != nil {
		return nil, err
	}
	parameters := nativeBenchmarkParameters(benchmark, nativeIDs, inputParameters)
	platform, applicability, err := nativeBenchmarkPlatform(benchmark, sourceHash)
	if err != nil {
		return nil, err
	}
	if len(benchmark.Platforms) > 0 {
		if idref := source.AttributeValue(benchmark.Platforms[0], "idref"); idref != "" {
			if expression, ok := platform["applicability"].(map[string]any); ok {
				if condition, ok := expression["condition"].(string); ok {
					nativeIDs[idref] = condition
				}
			}
		}
	}
	applicabilityCatalog := "source-xccdf-1.2"
	if applicability != nil {
		applicabilityCatalog = stableNativeID("applicability", benchmarkID, "-catalog")
	}
	version := map[string]any{"attribute": benchmark.Version, "value": benchmark.VersionValue}
	document := map[string]any{"benchmark": map[string]any{
		"id": benchmarkID, "ng_schema_version": "0.4.1", "use_case": "compliance",
		"title": textValues(benchmark.Titles), "description": benchmarkDescription(benchmark),
		"language": nil, "status": statusValues(benchmark.Statuses), "version": version,
		"metadata": map[string]any{"source_nodes": nodeValues(benchmark.Metadata)}, "notices": nodeValues(benchmark.Notices),
		"front_matter": contentValues(benchmark.FrontMatter), "rear_matter": contentValues(benchmark.RearMatter),
		"references": nodeValues(benchmark.References), "text_blocks": []any{},
		"platform":              platform,
		"applicability_catalog": applicabilityCatalog, "scoring": []any{}, "parameters": parameters,
		"default_selection": true, "groups": groups, "profiles": profiles, "rules": rules,
		"assessment_specifications": assessmentSpecifications(hasAutomatedAssessments),
	}}
	canonical, err := json.Marshal(document)
	if err != nil {
		return nil, fmt.Errorf("marshal native Benchmark for hashing: %w", err)
	}
	sum := sha256.Sum256(canonical)
	return &NativeDocument{Kind: "benchmark", Path: "benchmarks/" + stableNativeID("benchmark", benchmarkID, "") + ".json", SourceRule: "", SourceHash: sourceHash, DocumentSHA256: hex.EncodeToString(sum[:]), Document: document}, nil
}

func nativeBenchmarkPlatform(benchmark source.Benchmark, sourceHash string) (map[string]any, *NativeDocument, error) {
	platformID := benchmark.ID + "-platform"
	platformTitle := firstTitle(benchmark.Titles)
	if len(benchmark.Platforms) == 0 {
		return map[string]any{"id": platformID, "title": platformTitle}, nil, nil
	}
	platform := benchmark.Platforms[0]
	idref := source.AttributeValue(platform, "idref")
	if idref == "" {
		return nil, nil, fmt.Errorf("Benchmark platform has no idref")
	}
	platformID = idref
	if title := deepNodeText(platform); title != "" {
		platformTitle = title
	}
	result := map[string]any{"id": platformID, "title": platformTitle}
	if !strings.HasPrefix(strings.ToLower(idref), "cpe:/") && !strings.HasPrefix(strings.ToLower(idref), "cpe:2.3:") {
		return result, nil, nil
	}
	binding := "cpe_uri_2_2"
	if strings.HasPrefix(strings.ToLower(idref), "cpe:2.3:") {
		binding = "cpe_formatted_string_2_3"
	}
	platformData, err := json.Marshal(platform)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal source platform %q: %w", idref, err)
	}
	platformSum := sha256.Sum256(platformData)
	platformSHA := hex.EncodeToString(platformSum[:])
	conditionID := stableNativeID("cpe-condition", idref, "")
	conditionSource := map[string]any{"kind": "cpe_platform", "id": idref, "idref": idref, "sha256": platformSHA}
	if benchmark.SourceTree != nil {
		if specification := source.Child(benchmark.SourceTree, "platform-specification"); specification != nil {
			conditionSource["cpe_expression"] = nodeValue(specification)
		}
	}
	condition := map[string]any{"source": conditionSource}
	catalogID := stableNativeID("applicability", benchmark.ID, "-catalog")
	appDocument := map[string]any{"applicability": map[string]any{"id": catalogID, "conditions": map[string]any{conditionID: condition}}}
	appCanonical, err := json.Marshal(appDocument)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal applicability catalog: %w", err)
	}
	appSum := sha256.Sum256(appCanonical)
	appNative := &NativeDocument{Kind: "applicability", Path: "applicability/" + catalogID + ".json", SourceHash: sourceHash, DocumentSHA256: hex.EncodeToString(appSum[:]), Document: appDocument}
	result["applicability"] = map[string]any{"condition": conditionID}
	result["expected_cpe_identities"] = []any{map[string]any{"value": idref, "binding": binding, "source": map[string]any{"kind": "cpe_platform", "id": idref, "idref": idref, "sha256": platformSHA}}}
	return result, appNative, nil
}

func makeNativeApplicability(benchmark source.Benchmark, sourceHash string) (*NativeDocument, error) {
	_, applicability, err := nativeBenchmarkPlatform(benchmark, sourceHash)
	return applicability, err
}

func nativeBenchmarkGroups(benchmark source.Benchmark, nativeIDs map[string]string) []any {
	if benchmark.SourceTree != nil {
		rawGroups := source.Children(benchmark.SourceTree, "Group")
		if len(rawGroups) > 0 {
			groups := make([]any, 0, len(rawGroups))
			for _, group := range rawGroups {
				groups = append(groups, nativeBenchmarkGroup(group, nativeIDs))
			}
			return groups
		}
	}
	groups := make([]any, 0, len(benchmark.Groups))
	for _, group := range benchmark.Groups {
		id := stableNativeID("group", group.ID, "")
		nativeIDs[group.ID] = id
		groupRules := make([]any, 0, len(group.RuleIDs))
		for _, sourceRuleID := range group.RuleIDs {
			if id := nativeIDs[sourceRuleID]; id != "" {
				groupRules = append(groupRules, id)
			}
		}
		groups = append(groups, map[string]any{"id": id, "title": nullableString(group.Title), "groups": []any{}, "rules": groupRules})
	}
	return groups
}

func nativeBenchmarkGroup(group *source.Node, nativeIDs map[string]string) map[string]any {
	sourceID := source.AttributeValue(group, "id")
	id := stableNativeID("group", sourceID, "")
	nativeIDs[sourceID] = id
	groupRules := make([]any, 0)
	for _, rule := range source.Children(group, "Rule") {
		if nativeID := nativeIDs[source.AttributeValue(rule, "id")]; nativeID != "" {
			groupRules = append(groupRules, nativeID)
		}
	}
	children := make([]any, 0)
	for _, child := range source.Children(group, "Group") {
		children = append(children, nativeBenchmarkGroup(child, nativeIDs))
	}
	result := map[string]any{"id": id, "title": nullableString(deepNodeText(source.Child(group, "title"))), "groups": children, "rules": groupRules}
	if description := source.Child(group, "description"); description != nil {
		result["description"] = deepNodeText(description)
	}
	return result
}

func nativeBenchmarkProfiles(benchmark source.Benchmark, nativeIDs map[string]string) ([]any, error) {
	if benchmark.SourceTree != nil {
		return resolveNativeProfiles(benchmark, nativeIDs)
	}
	profiles := make([]any, 0, len(benchmark.Profiles))
	for _, profile := range benchmark.Profiles {
		nativeIDs[profile.ID] = profile.ID
		selectedSet := map[string]bool{}
		for _, sourceRuleID := range profile.SelectedRuleIDs {
			selectedSet[sourceRuleID] = true
		}
		disabled := make([]any, 0)
		for _, rule := range benchmark.Rules {
			if !selectedSet[rule.ID] {
				if id := nativeIDs[rule.ID]; id != "" {
					disabled = append(disabled, id)
				}
			}
		}
		profiles = append(profiles, map[string]any{
			"id": profile.ID, "title": nullableString(profile.Title), "description": nil,
			"disabled_rules": disabled, "parameters": map[string]any{"selected_rules": profile.SelectedRuleIDs},
		})
	}
	return profiles, nil
}

func nullableNodeText(node *source.Node) any {
	if node == nil {
		return nil
	}
	return deepNodeText(node)
}

func nativeBenchmarkParameters(benchmark source.Benchmark, nativeIDs map[string]string, inputParameters map[string]map[string]any) []any {
	parameters := make([]any, 0)
	seen := map[string]bool{}
	if benchmark.SourceTree != nil {
		rawValues := source.Children(benchmark.SourceTree, "Value")
		for _, value := range rawValues {
			parameter := nativeBenchmarkParameter(value, nativeIDs)
			parameters = append(parameters, parameter)
			if id, ok := parameter["id"].(string); ok {
				seen[id] = true
			}
		}
	} else {
		for _, value := range benchmark.Values {
			id := stableNativeID("input", value.ID, "-input")
			nativeIDs[value.ID] = id
			parameters = append(parameters, map[string]any{"id": id, "source_id": value.ID, "version": value.Version, "type": value.Type, "title": value.Title})
			seen[id] = true
		}
	}
	// Unbound OVAL external Variables have no XCCDF Value declaration, but
	// they still require a policy-layer parameter in native SCAP-NG. Add only
	// variables actually reached by a converted Assessment; never invent a
	// value or a default for unrelated source variables.
	ids := make([]string, 0, len(inputParameters))
	for id := range inputParameters {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if seen[id] {
			continue
		}
		parameters = append(parameters, inputParameters[id])
		seen[id] = true
	}
	return parameters
}

func nativeBenchmarkParameter(value *source.Node, nativeIDs map[string]string) map[string]any {
	sourceID := source.AttributeValue(value, "id")
	id := stableNativeID("input", sourceID, "-input")
	nativeIDs[sourceID] = id
	parameter := map[string]any{"id": id, "source_id": sourceID, "version": source.AttributeValue(value, "version"), "datatype": source.AttributeValue(value, "type"), "source_node": nodeValue(value)}
	if title := source.Child(value, "title"); title != nil {
		parameter["title"] = deepNodeText(title)
	}
	return parameter
}

func nullableString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func textValues(values []source.Text) []any {
	out := make([]any, 0, len(values))
	for _, value := range values {
		out = append(out, map[string]any{"text": value.Value, "language": nullableString(value.Language)})
	}
	return out
}

func statusValues(values []source.Status) []any {
	out := make([]any, 0, len(values))
	for _, value := range values {
		out = append(out, map[string]any{"value": value.Value, "date": nullableString(value.Date), "attributes": value.Attributes})
	}
	return out
}

func nodeValues(values []*source.Node) []any {
	out := make([]any, 0, len(values))
	for _, value := range values {
		out = append(out, nodeValue(value))
	}
	return out
}

func nodeValue(value *source.Node) any {
	if value == nil {
		return map[string]any{}
	}
	data, err := json.Marshal(value)
	if err != nil {
		return map[string]any{"name": value.Name, "text": source.NodeText(value)}
	}
	var out any
	if err := json.Unmarshal(data, &out); err != nil {
		return map[string]any{"name": value.Name, "text": source.NodeText(value)}
	}
	return out
}

func deepNodeText(value *source.Node) string {
	if value == nil {
		return ""
	}
	parts := []string{value.Text}
	for _, child := range value.Children {
		if text := deepNodeText(child); text != "" {
			parts = append(parts, text)
		}
	}
	return strings.Join(strings.Fields(strings.Join(parts, " ")), " ")
}

func contentValues(values []*source.Node) []any {
	out := make([]any, 0)
	for _, value := range values {
		if len(value.Children) == 0 {
			out = append(out, map[string]any{"text": source.NodeText(value), "language": nullableString(source.AttributeValue(value, "lang"))})
			continue
		}
		for _, child := range value.Children {
			out = append(out, map[string]any{"text": source.NodeText(child), "language": nullableString(source.AttributeValue(child, "lang"))})
		}
	}
	return out
}

func benchmarkDescription(benchmark source.Benchmark) []any {
	if benchmark.SourceTree == nil {
		return []any{}
	}
	description := source.Child(benchmark.SourceTree, "description")
	if description == nil {
		return []any{}
	}
	return []any{map[string]any{"text": source.NodeText(description), "language": nullableString(source.AttributeValue(description, "lang"))}}
}

func assessmentSpecifications(automated bool) []any {
	if !automated {
		return []any{}
	}
	return []any{map[string]any{"id": "scap-ng.pre-alpha.assessment", "version": "0.4.1"}}
}

type externalBinding struct {
	inputName   string
	parameterID string
	contract    map[string]any
	parameter   map[string]any
}

type variableLowerer struct {
	index                source.OVALIndex
	mappings             map[string]profile.Mapping
	external             map[string]externalBinding
	inputs               map[string]any
	inputBindings        map[string]string
	inputParameters      map[string]map[string]any
	selectorTranslations []SelectorTranslation
	declarations         map[string]any
	resolving            map[string]bool
	sourceDefaults       *source.OVALSchemaDefaults
}

// maxStaticVariableObjectValues bounds compile-time materialization of an
// OVAL Variable Object Set. A source Set may describe a finite constant
// population, but conversion must not create an unbounded native declaration.
const maxStaticVariableObjectValues = 4096

func (v *variableLowerer) nativeName(sourceID string) string {
	return stableNativeID("variable", sourceID, "-variable")
}

func (v *variableLowerer) reference(sourceID string) (map[string]any, error) {
	name, err := v.lower(sourceID)
	if err != nil {
		return nil, err
	}
	return map[string]any{"variable": name}, nil
}

// referenceFor applies a schema-owned enum crosswalk to a closed Variable
// when it is used as a capability field operand. OVAL Variables retain source
// vocabulary; native selectors/states may use a different canonical token
// (for example HKEY_LOCAL_MACHINE -> local_machine). The translated
// declaration is field-scoped: the original Variable remains untouched for
// any generic consumer, while this consumer receives a deterministic native
// enum copy. Direct literal local Variables are included; treating only
// constant Variables as translatable silently emitted source enum tokens into
// executable Objects.
func (v *variableLowerer) referenceFor(sourceID string, mapping profile.Mapping, field string) (map[string]any, error) {
	name, err := v.lower(sourceID)
	if err != nil {
		return nil, err
	}
	mapName := mapping.Native.SelectorValueCrosswalk[field]
	if mapName == "" {
		mapName = mapping.Native.StateValueCrosswalk[field]
	}
	values := mapping.MigrationCrosswalk.ValueMaps[mapName]
	if len(values) == 0 {
		return map[string]any{"variable": name}, nil
	}
	declaration, ok := v.declarations[name].(map[string]any)
	if !ok {
		return map[string]any{"variable": name}, nil
	}
	kind, _ := declaration["kind"].(string)
	if kind != "constant" && kind != "local" {
		return map[string]any{"variable": name}, nil
	}
	expression, ok := declaration["expression"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("OVAL Variable %q has malformed %s expression", sourceID, kind)
	}
	literal, ok := expression["literal"].(map[string]any)
	if !ok {
		// Functions, object components and external bindings are not closed
		// enum populations. Do not invent a runtime conversion function.
		return map[string]any{"variable": name}, nil
	}
	mapValue := func(raw any) (any, error) {
		text, ok := raw.(string)
		if !ok {
			return raw, nil
		}
		mapped, ok := values[text]
		if !ok {
			enumField := mapping.Native.SelectorMap[field]
			if enumField == "" {
				enumField = mapping.Native.StateFieldMap[field]
			}
			for _, enum := range append(mapping.Native.SelectorValueEnums[enumField], mapping.Native.StateValueEnums[enumField]...) {
				if enum == text {
					mapped, ok = text, true
					break
				}
			}
		}
		if !ok {
			return nil, fmt.Errorf("source value %q for Variable %q is absent from pinned %s crosswalk", text, sourceID, mapName)
		}
		if strings.Contains(mapped, "variable_reference_artifact") {
			return nil, fmt.Errorf("source value %q for Variable %q is a non-native variable-reference artifact", text, sourceID)
		}
		return mapped, nil
	}
	mapLiteral := func(original map[string]any) (map[string]any, bool, error) {
		translated := make(map[string]any, len(original))
		for key, value := range original {
			translated[key] = value
		}
		changed := false
		switch raw := original["value"].(type) {
		case []any:
			mapped := make([]any, len(raw))
			for i, item := range raw {
				value, mapErr := mapValue(item)
				if mapErr != nil {
					return nil, false, mapErr
				}
				mapped[i] = value
				if !reflect.DeepEqual(value, item) {
					changed = true
				}
			}
			translated["value"] = mapped
		default:
			value, mapErr := mapValue(raw)
			if mapErr != nil {
				return nil, false, mapErr
			}
			translated["value"] = value
			changed = !reflect.DeepEqual(value, raw)
		}
		return translated, changed, nil
	}
	translatedLiteral, changed, err := mapLiteral(literal)
	if err != nil {
		return nil, err
	}
	if !changed {
		return map[string]any{"variable": name}, nil
	}
	if kind == "constant" {
		// Preserve the established constant-Variable behavior and identity.
		// There are no source-local expressions to share in this branch.
		literal["value"] = translatedLiteral["value"]
		return map[string]any{"variable": name}, nil
	}
	// A local Variable may be referenced by both enum and generic consumers.
	// Clone its closed literal declaration instead of mutating the source-token
	// declaration, then reuse the deterministic copy on repeated references.
	enumSourceID := sourceID + "\x00enum:" + mapName
	enumName := stableNativeID("variable", enumSourceID, "-enum-variable")
	if existing, exists := v.declarations[enumName]; exists {
		if !reflect.DeepEqual(existing, map[string]any{"kind": kind, "expression": map[string]any{"literal": translatedLiteral}}) {
			return nil, fmt.Errorf("translated enum Variable identity collision for %q", sourceID)
		}
		return map[string]any{"variable": enumName}, nil
	}
	translatedDeclaration := map[string]any{"kind": kind,
		"expression": map[string]any{"literal": translatedLiteral}}
	v.declarations[enumName] = translatedDeclaration
	return map[string]any{"variable": enumName}, nil
}

func (v *variableLowerer) lower(sourceID string) (string, error) {
	name := v.nativeName(sourceID)
	if _, ok := v.declarations[name]; ok {
		return name, nil
	}
	if v.resolving[sourceID] {
		return "", fmt.Errorf("OVAL Variable cycle at %q", sourceID)
	}
	node := v.index.Variables[sourceID]
	if node == nil {
		return "", fmt.Errorf("OVAL Variable %q not found", sourceID)
	}
	v.resolving[sourceID] = true
	defer delete(v.resolving, sourceID)
	kind := "local"
	var expression map[string]any
	var err error
	switch node.Name {
	case "constant_variable":
		kind = "constant"
		expression, err = v.constantExpression(node)
	case "external_variable":
		binding, ok := v.external[sourceID]
		if !ok {
			var err error
			binding, err = makeUnboundExternalBinding(sourceID, node)
			if err != nil {
				return "", err
			}
			v.external[sourceID] = binding
		}
		v.inputs[binding.inputName] = binding.contract
		v.inputBindings[binding.inputName] = binding.parameterID
		if binding.parameter != nil {
			if v.inputParameters == nil {
				v.inputParameters = map[string]map[string]any{}
			}
			v.inputParameters[binding.parameterID] = binding.parameter
		}
		expression = map[string]any{"input": binding.inputName}
	default:
		expression, err = v.localExpression(node)
	}
	if err != nil {
		return "", err
	}
	declaration := map[string]any{"kind": kind, "expression": expression}
	if title := source.AttributeValue(node, "comment"); title != "" {
		declaration["title"] = title
	}
	v.declarations[name] = declaration
	return name, nil
}

func (v *variableLowerer) constantExpression(node *source.Node) (map[string]any, error) {
	values := source.Children(node, "value")
	if len(values) == 0 {
		return nil, fmt.Errorf("constant Variable %q has no value", source.AttributeValue(node, "id"))
	}
	items := make([]any, 0, len(values))
	datatype := source.AttributeValue(node, "datatype")
	for _, value := range values {
		literal, err := typedLiteral(source.LexicalNodeText(value), datatype)
		if err != nil {
			return nil, err
		}
		items = append(items, literal)
	}
	var literal any = items[0]
	if len(items) > 1 {
		literal = items
	}
	if datatype != "" {
		literal = map[string]any{"datatype": nativeVariableDatatype(datatype), "value": literal}
	}
	return map[string]any{"literal": literal}, nil
}

func (v *variableLowerer) localExpression(node *source.Node) (map[string]any, error) {
	if len(node.Children) != 1 {
		return nil, fmt.Errorf("local Variable %q has %d expression roots", source.AttributeValue(node, "id"), len(node.Children))
	}
	root := node.Children[0]
	// OVAL LiteralComponentType makes the child datatype optional; when it is
	// omitted, the enclosing local_variable datatype is the source type.
	// Preserve that type explicitly in native 0.4.1 rather than allowing the
	// evaluator to infer string from a numeric lexical token.
	if root.Name == "literal_component" && source.AttributeValue(root, "datatype") == "" {
		clone := *root
		clone.Attributes = append([]source.Attribute(nil), root.Attributes...)
		clone.Attributes = append(clone.Attributes, source.Attribute{Name: "datatype", Value: source.AttributeValue(node, "datatype")})
		root = &clone
	}
	expression, err := v.expression(root)
	if err != nil {
		return nil, err
	}
	// OVAL local_variable/@datatype is an explicit result boundary.  It is
	// not a native declaration datatype and must never be implemented as an
	// implicit cast.  The only source-defined conversion needed by the current
	// 0.4.1 contract here is an int result over a proven lexical string
	// population (for example textfilecontent subexpression captures).  Emit
	// the canonical elementwise conversion only when the source expression is
	// statically known to produce strings; count/arithmetic/time_difference and
	// already typed integer literals remain untouched.
	if nativeVariableDatatype(source.AttributeValue(node, "datatype")) == "integer" &&
		v.sourceExpressionNeedsIntegerConversion(root, map[string]bool{}) {
		expression = map[string]any{"to_integer": expression}
	}
	return expression, nil
}

// sourceExpressionNeedsIntegerConversion proves that an OVAL expression is
// lexical/string-valued at an explicit local_variable/@datatype="int"
// boundary.  This deliberately inspects the source graph and the pinned
// capability mapping rather than guessing from the emitted JSON token.
func (v *variableLowerer) sourceExpressionNeedsIntegerConversion(node *source.Node, active map[string]bool) bool {
	if node == nil {
		return false
	}
	switch node.Name {
	case "literal_component":
		datatype := source.AttributeValue(node, "datatype")
		return datatype != "" && nativeVariableDatatype(datatype) == "string"
	case "object_component":
		object, err := v.index.Object(source.AttributeValue(node, "object_ref"))
		if err != nil {
			return false
		}
		mapping, ok := mappingForObject(object, v.mappings)
		if !ok {
			return false
		}
		itemField := source.AttributeValue(node, "item_field")
		target := mapping.Native.StateFieldMap[itemField]
		if target == "" {
			target = mapping.MigrationCrosswalk.State[itemField]
		}
		types := mapping.Native.FieldDatatypes[target]
		if len(types) == 0 {
			return false
		}
		// A field admitted only as integer is already typed.  A polymorphic or
		// string field is a lexical witness and requires the explicit OVAL
		// conversion.  Do not cast an unknown domain.
		for _, typ := range types {
			if nativeVariableDatatype(typ) != "integer" {
				return true
			}
		}
		return false
	case "variable_component":
		ref := source.AttributeValue(node, "var_ref")
		if ref == "" || active[ref] {
			return false
		}
		variable := v.index.Variables[ref]
		if variable == nil {
			return false
		}
		if nativeVariableDatatype(source.AttributeValue(variable, "datatype")) != "string" {
			// An explicitly integer source Variable has its own result boundary;
			// do not add a second cast at this consumer.
			return false
		}
		active[ref] = true
		defer delete(active, ref)
		if len(variable.Children) != 1 {
			return false
		}
		return v.sourceExpressionNeedsIntegerConversion(variable.Children[0], active)
	case "unique":
		// OVAL unique returns lexical strings even when its operand is typed.
		return true
	case "concat", "begin", "end", "split", "substring", "regex_capture", "escape_regex", "glob_to_regex", "merge":
		return true
	case "count", "arithmetic", "time_difference":
		return false
	default:
		return false
	}
}

func (v *variableLowerer) expression(node *source.Node) (map[string]any, error) {
	if node == nil {
		return nil, fmt.Errorf("OVAL Variable expression is missing")
	}
	switch node.Name {
	case "literal_component":
		datatype := source.AttributeValue(node, "datatype")
		value, err := typedLiteral(source.LexicalNodeText(node), datatype)
		if err != nil {
			return nil, err
		}
		if datatype != "" {
			value = map[string]any{"datatype": nativeVariableDatatype(datatype), "value": value}
		}
		return map[string]any{"literal": value}, nil
	case "variable_component":
		ref := source.AttributeValue(node, "var_ref")
		if ref == "" {
			return nil, fmt.Errorf("OVAL variable_component has no var_ref")
		}
		return v.reference(ref)
	case "object_component":
		return v.objectComponentExpression(node)
	case "concat":
		parts, err := v.componentExpressions(node)
		if err != nil {
			return nil, err
		}
		if len(parts) < 2 {
			return nil, fmt.Errorf("OVAL concat requires at least two components")
		}
		return map[string]any{"concat": parts}, nil
	case "begin", "end":
		parts, err := v.componentExpressions(node)
		if err != nil {
			return nil, err
		}
		if len(parts) != 1 {
			return nil, fmt.Errorf("OVAL %s requires one component", node.Name)
		}
		character := source.AttributeValue(node, "character")
		if character == "" {
			return nil, fmt.Errorf("OVAL %s has no character", node.Name)
		}
		return map[string]any{node.Name: map[string]any{"character": character, "value": parts[0]}}, nil
	case "split":
		parts, err := v.componentExpressions(node)
		if err != nil {
			return nil, err
		}
		if len(parts) != 1 {
			return nil, fmt.Errorf("OVAL split requires one component")
		}
		return map[string]any{"split": map[string]any{"delimiter": source.AttributeValue(node, "delimiter"), "value": parts[0]}}, nil
	case "substring":
		parts, err := v.componentExpressions(node)
		if err != nil {
			return nil, err
		}
		if len(parts) != 1 {
			return nil, fmt.Errorf("OVAL substring requires one component")
		}
		start, err := parseFunctionInt(node, "substring_start")
		if err != nil {
			return nil, err
		}
		length, err := parseFunctionInt(node, "substring_length")
		if err != nil {
			return nil, err
		}
		return map[string]any{"substring": map[string]any{"substring_start": start, "substring_length": length, "value": parts[0]}}, nil
	case "time_difference":
		parts, err := v.componentExpressions(node)
		if err != nil {
			return nil, err
		}
		if len(parts) < 1 || len(parts) > 2 {
			return nil, fmt.Errorf("OVAL time_difference requires one or two components")
		}
		format1 := source.AttributeValue(node, "format_1")
		format2 := source.AttributeValue(node, "format_2")
		if format1 == "" {
			format1 = "year_month_day"
		}
		if format2 == "" {
			format2 = "year_month_day"
		}
		return map[string]any{"time_difference": map[string]any{"values": parts, "format_1": format1, "format_2": format2}}, nil
	case "regex_capture":
		parts, err := v.componentExpressions(node)
		if err != nil {
			return nil, err
		}
		if len(parts) != 1 {
			return nil, fmt.Errorf("OVAL regex_capture requires one component")
		}
		pattern := source.AttributeValue(node, "pattern")
		if pattern == "" {
			return nil, fmt.Errorf("OVAL regex_capture has no pattern")
		}
		return map[string]any{"regex_capture": map[string]any{"pattern": pattern, "value": parts[0]}}, nil
	case "unique":
		parts, err := v.componentExpressions(node)
		if err != nil {
			return nil, err
		}
		if len(parts) == 0 {
			return nil, fmt.Errorf("OVAL unique requires at least one component")
		}
		// OVAL unique has a lexical-string result, whereas native unique
		// preserves its operand datatype.  The empty-prefix concat is the
		// canonical one-to-one projection used by the 0.4.1 contract; it
		// preserves population, order, multiplicity and source statuses while
		// making the source conversion explicit.
		projected := make([]any, 0, len(parts))
		for _, part := range parts {
			alreadyProjected := false
			if expression, ok := part.(map[string]any); ok {
				_, alreadyProjected = expression["concat"]
			}
			if alreadyProjected {
				projected = append(projected, part)
				continue
			}
			projected = append(projected, map[string]any{"concat": []any{map[string]any{"literal": ""}, part}})
		}
		var value any = projected[0]
		if len(projected) > 1 {
			value = projected
		}
		return map[string]any{"unique": value}, nil
	case "count":
		parts, err := v.componentExpressions(node)
		if err != nil {
			return nil, err
		}
		if len(parts) != 1 {
			return nil, fmt.Errorf("OVAL count with %d components is not representable without changing population semantics", len(parts))
		}
		return map[string]any{"count": parts[0]}, nil
	case "merge":
		parts, err := v.componentExpressions(node)
		if err != nil {
			return nil, err
		}
		if len(parts) == 0 {
			return nil, fmt.Errorf("OVAL merge requires at least one component")
		}
		var values any = parts[0]
		if len(parts) > 1 {
			values = parts
		}
		sortMode := source.AttributeValue(node, "sort")
		if sortMode == "" {
			sortMode = "document"
		}
		order := source.AttributeValue(node, "order")
		if order == "" {
			order = "ascending"
		}
		return map[string]any{"merge": map[string]any{"delimiter": source.AttributeValue(node, "delimiter"), "sort": sortMode, "order": order, "values": values}}, nil
	case "arithmetic":
		parts, err := v.componentExpressions(node)
		if err != nil {
			return nil, err
		}
		if len(parts) < 2 {
			return nil, fmt.Errorf("OVAL arithmetic requires at least two components")
		}
		op := source.AttributeValue(node, "arithmetic_operation")
		if op != "add" && op != "multiply" {
			return nil, fmt.Errorf("OVAL arithmetic operation %q is unsupported", op)
		}
		return map[string]any{"arithmetic": map[string]any{"arithmetic_operation": op, "values": parts}}, nil
	case "escape_regex":
		parts, err := v.componentExpressions(node)
		if err != nil {
			return nil, err
		}
		if len(parts) != 1 {
			return nil, fmt.Errorf("OVAL escape_regex requires one component")
		}
		return map[string]any{"escape_regex": map[string]any{"value": parts[0]}}, nil
	case "glob_to_regex":
		parts, err := v.componentExpressions(node)
		if err != nil {
			return nil, err
		}
		if len(parts) != 1 {
			return nil, fmt.Errorf("OVAL glob_to_regex requires one component")
		}
		payload := map[string]any{"value": parts[0]}
		if raw := source.AttributeValue(node, "glob_noescape"); raw != "" {
			value, parseErr := strconv.ParseBool(strings.TrimSpace(raw))
			if parseErr != nil {
				return nil, fmt.Errorf("invalid glob_noescape %q: %w", raw, parseErr)
			}
			payload["glob_noescape"] = value
		}
		return map[string]any{"glob_to_regex": payload}, nil
	default:
		return nil, fmt.Errorf("OVAL Variable expression %q is not yet represented", node.Name)
	}
}

type staticVariablePopulation struct {
	values   []any
	datatype string
}

// lowerVariableObject resolves the exact finite constant Variable Object Set
// shape used by OVAL 5.12.3. A direct var_ref remains a normal Variable
// reference. An unfiltered Set over constant Variables is materialized as a
// typed native constant Variable so OVAL Item population and existence
// cardinality are preserved. Dynamic Variables, Filters, mixed datatypes,
// cycles, and oversized populations remain held.
func (v *variableLowerer) lowerVariableObject(object *source.Node) (string, error) {
	if object == nil || !strings.EqualFold(object.Name, "variable_object") {
		return "", fmt.Errorf("OVAL variable Object is missing")
	}
	objectID := source.AttributeValue(object, "id")
	if objectID == "" {
		return "", fmt.Errorf("OVAL variable Object has no id")
	}
	if len(object.Children) == 1 && object.Children[0].Name == "var_ref" {
		variableID := source.NodeText(object.Children[0])
		if variableID == "" {
			return "", fmt.Errorf("OVAL variable Object %q has an empty var_ref", objectID)
		}
		return v.lower(variableID)
	}
	population, err := v.staticVariableObjectPopulation(object, map[string]bool{})
	if err != nil {
		return "", err
	}
	name := v.nativeName(objectID)
	declaration := map[string]any{
		"kind": "constant",
		"expression": map[string]any{"literal": map[string]any{
			"datatype": nativeVariableDatatype(population.datatype),
			"value":    population.values,
		}},
	}
	if existing, ok := v.declarations[name]; ok {
		if !reflect.DeepEqual(existing, declaration) {
			return "", fmt.Errorf("OVAL variable Object %q has conflicting native declaration", objectID)
		}
		return name, nil
	}
	v.declarations[name] = declaration
	return name, nil
}

// lowerVariableObjectGroups preserves the source Item grouping for the finite
// unfiltered UNION shape used by OVAL variable_object self-assertions. Each
// direct var_ref is one source Object Item, even when that Variable contains
// multiple values. A flat literal population would change all/one/none
// cardinalities, so callers use these groups to emit child native Tests.
func (v *variableLowerer) lowerVariableObjectGroups(object *source.Node) ([]string, error) {
	if object == nil || !strings.EqualFold(object.Name, "variable_object") {
		return nil, fmt.Errorf("OVAL variable Object is missing")
	}
	if len(object.Children) == 1 && object.Children[0].Name == "var_ref" {
		name, err := v.lowerVariableObject(object)
		if err != nil {
			return nil, err
		}
		return []string{name}, nil
	}
	if len(object.Children) != 1 || object.Children[0].Name != "set" {
		return nil, fmt.Errorf("OVAL variable Object %q has unsupported grouping shape", source.AttributeValue(object, "id"))
	}
	set := object.Children[0]
	operator := strings.ToUpper(source.AttributeValue(set, "set_operator"))
	if operator != "UNION" {
		// INTERSECTION and COMPLEMENT have set-valued semantics, not source
		// Item grouping semantics.  The static population lowering below
		// already computes these finite sets exactly; retain one flattened
		// variable declaration rather than rejecting a valid OVAL object.
		name, err := v.lowerVariableObject(object)
		if err != nil {
			return nil, err
		}
		return []string{name}, nil
	}
	groups := make([]string, 0, len(set.Children))
	for _, child := range set.Children {
		if child.Name != "object_reference" || len(child.Children) != 0 {
			return nil, fmt.Errorf("OVAL variable Object %q grouping contains unsupported operand", source.AttributeValue(object, "id"))
		}
		operand, err := v.index.Object(source.NodeText(child))
		if err != nil {
			return nil, err
		}
		if len(operand.Children) != 1 || operand.Children[0].Name != "var_ref" {
			return nil, fmt.Errorf("OVAL variable Object %q grouping operand is not a direct var_ref", source.AttributeValue(object, "id"))
		}
		name, err := v.lowerVariableObject(operand)
		if err != nil {
			return nil, err
		}
		groups = append(groups, name)
	}
	if len(groups) < 2 {
		return nil, fmt.Errorf("OVAL variable Object %q grouping requires at least two operands", source.AttributeValue(object, "id"))
	}
	return groups, nil
}

func (v *variableLowerer) staticVariableObjectPopulation(object *source.Node, active map[string]bool) (staticVariablePopulation, error) {
	objectID := source.AttributeValue(object, "id")
	if objectID == "" {
		return staticVariablePopulation{}, fmt.Errorf("OVAL variable Object has no id")
	}
	if active[objectID] {
		return staticVariablePopulation{}, fmt.Errorf("OVAL cyclic static Variable Object Set at %q", objectID)
	}
	active[objectID] = true
	defer delete(active, objectID)

	if len(object.Children) == 1 && object.Children[0].Name == "var_ref" {
		variableID := source.NodeText(object.Children[0])
		variable := v.index.Variables[variableID]
		if variable == nil {
			return staticVariablePopulation{}, fmt.Errorf("OVAL Variable %q not found", variableID)
		}
		if variable.Name != "constant_variable" {
			return staticVariablePopulation{}, fmt.Errorf("OVAL variable Object Set uses nonconstant Variable %q", variableID)
		}
		values, datatype, err := constantVariableValues(variable)
		if err != nil {
			return staticVariablePopulation{}, err
		}
		return staticVariablePopulation{values: values, datatype: datatype}, nil
	}
	if len(object.Children) != 1 || object.Children[0].Name != "set" {
		return staticVariablePopulation{}, fmt.Errorf("OVAL variable Object %q has unsupported shape", objectID)
	}
	return v.staticVariableSetPopulation(object.Children[0], active)
}

func (v *variableLowerer) staticVariableSetPopulation(set *source.Node, active map[string]bool) (staticVariablePopulation, error) {
	operator := strings.ToUpper(source.AttributeValue(set, "set_operator"))
	if operator == "" {
		operator = "UNION"
	}
	if operator != "UNION" && operator != "INTERSECTION" && operator != "COMPLEMENT" {
		return staticVariablePopulation{}, fmt.Errorf("OVAL Variable Object Set operator %q is unsupported", operator)
	}
	if len(set.Children) < 1 || len(set.Children) > 2 {
		return staticVariablePopulation{}, fmt.Errorf("OVAL Variable Object Set operator %q requires one or two operands", operator)
	}
	if (operator == "INTERSECTION" || operator == "COMPLEMENT") && len(set.Children) != 2 {
		return staticVariablePopulation{}, fmt.Errorf("OVAL Variable Object Set operator %q requires two operands", operator)
	}
	operands := make([]staticVariablePopulation, 0, len(set.Children))
	for _, child := range set.Children {
		switch child.Name {
		case "object_reference":
			if len(child.Children) != 0 {
				return staticVariablePopulation{}, fmt.Errorf("OVAL Variable Object Set object_reference has children")
			}
			object, err := v.index.Object(source.NodeText(child))
			if err != nil {
				return staticVariablePopulation{}, err
			}
			population, err := v.staticVariableObjectPopulation(object, active)
			if err != nil {
				return staticVariablePopulation{}, err
			}
			operands = append(operands, population)
		case "set":
			population, err := v.staticVariableSetPopulation(child, active)
			if err != nil {
				return staticVariablePopulation{}, err
			}
			operands = append(operands, population)
		case "filter":
			return staticVariablePopulation{}, fmt.Errorf("OVAL Variable Object Set filters are not representable")
		default:
			return staticVariablePopulation{}, fmt.Errorf("OVAL Variable Object Set child %q is unsupported", child.Name)
		}
	}
	if len(operands) == 0 {
		return staticVariablePopulation{}, fmt.Errorf("OVAL Variable Object Set has no operands")
	}
	datatype := operands[0].datatype
	for _, operand := range operands[1:] {
		if operand.datatype != datatype {
			return staticVariablePopulation{}, fmt.Errorf("OVAL Variable Object Set mixes datatypes %q and %q", datatype, operand.datatype)
		}
	}
	values := operands[0].values
	switch operator {
	case "UNION":
		for _, operand := range operands[1:] {
			values = append(values, operand.values...)
		}
		values = uniqueStaticValues(values)
	case "INTERSECTION":
		values = intersectStaticValues(values, operands[1].values)
	case "COMPLEMENT":
		values = differenceStaticValues(values, operands[1].values)
	}
	if len(values) > maxStaticVariableObjectValues {
		return staticVariablePopulation{}, fmt.Errorf("OVAL Variable Object Set population exceeds bound %d", maxStaticVariableObjectValues)
	}
	return staticVariablePopulation{values: values, datatype: datatype}, nil
}

func constantVariableValues(variable *source.Node) ([]any, string, error) {
	if variable == nil || variable.Name != "constant_variable" {
		return nil, "", fmt.Errorf("OVAL Variable is not a constant Variable")
	}
	datatype := source.AttributeValue(variable, "datatype")
	if datatype == "" {
		return nil, "", fmt.Errorf("OVAL constant Variable %q has no datatype", source.AttributeValue(variable, "id"))
	}
	values := make([]any, 0, len(source.Children(variable, "value")))
	for _, value := range source.Children(variable, "value") {
		literal, err := typedLiteral(source.LexicalNodeText(value), datatype)
		if err != nil {
			return nil, "", err
		}
		values = append(values, literal)
	}
	if len(values) == 0 {
		return nil, "", fmt.Errorf("constant Variable %q has no value", source.AttributeValue(variable, "id"))
	}
	if len(values) > maxStaticVariableObjectValues {
		return nil, "", fmt.Errorf("constant Variable %q population exceeds bound %d", source.AttributeValue(variable, "id"), maxStaticVariableObjectValues)
	}
	return values, datatype, nil
}

func uniqueStaticValues(values []any) []any {
	result, seen := make([]any, 0, len(values)), map[string]bool{}
	for _, value := range values {
		encoded, _ := json.Marshal(value)
		key := string(encoded)
		if !seen[key] {
			seen[key] = true
			result = append(result, value)
		}
	}
	return result
}

func intersectStaticValues(left, right []any) []any {
	rightSet := map[string]bool{}
	for _, value := range right {
		encoded, _ := json.Marshal(value)
		rightSet[string(encoded)] = true
	}
	result := make([]any, 0, len(left))
	for _, value := range uniqueStaticValues(left) {
		encoded, _ := json.Marshal(value)
		if rightSet[string(encoded)] {
			result = append(result, value)
		}
	}
	return result
}

func differenceStaticValues(left, right []any) []any {
	rightSet := map[string]bool{}
	for _, value := range right {
		encoded, _ := json.Marshal(value)
		rightSet[string(encoded)] = true
	}
	result := make([]any, 0, len(left))
	for _, value := range uniqueStaticValues(left) {
		encoded, _ := json.Marshal(value)
		if !rightSet[string(encoded)] {
			result = append(result, value)
		}
	}
	return result
}

func (v *variableLowerer) objectComponentExpression(node *source.Node) (map[string]any, error) {
	objectRef := source.AttributeValue(node, "object_ref")
	itemField := source.AttributeValue(node, "item_field")
	if objectRef == "" || itemField == "" {
		return nil, fmt.Errorf("OVAL object_component requires object_ref and item_field")
	}
	recordField := source.AttributeValue(node, "record_field")
	object, err := v.index.Object(objectRef)
	if err != nil {
		return nil, err
	}
	// OVAL variable_object is a virtual Object whose value Item population is
	// supplied by a Variable or a finite constant Set of Variables.
	if strings.EqualFold(object.Name, "variable_object") {
		if itemField != "value" {
			return nil, fmt.Errorf("OVAL variable_object object_component item_field %q is not representable", itemField)
		}
		name, err := v.lowerVariableObject(object)
		if err != nil {
			return nil, err
		}
		return map[string]any{"variable": name}, nil
	}
	mapping, ok := mappingForObject(object, v.mappings)
	if !ok {
		return nil, fmt.Errorf("no pinned capability mapping for OVAL Object %q", object.Name)
	}
	objectValue, err := lowerObjectWithResolver(object, mapping, v.index, v)
	if err != nil {
		return nil, err
	}
	// A variable expression can evaluate Objects from multiple capabilities;
	// unlike a Test-level Object, its embedded Object must carry the mapping
	// identity for the RI to plan collection correctly.
	objectValue["capability"] = mapping.Capability
	field, ok := mapping.Native.StateFieldMap[itemField]
	if !ok {
		field = mapping.MigrationCrosswalk.State[itemField]
	}
	if field == "" || strings.Contains(field, ".") {
		return nil, fmt.Errorf("OVAL object_component item_field %q is absent from the pinned capability mapping", itemField)
	}
	if recordField != "" {
		record := false
		for _, datatype := range mapping.Native.FieldDatatypes[field] {
			if datatype == "record" {
				record = true
				break
			}
		}
		if !record {
			return nil, fmt.Errorf("OVAL object_component record_field %q requires record-valued item field %q", recordField, itemField)
		}
	}
	values := map[string]any{"object": objectValue, "field": field}
	if recordField == "" && mapping.Capability == "windows.wmi.query" && strings.EqualFold(object.Name, mapping.Source.Object) && field == "result" {
		wql := ""
		for _, child := range object.Children {
			if child.Name == "wql" {
				wql = source.NodeText(child)
				break
			}
		}
		// Legacy wmi57 Object semantics return the one property selected by
		// WQL as a scalar result.  The canonical WMI collector retains a
		// record, so a Variable object_component must carry the same explicit
		// member projection as a legacy State.  Multi-property queries remain
		// unlowered rather than guessing a member.
		if selected, ok := legacyWMISelectedField(wql); ok {
			values["record_field"] = selected
		}
	}
	if recordField != "" {
		// OVAL record-valued SQL/WMI results are projected by member name. Keep
		// this as an explicit native selector; flattening the record or
		// treating the member as a top-level Item field changes source meaning.
		values["record_field"] = recordField
	}
	return map[string]any{"values": values}, nil
}

var sqlServerCompatibilityVersions = map[string]string{
	"2016": "13\\.",
	"2017": "14\\.",
	"2019": "15\\.",
	"2022": "16\\.",
}

// translateSQLServerVersionSelector translates only the compatibility-year
// selector syntax used by the signed NIWC SQL Server SQLEXT corpus.  It does
// not guess how arbitrary SQL Server version expressions should map to a
// product-version string.  The returned value is a RE2-compatible prefix
// expression and the operation is always matches_regex when a translation is
// made.  A wildcard is already a valid product-version selector and is left
// unchanged.
func normalizeSQLServerGeneratedSelector(raw string) (string, bool) {
	candidate := strings.ReplaceAll(raw, `\\.`, `\.`)
	body := ""
	switch {
	case strings.HasPrefix(candidate, "^(?:") && strings.HasSuffix(candidate, ")"):
		body = candidate[4 : len(candidate)-1]
	case strings.HasPrefix(candidate, "^"):
		body = candidate[1:]
	default:
		return "", false
	}
	parts := strings.Split(body, "|")
	if len(parts) == 0 {
		return "", false
	}
	seen := map[string]bool{}
	for _, part := range parts {
		if seen[part] {
			return "", false
		}
		seen[part] = true
		valid := false
		for _, prefix := range sqlServerCompatibilityVersions {
			if part == prefix {
				valid = true
				break
			}
		}
		if !valid {
			return "", false
		}
	}
	return candidate, true
}

func translateSQLServerVersionSelector(raw, operation string) (value, nativeOp string, changed bool, err error) {
	nativeOp = operation
	if nativeOp == "" {
		nativeOp = "equals"
	}
	if strings.TrimSpace(raw) != raw || raw == "" {
		return "", "", false, fmt.Errorf("empty or whitespace-padded compatibility selector %q", raw)
	}
	if raw == ".*" {
		return raw, nativeOperation(nativeOp), false, nil
	}
	// A shared constant Variable may be lowered by several Objects. Once the
	// in-memory declaration has been translated, subsequent references must be
	// idempotent rather than attempting to parse the generated regex as a
	// compatibility-year source selector. Accept every prefix subset emitted
	// by this converter, not only the full four-year corpus expression.
	if normalized, ok := normalizeSQLServerGeneratedSelector(raw); ok {
		return normalized, "pattern match", normalized != raw, nil
	}
	normalized := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(nativeOp), "-", "_"), " ", "_"))
	switch normalized {
	case "equals", "pattern_match", "case_insensitive_equals":
		// supported
	default:
		return "", "", false, fmt.Errorf("operation %q cannot be represented after SQL Server version translation", operation)
	}
	parts := strings.Split(raw, "|")
	patterns := make([]string, 0, len(parts))
	seen := map[string]bool{}
	for _, part := range parts {
		if part == "" || seen[part] {
			return "", "", false, fmt.Errorf("ambiguous compatibility selector %q", raw)
		}
		prefix, ok := sqlServerCompatibilityVersions[part]
		if !ok {
			return "", "", false, fmt.Errorf("unsupported SQL Server compatibility year %q", part)
		}
		seen[part] = true
		patterns = append(patterns, prefix)
	}
	value = "^" + patterns[0]
	if len(patterns) > 1 {
		value = "^(?:" + strings.Join(patterns, "|") + ")"
	}
	return value, "pattern match", true, nil
}

func sqlServerEngineProven(object *source.Node, index source.OVALIndex) bool {
	engine := source.Child(object, "engine")
	if engine == nil || source.IsNil(engine) {
		return false
	}
	if ref := source.AttributeValue(engine, "var_ref"); ref != "" {
		variable := index.Variables[ref]
		if variable == nil || variable.Name != "constant_variable" {
			return false
		}
		values := source.Children(variable, "value")
		return len(values) == 1 && source.LexicalNodeText(values[0]) == "sqlserver"
	}
	operation := source.AttributeValue(engine, "operation")
	if operation != "" && strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(operation), "-", "_"), " ", "_")) != "equals" {
		return false
	}
	return source.LexicalNodeText(engine) == "sqlserver"
}

func sourceVariableUsedOnlyAsSQLVersion(index source.OVALIndex, sourceID string) bool {
	found := false
	invalidUse := false
	var inspect func(*source.Node)
	inspect = func(node *source.Node) {
		if node == nil || invalidUse {
			return
		}
		if source.AttributeValue(node, "var_ref") == sourceID {
			if node.Name != "version" {
				invalidUse = true
				return
			}
			found = true
		}
		for _, child := range node.Children {
			inspect(child)
		}
	}
	for _, object := range index.Objects {
		inspect(object)
	}
	for _, variable := range index.Variables {
		inspect(variable)
	}
	return found && !invalidUse
}

// prepareSQLServerVersionVariable proves and rewrites a constant version
// Variable before its native declaration is referenced.  The source Variable
// remains intact in the compatibility sidecar; the mutation is limited to the
// in-memory native declaration and only occurs for a version-only constant.
func prepareSQLServerVersionVariable(object, field *source.Node, index source.OVALIndex, variables *variableLowerer, legacySQLEXT bool) (string, error) {
	// Compatibility-year values belong only to the legacy NIWC SQLEXT
	// vocabulary. Canonical OVAL sql512 carries the DBMS product-version
	// string and must remain source-faithful; translating its literal would
	// silently change ordinary SQL512 semantics.
	if !legacySQLEXT {
		return "", nil
	}
	ref := source.AttributeValue(field, "var_ref")
	engineProven := sqlServerEngineProven(object, index)
	if !engineProven {
		// independent.sql is intentionally DBMS-neutral. Do not reject an
		// Oracle/MySQL/etc. version selector merely because it is not a SQL
		// Server compatibility year. If the source does look like the signed
		// SQL Server year family, however, fail closed rather than emit a known
		// false selector without proof of the engine.
		raw := source.LexicalNodeText(field)
		if ref != "" && variables != nil {
			if variable := index.Variables[ref]; variable != nil && variable.Name == "constant_variable" {
				values := source.Children(variable, "value")
				if len(values) == 1 {
					raw = source.LexicalNodeText(values[0])
				}
			}
		}
		if sqlServerCompatibilityYearSelector(raw) {
			return "", fmt.Errorf("engine is not statically proven to be sqlserver")
		}
		return "", nil
	}
	if ref == "" {
		return "", nil
	}
	variable := index.Variables[ref]
	if variable == nil || variable.Name != "constant_variable" {
		return "", fmt.Errorf("version Variable %q is not a constant", ref)
	}
	if !sourceVariableUsedOnlyAsSQLVersion(index, ref) {
		return "", fmt.Errorf("version Variable %q is reused outside SQL version selectors", ref)
	}
	if variables == nil {
		return "", fmt.Errorf("version Variable %q has no resolver", ref)
	}
	name, err := variables.lower(ref)
	if err != nil {
		return "", err
	}
	declaration, ok := variables.declarations[name].(map[string]any)
	if !ok {
		return "", fmt.Errorf("version Variable %q has no native declaration", ref)
	}
	expression, ok := declaration["expression"].(map[string]any)
	if !ok {
		return "", fmt.Errorf("version Variable %q has malformed native expression", ref)
	}
	literal, ok := expression["literal"].(map[string]any)
	if !ok {
		return "", fmt.Errorf("version Variable %q is not a literal", ref)
	}
	raw, ok := literal["value"].(string)
	if !ok {
		return "", fmt.Errorf("version Variable %q has a non-string literal", ref)
	}
	translated, _, changed, err := translateSQLServerVersionSelector(raw, source.AttributeValue(field, "operation"))
	if err != nil {
		return "", err
	}
	if changed {
		literal["value"] = translated
		variables.selectorTranslations = append(variables.selectorTranslations, SelectorTranslation{
			SourceObjectID: source.AttributeValue(object, "id"), SourceVariableID: ref, SourceField: "version",
			SourceOperation: source.AttributeValue(field, "operation"), SourceValue: raw,
			NativeOperation: "matches_regex", NativeValue: translated,
		})
		return "pattern match", nil
	}
	return "", nil
}

func sqlServerCompatibilityYearSelector(raw string) bool {
	if raw == "" || raw == ".*" {
		return false
	}
	for _, part := range strings.Split(raw, "|") {
		if _, ok := sqlServerCompatibilityVersions[part]; !ok {
			return false
		}
	}
	return true
}

// sqlSourceMapping aliases the pre-5.12.3 SQLEXT names used by the NIWC
// SQL Server STIGs to the canonical sql512 capability.  SQLEXT and sql512
// carry the same five selectors and result State shape in these signed
// benchmarks; the alias is deliberately limited to the independent namespace
// and this capability.  It is a migration alias, not a second native
// capability or a relaxed mapping lookup.
func sqlSourceMapping(mapping profile.Mapping, sourceName string) profile.Mapping {
	if mapping.Capability != "independent.sql" || mapping.Source.Namespace != "http://oval.mitre.org/XMLSchema/oval-definitions-5#independent" {
		return mapping
	}
	// The three SQLEXT declarations form one source family.  Once any
	// member selects the alias, use the complete family so Test validation
	// remains internally consistent while lowering its Object and State.
	switch sourceName {
	case "sqlext_test", "sqlext_object", "sqlext_state":
		mapping.Source.Test = "sqlext_test"
		mapping.Source.Object = "sqlext_object"
		mapping.Source.State = "sqlext_state"
	}
	return mapping
}

// legacyWMISourceMapping aliases the pre-5.12.3 OVAL wmi_* family to the
// canonical wmi57 contract.  The source capability crosswalk marks this
// family as a deprecated migration, but the legacy Object still has a
// lossless one-property WQL projection that can be represented by the native
// record capability.  The alias is limited to the Windows namespace and the
// three source element names; it does not broaden arbitrary WMI grammar.
func legacyWMISourceMapping(mapping profile.Mapping, sourceName string) profile.Mapping {
	if mapping.Capability != "windows.wmi.query" || mapping.Source.Namespace != "http://oval.mitre.org/XMLSchema/oval-definitions-5#windows" {
		return mapping
	}
	if aliases := mapping.MigrationCrosswalk.ValueMaps["capability"]; aliases["wmi"] != "migration_error_deprecated" {
		return mapping
	}
	switch sourceName {
	case "wmi_test", "wmi_object", "wmi_state":
		mapping.Source.Test = "wmi_test"
		mapping.Source.Object = "wmi_object"
		mapping.Source.State = "wmi_state"
	}
	return mapping
}

func sourceCompatibilityMapping(mapping profile.Mapping, sourceName string) profile.Mapping {
	mapping = sqlSourceMapping(mapping, sourceName)
	return legacyWMISourceMapping(mapping, sourceName)
}

func mappingForObject(object *source.Node, mappings map[string]profile.Mapping) (profile.Mapping, bool) {
	if object == nil {
		return profile.Mapping{}, false
	}
	capabilities := make([]string, 0, len(mappings))
	for capability := range mappings {
		capabilities = append(capabilities, capability)
	}
	sort.Strings(capabilities)
	for _, capability := range capabilities {
		mapping := mappings[capability]
		mapping = sourceCompatibilityMapping(mapping, object.Name)
		if strings.EqualFold(mapping.Source.Object, object.Name) && (mapping.Source.Namespace == "" || mapping.Source.Namespace == object.Namespace) {
			return mapping, true
		}
	}
	return profile.Mapping{}, false
}

func (v *variableLowerer) componentExpressions(node *source.Node) ([]any, error) {
	parts := make([]any, 0, len(node.Children))
	for _, child := range node.Children {
		part, err := v.expression(child)
		if err != nil {
			return nil, err
		}
		parts = append(parts, part)
	}
	return parts, nil
}

func parseFunctionInt(node *source.Node, name string) (int, error) {
	value := source.AttributeValue(node, name)
	if value == "" {
		return 0, fmt.Errorf("OVAL %s has no %s", node.Name, name)
	}
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("invalid %s: %w", name, err)
	}
	return parsed, nil
}

func nativeVariableDatatype(datatype string) string {
	switch strings.ToLower(datatype) {
	case "int", "long", "unsigned_int", "unsigned_long":
		return "integer"
	case "evr_string":
		return "rpm_evr"
	case "debian_evr_string":
		return "debian_evr"
	case "ipv4_address":
		return "ipv4"
	case "ipv6_address":
		return "ipv6"
	default:
		return datatype
	}
}

func collectExternalBindings(rule source.Rule, benchmark source.Benchmark, index source.OVALIndex) (map[string]externalBinding, error) {
	bindings := map[string]externalBinding{}
	if rule.SourceTree == nil {
		return bindings, nil
	}
	var exports []*source.Node
	var walk func(*source.Node)
	walk = func(node *source.Node) {
		if node == nil {
			return
		}
		if node.Name == "check-export" {
			exports = append(exports, node)
		}
		for _, child := range node.Children {
			walk(child)
		}
	}
	walk(rule.SourceTree)
	for _, export := range exports {
		exportName := source.AttributeValue(export, "export-name")
		valueID := source.AttributeValue(export, "value-id")
		if exportName == "" || valueID == "" {
			return nil, fmt.Errorf("XCCDF check-export requires export-name and value-id")
		}
		variable := index.Variables[exportName]
		if variable == nil || variable.Name != "external_variable" {
			return nil, fmt.Errorf("XCCDF check-export %q does not resolve to an external OVAL Variable", exportName)
		}
		var value *source.Value
		for i := range benchmark.Values {
			if benchmark.Values[i].ID == valueID {
				value = &benchmark.Values[i]
				break
			}
		}
		if value == nil {
			return nil, fmt.Errorf("XCCDF check-export %q references Value %q that is not present", exportName, valueID)
		}
		binding, err := makeExternalBinding(exportName, variable, *value)
		if err != nil {
			return nil, err
		}
		if prior, exists := bindings[exportName]; exists && prior.parameterID != binding.parameterID {
			return nil, fmt.Errorf("external OVAL Variable %q has conflicting XCCDF check-export bindings", exportName)
		}
		bindings[exportName] = binding
	}
	return bindings, nil
}

func makeUnboundExternalBinding(sourceID string, variable *source.Node) (externalBinding, error) {
	sourceDatatype := source.AttributeValue(variable, "datatype")
	nativeDatatype, ok := nativeInputDatatype(sourceDatatype)
	if !ok {
		return externalBinding{}, fmt.Errorf("OVAL external Variable %q datatype %q is not representable as a native Input", sourceID, sourceDatatype)
	}
	for range source.Children(variable, "possible_restriction") {
		return externalBinding{}, fmt.Errorf("OVAL external Variable %q possible_restriction is not yet represented", sourceID)
	}
	inputName := stableNativeID("input", sourceID, "-input")
	parameterID := inputName
	contract := map[string]any{"datatype": nativeDatatype, "cardinality": "exactly_one", "required": true}
	comment := source.AttributeValue(variable, "comment")
	if comment != "" {
		contract["description"] = comment
	}
	parameter := map[string]any{
		"id": parameterID, "source_id": sourceID, "datatype": nativeDatatype,
		"title": comment, "source_node": nodeValue(variable),
	}
	return externalBinding{inputName: inputName, parameterID: parameterID, contract: contract, parameter: parameter}, nil
}

func makeExternalBinding(sourceID string, variable *source.Node, value source.Value) (externalBinding, error) {
	sourceDatatype := source.AttributeValue(variable, "datatype")
	nativeDatatype := nativeVariableDatatype(sourceDatatype)
	valueDatatype := source.AttributeValue(value.SourceTree, "type")
	if valueDatatype == "" {
		valueDatatype = "string"
	}
	nativeValueDatatype, ok := nativeInputDatatype(valueDatatype)
	if !ok {
		return externalBinding{}, fmt.Errorf("XCCDF Value %q type %q is not representable as a native Input", value.ID, valueDatatype)
	}
	if !(valueDatatype == "number" && (nativeDatatype == "integer" || nativeDatatype == "float")) && nativeDatatype != nativeValueDatatype {
		return externalBinding{}, fmt.Errorf("check-export source/Variable datatype mismatch for %q: OVAL %q versus XCCDF Value %q", sourceID, sourceDatatype, valueDatatype)
	}
	contract := map[string]any{"datatype": nativeDatatype, "cardinality": "exactly_one", "required": true}
	if variableComment := source.AttributeValue(variable, "comment"); variableComment != "" {
		contract["description"] = variableComment
	} else if value.Title != "" {
		contract["description"] = value.Title
	}
	allowed := make([]any, 0)
	if value.SourceTree != nil {
		for range source.Children(value.SourceTree, "complex-value") {
			return externalBinding{}, fmt.Errorf("XCCDF Value %q complex-value is not yet represented as a native Input constraint", value.ID)
		}
		for _, child := range source.Children(value.SourceTree, "value") {
			literal, err := typedLiteral(source.LexicalNodeText(child), sourceDatatype)
			if err != nil {
				return externalBinding{}, fmt.Errorf("XCCDF Value %q: %w", value.ID, err)
			}
			allowed = append(allowed, literal)
		}
	}
	for _, child := range source.Children(variable, "possible_restriction") {
		_ = child
		return externalBinding{}, fmt.Errorf("external OVAL Variable %q possible_restriction is not yet represented", sourceID)
	}
	for _, child := range source.Children(variable, "possible_value") {
		literal, err := typedLiteral(source.LexicalNodeText(child), sourceDatatype)
		if err != nil {
			return externalBinding{}, fmt.Errorf("external OVAL Variable %q: %w", sourceID, err)
		}
		allowed = append(allowed, literal)
	}
	if len(allowed) > 0 {
		contract["constraints"] = map[string]any{"allowed": allowed}
	}
	return externalBinding{
		inputName:   stableNativeID("input", sourceID, "-input"),
		parameterID: stableNativeID("input", value.ID, "-input"),
		contract:    contract,
	}, nil
}

func nativeInputDatatype(datatype string) (string, bool) {
	switch strings.ToLower(datatype) {
	case "string":
		return "string", true
	case "boolean":
		return "boolean", true
	case "int", "integer":
		return "integer", true
	case "float", "number":
		return "float", true
	case "version":
		return "version", true
	case "binary":
		return "binary", true
	case "evr_string", "rpm_evr":
		return "rpm_evr", true
	case "debian_evr_string", "debian_evr":
		return "debian_evr", true
	case "fileset_revision", "ios_version":
		return datatype, true
	case "ipv4_address", "ipv4":
		return "ipv4", true
	case "ipv6_address", "ipv6":
		return "ipv6", true
	default:
		return "", false
	}
}

type definitionLowerer struct {
	index        source.OVALIndex
	mappings     map[string]profile.Mapping
	assessmentID string
	tests        map[string]loweredTest
	nativeIDs    map[string]string
	definitions  map[string]bool
	variables    *variableLowerer
}

// isOVALCheckRef classifies the referenced component, not only the parent
// XCCDF <check> system. SCAP 1.4 benchmarks frequently put an OCIL
// check-content-ref inside an OVAL check element (for example, the hybrid
// selector). Treating the inherited parent system as authoritative falsely
// turns the OCIL alternative into a second OVAL Definition and holds the
// Rule as compound. A named source component has the stronger QName identity;
// the system is the fallback for nameless/legacy references.
func isOVALCheckRef(candidate source.CheckRef) bool {
	name := strings.ToLower(strings.TrimSpace(candidate.Name))
	if strings.HasPrefix(name, "ocil:") {
		return false
	}
	if strings.HasPrefix(name, "oval:") {
		return true
	}
	return strings.Contains(strings.ToLower(candidate.System), "oval")
}

func LowerRule(pkg source.Package, benchmark source.Benchmark, rule source.Rule, index source.OVALIndex, mappings map[string]profile.Mapping) Lowered {
	return LowerRuleWithDefaults(pkg, benchmark, rule, index, mappings, nil)
}

func LowerRuleWithDefaults(pkg source.Package, benchmark source.Benchmark, rule source.Rule, index source.OVALIndex, mappings map[string]profile.Mapping, sourceDefaults *source.OVALSchemaDefaults) Lowered {
	result := Lowered{NativeIDs: map[string]string{}, AssessmentIDs: map[string]string{}}
	if len(rule.CheckRefs) == 0 {
		return held(result, "Rule has no check-content-ref")
	}
	ovalChecks := make([]source.CheckRef, 0, len(rule.CheckRefs))
	seenOVALDefinitions := map[string]bool{}
	for _, candidate := range rule.CheckRefs {
		if !isOVALCheckRef(candidate) {
			continue
		}
		// XCCDF commonly publishes the same OVAL Definition once for the
		// default/empty selector and once for selector="automated". Those
		// references are one source computation, not a compound boolean.
		// Deduplicate only identical Definition IDs; distinct Definitions
		// remain held until their XCCDF check composition is represented.
		if candidate.Name != "" && seenOVALDefinitions[candidate.Name] {
			continue
		}
		if candidate.Name != "" {
			seenOVALDefinitions[candidate.Name] = true
		}
		ovalChecks = append(ovalChecks, candidate)
	}
	if len(ovalChecks) > 1 {
		return held(result, fmt.Sprintf("Rule has %d OVAL check-content-ref entries; compound XCCDF check semantics require explicit lowering", len(ovalChecks)))
	}
	check := source.CheckRef{}
	if len(ovalChecks) == 1 {
		check = ovalChecks[0]
	}
	if check.Name == "" {
		// OCIL and other non-OVAL checks remain executable as an explicit
		// manual Assessment. This is a source-kind dispatch, not a legacy
		// procedure-conversion fallback: the emitted document still conforms to
		// the pinned native Assessment schema and retains every source check
		// linkage in the compatibility sidecar.
		if len(rule.CheckRefs) > 0 {
			return lowerManualRule(pkg, benchmark, rule)
		}
		return held(result, "Rule has no check-content-ref")
	}
	definition, err := index.Definition(check.Name)
	if err != nil {
		return held(result, err.Error())
	}
	assessmentID := stableNativeID("assessment", benchmark.ID+"\x00"+rule.ID, "-assessment")
	external, err := collectExternalBindings(rule, benchmark, index)
	if err != nil {
		return held(result, err.Error())
	}
	variables := &variableLowerer{index: index, mappings: mappings, external: external, inputs: map[string]any{}, inputBindings: map[string]string{}, inputParameters: map[string]map[string]any{}, declarations: map[string]any{}, resolving: map[string]bool{}, sourceDefaults: sourceDefaults}
	lowerer := &definitionLowerer{
		index: index, mappings: mappings, assessmentID: assessmentID, variables: variables,
		tests: map[string]loweredTest{}, nativeIDs: map[string]string{}, definitions: map[string]bool{},
	}
	expression, err := lowerer.lowerDefinition(check.Name)
	if err != nil {
		return held(result, err.Error())
	}
	result.SelectorTranslations = append(result.SelectorTranslations, variables.selectorTranslations...)
	if len(lowerer.tests) == 0 {
		return held(result, "OVAL Definition contains no lowerable Test")
	}
	tests := make(map[string]any, len(lowerer.tests))
	for _, loweredTest := range lowerer.tests {
		tests[loweredTest.ID] = loweredTest.Document
	}
	document := map[string]any{"assessment": map[string]any{
		"id":               assessmentID,
		"version":          1,
		"assessment_title": firstTitle(rule.Titles),
		"mode":             "automated",
		"class":            "compliance",
		"specification":    map[string]any{"id": "scap-ng.pre-alpha.assessment", "version": "0.4.1"},
		"tests":            tests,
		"evaluate":         expression,
	}}
	if len(variables.declarations) > 0 {
		document["assessment"].(map[string]any)["variables"] = variables.declarations
	}
	if len(variables.inputs) > 0 {
		document["assessment"].(map[string]any)["inputs"] = variables.inputs
	}
	result.InputParameters = variables.inputParameters
	result.Document = &NativeDocument{Kind: "assessment", Path: "assessments/" + assessmentID + ".json", SourceRule: rule.ID, SourceHash: pkg.SourceSHA256, Document: document}
	canonical, err := json.Marshal(document)
	if err != nil {
		return held(result, "marshal native document for hashing: "+err.Error())
	}
	sum := sha256.Sum256(canonical)
	result.Document.DocumentSHA256 = hex.EncodeToString(sum[:])
	ruleID := stableNativeID("rule", rule.ID, "")
	ruleDocument, err := makeNativeRule(rule, ruleID, assessmentID, pkg.SourceSHA256, lowerer.variables.inputBindings)
	if err != nil {
		return held(result, err.Error())
	}
	result.Documents = append(result.Documents, *result.Document)
	hasManualAlternative := false
	manualRefs := nonOVALCheckRefs(rule.CheckRefs)
	if len(manualRefs) > 0 {
		choices := ruleDocument.Document["rule"].(map[string]any)["assessment_choices"].(map[string]any)
		for i, candidate := range manualRefs {
			suffix := "-manual-assessment"
			choiceName := "manual"
			if i > 0 {
				suffix = fmt.Sprintf("-manual-assessment-%d", i+1)
				choiceName = fmt.Sprintf("manual-%d", i+1)
			}
			idSource := benchmark.ID + "\x00" + rule.ID
			if i > 0 {
				idSource += "\x00" + candidate.Name + "\x00" + candidate.Selector
			}
			manualID := stableNativeID("assessment", idSource, suffix)
			manualAssessment, err := makeManualAssessmentDocumentForRefs(pkg, benchmark, rule, manualID, []source.CheckRef{candidate})
			if err != nil {
				return held(result, "preserve non-OVAL check alternative: "+err.Error())
			}
			choices[choiceName] = map[string]any{"assessment": manualID}
			result.Documents = append(result.Documents, manualAssessment)
			result.NativeIDs[candidate.Name] = manualID
		}
		canonical, err := json.Marshal(ruleDocument.Document)
		if err != nil {
			return held(result, "hash Rule with manual alternative: "+err.Error())
		}
		sum := sha256.Sum256(canonical)
		ruleDocument.DocumentSHA256 = hex.EncodeToString(sum[:])
		hasManualAlternative = true
	}
	result.Documents = append(result.Documents, *ruleDocument)
	result.NativeIDs[rule.ID] = ruleID
	result.AssessmentIDs[rule.ID] = assessmentID
	result.NativeIDs[check.Name] = assessmentID
	for sourceID, nativeID := range lowerer.nativeIDs {
		result.NativeIDs[sourceID] = nativeID
	}
	result.NativeIDs[definitionID(definition)] = assessmentID
	for definitionID := range lowerer.definitions {
		result.NativeIDs[definitionID] = assessmentID
	}
	result.Status = "converted_with_hold"
	if hasManualAlternative {
		result.Reason = "schema-directed OVAL lowering selected as default; non-OVAL XCCDF check references preserved as distinct nondefault manual Assessment alternatives; full semantic equivalence remains unqualified"
	} else {
		result.Reason = "schema-directed native lowering; source linkage and full semantic equivalence remain unqualified"
	}
	return result
}

func (l *definitionLowerer) lowerDefinition(id string) (map[string]any, error) {
	if l.definitions[id] {
		return nil, fmt.Errorf("OVAL Definition inheritance cycle at %q", id)
	}
	l.definitions[id] = true
	defer delete(l.definitions, id)
	definition, err := l.index.Definition(id)
	if err != nil {
		return nil, err
	}
	l.nativeIDs[id] = l.assessmentID
	criteria := source.Children(definition, "criteria")
	if len(criteria) != 1 {
		return nil, fmt.Errorf("definition %q has %d criteria roots; expected exactly one", id, len(criteria))
	}
	return l.lowerCriteria(criteria[0])
}

func (l *definitionLowerer) lowerCriteria(criteria *source.Node) (map[string]any, error) {
	operator := strings.ToLower(source.AttributeValue(criteria, "operator"))
	if operator == "" {
		operator = "and"
	}
	if operator != "and" && operator != "or" && operator != "one" && operator != "xor" {
		return nil, fmt.Errorf("OVAL criteria operator %q is unsupported", operator)
	}
	var expressions []any
	for _, child := range criteria.Children {
		switch strings.ToLower(child.Name) {
		case "criterion":
			testRef := source.AttributeValue(child, "test_ref")
			if testRef == "" {
				return nil, fmt.Errorf("OVAL criterion has no test_ref")
			}
			testExpression, err := l.lowerTestRef(testRef)
			if err != nil {
				return nil, err
			}
			if strings.EqualFold(source.AttributeValue(child, "negate"), "true") {
				testExpression = map[string]any{"not": testExpression}
			}
			expressions = append(expressions, testExpression)
		case "extend_definition":
			definitionRef := source.AttributeValue(child, "definition_ref")
			if definitionRef == "" {
				return nil, fmt.Errorf("OVAL extend_definition has no definition_ref")
			}
			expression, err := l.lowerDefinition(definitionRef)
			if err != nil {
				return nil, err
			}
			// OVAL permits negate on extend_definition itself. The
			// inherited Definition expression must be reduced first, then
			// negated at this edge; dropping this attribute collapses the
			// canonical true/false inheritance witnesses into the wrong result.
			if strings.EqualFold(source.AttributeValue(child, "negate"), "true") {
				expression = map[string]any{"not": expression}
			}
			expressions = append(expressions, expression)
		case "criteria":
			expression, err := l.lowerCriteria(child)
			if err != nil {
				return nil, err
			}
			expressions = append(expressions, expression)
		default:
			return nil, fmt.Errorf("OVAL criteria child %q is unsupported", child.Name)
		}
	}
	if len(expressions) == 0 {
		return nil, fmt.Errorf("OVAL criteria has no conditions")
	}
	var expression map[string]any
	if len(expressions) == 1 {
		expression = expressions[0].(map[string]any)
	} else {
		expression = map[string]any{operator: expressions}
	}
	// OVAL permits negate on a nested criteria node. Apply it after the
	// node's own operator has been assembled; dropping it changes Definition
	// truth tables (notably AND/ONE/XOR self-assertion cases).
	if strings.EqualFold(source.AttributeValue(criteria, "negate"), "true") {
		return map[string]any{"not": expression}, nil
	}
	return expression, nil
}

func (l *definitionLowerer) lowerTestRef(id string) (map[string]any, error) {
	if existing, ok := l.tests[id]; ok {
		if existing.Expression != nil {
			return existing.Expression, nil
		}
		return map[string]any{"test": existing.ID}, nil
	}
	test, err := l.index.Test(id)
	if err != nil {
		return nil, err
	}
	lowered, err := lowerSourceTest(test, l.index, l.mappings, l.variables)
	if err != nil {
		return nil, err
	}
	for sourceID, nativeID := range lowered.NativeIDs {
		l.nativeIDs[sourceID] = nativeID
	}
	if len(lowered.Components) > 0 {
		for _, component := range lowered.Components {
			l.tests[component.ID] = component
		}
		return lowered.Expression, nil
	}
	l.tests[id] = lowered
	return map[string]any{"test": lowered.ID}, nil
}

var legacyWMIProjectionRE = regexp.MustCompile(`(?is)^\s*select\s+([A-Za-z_][A-Za-z0-9_]*)\s+from\s+\S+.*$`)

// legacyWMISelectedField proves the narrow OVAL 5.12.3 wmi57 projection
// contract: the legacy Object selects exactly one named property.  The
// canonical WMI capability returns records, so this source shape is projected
// into that record before a scalar State predicate is lowered.  Queries that
// select multiple fields, aliases, expressions or * are deliberately held;
// guessing a projection would change source semantics.
func legacyWMISelectedField(wql string) (string, bool) {
	matches := legacyWMIProjectionRE.FindStringSubmatch(wql)
	if len(matches) != 2 {
		return "", false
	}
	return matches[1], true
}

func projectLegacyWMIState(state *source.Node, field string) (*source.Node, error) {
	if state == nil || field == "" {
		return nil, fmt.Errorf("legacy WMI State projection requires a State and selected field")
	}
	projected := *state
	projected.Attributes = append([]source.Attribute(nil), state.Attributes...)
	projected.Children = append([]*source.Node(nil), state.Children...)
	found := false
	for i, child := range state.Children {
		if child.Name != "result" {
			continue
		}
		if source.AttributeValue(child, "datatype") == "record" || len(source.Children(child, "field")) != 0 {
			return state, nil
		}
		result := *child
		result.Attributes = append([]source.Attribute(nil), child.Attributes...)
		result.Children = nil
		setSourceAttribute(&result.Attributes, "datatype", "record")
		fieldNode := *child
		fieldNode.Name = "field"
		fieldNode.Attributes = append([]source.Attribute(nil), child.Attributes...)
		removeSourceAttribute(&fieldNode.Attributes, "datatype")
		setSourceAttribute(&fieldNode.Attributes, "name", field)
		result.Children = []*source.Node{&fieldNode}
		projected.Children[i] = &result
		found = true
	}
	if !found {
		return nil, fmt.Errorf("legacy WMI State has no scalar result to project")
	}
	return &projected, nil
}

func setSourceAttribute(attributes *[]source.Attribute, name, value string) {
	for i := range *attributes {
		if (*attributes)[i].Name == name {
			(*attributes)[i].Value = value
			return
		}
	}
	*attributes = append(*attributes, source.Attribute{Name: name, Value: value})
}

func removeSourceAttribute(attributes *[]source.Attribute, name string) {
	filtered := (*attributes)[:0]
	for _, attribute := range *attributes {
		if attribute.Name != name {
			filtered = append(filtered, attribute)
		}
	}
	*attributes = filtered
}

func lowerSourceTest(test *source.Node, index source.OVALIndex, mappings map[string]profile.Mapping, variables *variableLowerer) (loweredTest, error) {
	result := loweredTest{ID: stableNativeID("test", source.AttributeValue(test, "id"), "-test"), NativeIDs: map[string]string{}}
	mapping, ok := mappingForTest(test, mappings)
	if !ok {
		return result, fmt.Errorf("no pinned capability mapping for OVAL Test %q", test.Name)
	}
	if !strings.EqualFold(test.Name, mapping.Source.Test) {
		return result, fmt.Errorf("OVAL Test %q does not match mapping %q", test.Name, mapping.Source.Test)
	}
	// Some source Test types are intentionally objectless.  The canonical
	// independent.unknown mapping declares a fixed result and explicitly
	// forbids introducing a meaningless Object, State, or runtime comparator.
	// Handle that mapping before the ordinary capability path, whose one-Object
	// invariant is correct for collection-backed Tests but not for this source
	// construct.
	if mapping.Native.FixedResult != "" {
		if mapping.Native.FixedResult != "unknown" {
			return result, fmt.Errorf("OVAL Test %q uses unsupported fixed result %q", source.AttributeValue(test, "id"), mapping.Native.FixedResult)
		}
		if mapping.Native.TestSource == nil || mapping.Native.TestSource.Kind != "none" {
			return result, fmt.Errorf("OVAL Test %q fixed result has an invalid test_source mapping", source.AttributeValue(test, "id"))
		}
		if mapping.Source.Object != "" || mapping.Source.State != "" || len(source.Children(test, "object")) != 0 || len(source.Children(test, "state")) != 0 {
			return result, fmt.Errorf("OVAL Test %q fixed-result mapping conflicts with source Object/State references", source.AttributeValue(test, "id"))
		}
		comment := source.AttributeValue(test, "comment")
		if comment == "" {
			comment = "Converted source Test " + source.AttributeValue(test, "id")
		}
		// The active Test schema requires a presence-only require envelope even
		// for a fixed-result capability.  The independent.unknown evaluator
		// owns the result; this structural envelope is not a source existence
		// assertion and is never used to manufacture PASS/FAIL evidence.
		document := map[string]any{
			"test_title": comment,
			"capability": mapping.Capability,
			"require":    map[string]any{"item_requirement": map[string]any{"items_found": "one_or_more"}},
		}
		result.Document = document
		result.NativeIDs[source.AttributeValue(test, "id")] = result.ID
		return result, nil
	}
	objects := source.Children(test, "object")
	if len(objects) != 1 {
		return result, fmt.Errorf("OVAL Test %q has %d object references; native lowering requires exactly one", source.AttributeValue(test, "id"), len(objects))
	}
	objectRef := source.AttributeValue(objects[0], "object_ref")
	if objectRef == "" {
		return result, fmt.Errorf("OVAL Test %q has no object_ref", source.AttributeValue(test, "id"))
	}
	object, err := index.Object(objectRef)
	if err != nil {
		return result, err
	}
	if mapping.Source.Object == "" {
		return result, fmt.Errorf("schema-mapping-gap: capability mapping for OVAL Test %q has no source Object", source.AttributeValue(test, "id"))
	}
	if !strings.EqualFold(object.Name, mapping.Source.Object) {
		return result, fmt.Errorf("source-invalid: OVAL Test %q requires Object %q but references %q", source.AttributeValue(test, "id"), mapping.Source.Object, object.Name)
	}
	states := make([]*source.Node, 0, len(source.Children(test, "state")))
	stateRefs := make([]string, 0, len(source.Children(test, "state")))
	for _, stateReference := range source.Children(test, "state") {
		stateRef := source.AttributeValue(stateReference, "state_ref")
		if stateRef == "" {
			return result, fmt.Errorf("OVAL Test %q has a state reference with no state_ref", source.AttributeValue(test, "id"))
		}
		stateRefs = append(stateRefs, stateRef)
		state, stateErr := index.State(stateRef)
		if stateErr != nil {
			return result, stateErr
		}
		if mapping.Source.State == "" {
			return result, fmt.Errorf("schema-mapping-gap: capability mapping for OVAL Test %q has no source State", source.AttributeValue(test, "id"))
		}
		if !strings.EqualFold(state.Name, mapping.Source.State) {
			return result, fmt.Errorf("source-invalid: OVAL Test %q requires State %q but references %q", source.AttributeValue(test, "id"), mapping.Source.State, state.Name)
		}
		states = append(states, state)
	}
	var objectValue map[string]any
	testVariable := ""
	var groupedVariables []string
	if mapping.Native.TestSource != nil && mapping.Native.TestSource.Kind == "variable" {
		if variables == nil {
			return result, fmt.Errorf("OVAL variable Object %q has no Variable resolver", objectRef)
		}
		groupedVariables, err = variables.lowerVariableObjectGroups(object)
		if err != nil {
			return result, err
		}
		testVariable = groupedVariables[0]
		result.NativeIDs[objectRef] = testVariable
	} else {
		objectValue, err = lowerObjectWithResolver(object, mapping, index, variables)
		if err != nil {
			return result, err
		}
	}
	legacyWMIField := ""
	if mapping.Capability == "windows.wmi.query" && strings.EqualFold(object.Name, mapping.Source.Object) {
		wql := ""
		for _, child := range object.Children {
			if child.Name == "wql" {
				wql = source.NodeText(child)
				break
			}
		}
		if selected, ok := legacyWMISelectedField(wql); ok {
			legacyWMIField = selected
		}
	}
	stateFields := make([]map[string]any, 0, len(states))
	stateContext := compatibilityContext{
		StateOperator:    source.AttributeValue(test, "state_operator"),
		TestExistence:    source.AttributeValue(test, "check_existence"),
		ExpectedDatatype: "",
	}
	if testVariable != "" {
		// A variable Object carries the source Variable's declared datatype.
		// OVAL variable_state values commonly omit their lexical datatype,
		// but the comparison is still against that typed Variable result.
		varRef := source.NodeText(source.Child(object, "var_ref"))
		if variable := variables.index.Variables[varRef]; variable != nil {
			// OVAL 5.12.3 explicitly states that time_difference always
			// returns an integer, even when its source Variable declaration
			// is string (the declaration types the operands, not the function
			// result). Preserve that normative result type at the State
			// comparison boundary; otherwise a numeric source State is lowered
			// as a quoted string and the strict RI correctly holds it.
			if len(variable.Children) == 1 && variable.Children[0].Name == "time_difference" {
				stateContext.ExpectedDatatype = "integer"
			} else {
				stateContext.ExpectedDatatype = nativeVariableDatatype(source.AttributeValue(variable, "datatype"))
			}
		}
	}
	for _, state := range states {
		stateToLower := state
		if legacyWMIField != "" {
			stateToLower, err = projectLegacyWMIState(state, legacyWMIField)
			if err != nil {
				return result, err
			}
		}
		fields, stateErr := lowerStateWithResolverContext(stateToLower, mapping, variables, stateContext)
		if stateErr != nil {
			return result, stateErr
		}
		if len(fields) > 0 {
			stateFields = append(stateFields, fields)
		}
	}
	var fields any
	if len(stateFields) == 1 {
		fields = stateFields[0]
	}
	if len(stateFields) > 1 {
		operator := strings.ToLower(source.AttributeValue(test, "state_operator"))
		if operator == "" {
			operator = "and"
		}
		if operator != "and" && operator != "or" {
			return result, fmt.Errorf("OVAL Test %q has unsupported state_operator %q", source.AttributeValue(test, "id"), operator)
		}
		branches := make([]any, 0, len(stateFields))
		for _, stateField := range stateFields {
			branches = append(branches, map[string]any{"fields": stateField})
		}
		fields = map[string]any{operator: branches}
	}
	itemsFound := existence(mapping, source.AttributeValue(test, "check_existence"))
	// OVAL's Windows userright State uses an empty trustee_name entity to
	// assert that the selected privilege has no assigned trustees. A complete
	// empty assignment population is therefore the source-faithful witness;
	// requiring a synthetic Item would manufacture an assignment. Keep this
	// narrow to the typed, single-State userright shape and preserve explicit
	// only-one/none existence controls.
	if mapping.Capability == "windows.userright" &&
		(source.AttributeValue(test, "check_existence") == "" ||
			source.AttributeValue(test, "check_existence") == "at_least_one_exists" ||
			source.AttributeValue(test, "check_existence") == "all_exist") &&
		(source.AttributeValue(test, "check") == "" || source.AttributeValue(test, "check") == "all") &&
		(source.AttributeValue(test, "state_operator") == "" || source.AttributeValue(test, "state_operator") == "AND") &&
		len(stateRefs) == 1 && userRightEmptyTrusteeState(index, stateRefs[0]) {
		itemsFound = "zero_or_more"
	}
	require := map[string]any{"item_requirement": map[string]any{"items_found": itemsFound}}
	if fields != nil {
		itemsSatisfying := mappedCheck(mapping, source.AttributeValue(test, "check"), "every")
		if itemsSatisfying == "" {
			return result, fmt.Errorf("OVAL Test %q has unsupported check %q", source.AttributeValue(test, "id"), source.AttributeValue(test, "check"))
		}
		// The RI linux.systemdunitdependency collector exposes each dependency
		// as a separate Item, while OVAL's dependency State applies
		// entity_check=at least one across the dependency values of one source
		// Item. Preserve that source cardinality at the native Test boundary;
		// otherwise a valid system.slice witness is incorrectly rejected by an
		// unrelated -.slice Item.
		if mapping.Capability == "linux.systemdunitdependency" && itemsSatisfying == "every" && systemdDependencyStateHasAtLeastOne(states) {
			itemsSatisfying = "one_or_more"
		}
		require["item_requirement"].(map[string]any)["items_satisfying"] = itemsSatisfying
		require["field_requirement"] = map[string]any{"values_found": "one_or_more", "values_matching": "every"}
		if grouped, ok := fields.(map[string]any); ok && len(stateFields) > 1 {
			for operator, branches := range grouped {
				require[operator] = branches
			}
		} else {
			require["fields"] = fields
		}
	}
	comment := source.AttributeValue(test, "comment")
	if comment == "" {
		comment = "Converted source Test " + source.AttributeValue(test, "id")
	}
	document := map[string]any{"test_title": comment, "capability": mapping.Capability, "require": require, "reported_elements": "all"}
	if testVariable != "" {
		field := "variable"
		if mapping.Native.TestSource.Field != "" {
			field = mapping.Native.TestSource.Field
		}
		document[field] = testVariable
		result.NativeIDs[objectRef] = testVariable
	} else {
		document["object"] = objectValue
		result.NativeIDs[objectRef] = result.ID + ":object"
	}
	for i, stateRef := range stateRefs {
		result.NativeIDs[stateRef] = fmt.Sprintf("%s:state:%d", result.ID, i)
	}
	if len(groupedVariables) > 1 {
		// A finite OVAL Variable Object UNION is a population of source Items,
		// not a flat scalar list. Emit one native variable.value Test per
		// operand, then apply the source Test check over those child outcomes.
		// This keeps multi-valued direct Variables grouped within their source
		// Item and preserves all/at-least-one/only-one/none-satisfy semantics.
		components := make([]loweredTest, 0, len(groupedVariables))
		branches := make([]any, 0, len(groupedVariables))
		for i, variable := range groupedVariables {
			componentID := stableNativeID("test", source.AttributeValue(test, "id")+fmt.Sprintf("\x00group:%d", i), "-test")
			component := make(map[string]any, len(document))
			for key, value := range document {
				component[key] = value
			}
			// The source Test cardinality is now represented by the parent
			// logical expression; each child only answers whether its one
			// source Object Item satisfies the State.
			if rawRequire, ok := component["require"].(map[string]any); ok {
				childRequire := make(map[string]any, len(rawRequire))
				for key, value := range rawRequire {
					childRequire[key] = value
				}
				if rawItems, ok := rawRequire["item_requirement"].(map[string]any); ok {
					childItems := make(map[string]any, len(rawItems))
					for key, value := range rawItems {
						childItems[key] = value
					}
					if fields == nil {
						// A presence-only source Test's check is represented by
						// the parent logical expression. A child must therefore
						// use the schema's item-presence form, not invent an
						// items_satisfying predicate without field conditions.
						delete(childItems, "items_satisfying")
					} else {
						childItems["items_satisfying"] = "every"
					}
					childRequire["item_requirement"] = childItems
				}
				component["require"] = childRequire
			}
			field := "variable"
			if mapping.Native.TestSource != nil && mapping.Native.TestSource.Field != "" {
				field = mapping.Native.TestSource.Field
			}
			component[field] = variable
			components = append(components, loweredTest{ID: componentID, Document: component, NativeIDs: map[string]string{objectRef: variable}})
			branches = append(branches, map[string]any{"test": componentID})
		}
		check := mappedCheck(mapping, source.AttributeValue(test, "check"), "every")
		switch check {
		case "every":
			result.Expression = map[string]any{"and": branches}
		case "one_or_more":
			result.Expression = map[string]any{"or": branches}
		case "exactly_one":
			result.Expression = map[string]any{"one": branches}
		case "none":
			result.Expression = map[string]any{"not": map[string]any{"or": branches}}
		default:
			return result, fmt.Errorf("OVAL Test %q has unsupported grouped check %q", source.AttributeValue(test, "id"), source.AttributeValue(test, "check"))
		}
		result.Components = components
		result.Document = nil
		return result, nil
	}
	result.Document = document
	return result, nil
}

func userRightEmptyTrusteeState(index source.OVALIndex, stateRef string) bool {
	state, err := index.State(stateRef)
	if err != nil || state == nil || !strings.EqualFold(state.Name, "userright_state") || len(state.Children) != 1 {
		return false
	}
	trustee := state.Children[0]
	return strings.EqualFold(trustee.Name, "trustee_name") && len(trustee.Attributes) == 0 && strings.TrimSpace(trustee.Text) == ""
}

func systemdDependencyStateHasAtLeastOne(states []*source.Node) bool {
	for _, state := range states {
		for _, child := range state.Children {
			if child.Name == "dependency" && strings.EqualFold(strings.TrimSpace(source.AttributeValue(child, "entity_check")), "at least one") {
				return true
			}
		}
	}
	return false
}

func held(result Lowered, reason string) Lowered {
	result.Status = "held"
	result.Reason = reason
	return result
}

func definitionID(n *source.Node) string { return source.AttributeValue(n, "id") }

func mappingForTest(test *source.Node, mappings map[string]profile.Mapping) (profile.Mapping, bool) {
	capabilities := make([]string, 0, len(mappings))
	for capability := range mappings {
		capabilities = append(capabilities, capability)
	}
	sort.Strings(capabilities)
	for _, capability := range capabilities {
		mapping := mappings[capability]
		mapping = sourceCompatibilityMapping(mapping, test.Name)
		if strings.EqualFold(mapping.Source.Test, test.Name) && (mapping.Source.Namespace == "" || mapping.Source.Namespace == test.Namespace) {
			return mapping, true
		}
	}
	return profile.Mapping{}, false
}

func mappingTarget(mapping profile.Mapping, sourceName string) (string, bool) {
	if target, ok := mapping.Native.SelectorMap[sourceName]; ok {
		return target, true
	}
	if target, ok := mapping.Native.StateFieldMap[sourceName]; ok {
		return target, true
	}
	return "", false
}

func lowerObject(object *source.Node, mapping profile.Mapping) (map[string]any, error) {
	return lowerObjectWithIndex(object, mapping, source.OVALIndex{})
}

func lowerObjectWithIndex(object *source.Node, mapping profile.Mapping, index source.OVALIndex) (map[string]any, error) {
	return lowerObjectWithResolver(object, mapping, index, nil)
}

func lowerObjectWithResolver(object *source.Node, mapping profile.Mapping, index source.OVALIndex, variables *variableLowerer) (map[string]any, error) {
	return lowerObjectSeen(object, mapping, index, variables, map[string]bool{})
}

func lowerObjectSeen(object *source.Node, mapping profile.Mapping, index source.OVALIndex, variables *variableLowerer, seen map[string]bool) (map[string]any, error) {
	if object == nil {
		return nil, fmt.Errorf("OVAL Object is missing")
	}
	objectID := source.AttributeValue(object, "id")
	if objectID != "" {
		if seen[objectID] {
			return nil, fmt.Errorf("OVAL Object set cycle at %q", objectID)
		}
		seen[objectID] = true
		defer delete(seen, objectID)
	}
	out := map[string]any{}
	setSeen := false
	directFieldSeen := false
	behaviorsSeen := false
	for _, child := range object.Children {
		// xsi:nil means the OVAL entity is absent. The schema-owned mapping may
		// nevertheless require an explicit null selector to select the correct
		// native Object alternative (for example file path + null filename).
		if source.IsNil(child) {
			target, ok := mapping.Native.SelectorMap[child.Name]
			if !ok {
				target, ok = objectCrosswalkTarget(mapping, child.Name)
			}
			if ok && nullableSelector(mapping, child.Name, target) {
				out[target] = nil
			}
			continue
		}
		name := child.Name
		// OVAL notes are inherited descriptive metadata on Objects, not
		// selectors or collection parameters. Retain them in the source graph
		// and provenance, but never let author prose alter executable lowering.
		if name == "notes" {
			continue
		}
		if name == "behaviors" {
			behaviorsSeen = true
			if err := validateSQLSourceContext(object, child, mapping); err != nil {
				return nil, err
			}
			if err := lowerObjectBehaviors(child, mapping, out); err != nil {
				return nil, err
			}
			continue
		}
		if name == "set" {
			setSeen = true
			if _, exists := out["set"]; exists {
				return nil, fmt.Errorf("OVAL Object contains multiple set expressions")
			}
			set, err := lowerSet(child, mapping, index, variables, seen)
			if err != nil {
				return nil, err
			}
			out["set"] = set
			continue
		}
		if name == "filter" {
			filter, err := lowerStateFilter(child, mapping, index, variables)
			if err != nil {
				return nil, err
			}
			filters, _ := out["filters"].([]any)
			out["filters"] = append(filters, filter)
			continue
		}
		if strings.HasSuffix(name, "_entity") {
			return nil, fmt.Errorf("OVAL Object child %q requires generic entity lowering", name)
		}
		target, ok := mapping.Native.SelectorMap[name]
		if !ok {
			target, ok = objectCrosswalkTarget(mapping, name)
		}
		if !ok {
			return nil, fmt.Errorf("OVAL Object field %q is absent from the pinned capability mapping", name)
		}
		var value any
		var err error
		if ref := source.AttributeValue(child, "var_ref"); ref != "" {
			if variables == nil {
				return nil, fmt.Errorf("OVAL Object field %q uses Variable reference %q but no Variable resolver is available", name, ref)
			}
			value, err = variables.referenceFor(ref, mapping, name)
		} else if parameter, isParameter := mapping.Native.CollectionParameters[target]; isParameter && parameter.SchemaRef != "" && source.AttributeValue(child, "datatype") == "record" {
			value, err = lowerObjectRecord(child, target, variables)
		} else {
			value, err = typedLiteral(source.LexicalNodeText(child), source.AttributeValue(child, "datatype"))
			if err == nil {
				value, err = mappedSelectorValue(mapping, name, value)
			}
		}
		if err != nil {
			return nil, fmt.Errorf("OVAL Object field %q: %w", name, err)
		}
		sourceOperation := source.AttributeValue(child, "operation")
		// The NIWC SQL Server SQLEXT content uses compatibility years (for
		// example 2022) while sql512 Items expose the DBMS product version
		// returned by the server (for example 16.0.1000.6).  Translate only
		// the narrowly verified SQL Server selector family.  Never apply this
		// to another engine, an unresolved Variable, or an arbitrary version
		// expression: those cases must remain a conversion hold rather than
		// silently changing meaning.
		if mapping.Capability == "independent.sql" && target == "version" && mapping.Source.Test == "sqlext_test" {
			translatedOperation, prepareErr := prepareSQLServerVersionVariable(object, child, index, variables, true)
			if prepareErr != nil {
				return nil, fmt.Errorf("independent.sql version selector: %w", prepareErr)
			}
			if translatedOperation != "" {
				sourceOperation = translatedOperation
			}
			if ref := source.AttributeValue(child, "var_ref"); ref == "" {
				translated, translatedOp, changed, translateErr := translateSQLServerVersionSelector(source.LexicalNodeText(child), sourceOperation)
				if translateErr != nil {
					return nil, fmt.Errorf("independent.sql version selector: %w", translateErr)
				}
				if changed {
					value = translated
					// The translated value is a native product-version regex.
					sourceOperation = translatedOp
					if variables != nil {
						variables.selectorTranslations = append(variables.selectorTranslations, SelectorTranslation{
							SourceObjectID: source.AttributeValue(object, "id"), SourceField: name,
							SourceOperation: source.AttributeValue(child, "operation"), SourceValue: source.LexicalNodeText(child),
							NativeOperation: "matches_regex", NativeValue: translated,
						})
					}
				}
			}
		}
		if mapping.Capability == "independent.sql" && target == "sql" && source.AttributeValue(child, "var_ref") == "" {
			if query, ok := value.(string); ok {
				normalized, normalizeErr := normalizeSQLRecordAliases(query)
				if normalizeErr != nil {
					return nil, fmt.Errorf("independent.sql SQL result aliases: %w", normalizeErr)
				}
				value = normalized
			}
		}
		directFieldSeen = true
		if sourceOperation == "" {
			sourceOperation = "equals"
		}
		// A profiled collection parameter may be a direct execution operand
		// (for example WMI namespace/query or cmdlet module/parameters).  The
		// canonical mapping intentionally omits source-operation lists for these
		// direct operands. They are literals, not comparison selectors: wrapping
		// them in {equals: ...} changes the RI acquisition contract.  An
		// explicitly profiled operation list still denotes a predicate-style
		// parameter (for example shellcommand.pattern) and follows the normal
		// operation lowering below.
		if collectionParameterDirect(mapping, target, name, sourceOperation) ||
			(source.AttributeValue(child, "var_ref") != "" && collectionParameterDirectVariable(mapping, target, name, sourceOperation)) {
			out[target] = value
			continue
		}
		var op string
		collectionParameter := false
		if source.AttributeValue(child, "var_ref") != "" {
			// Variable-backed predicate parameters retain the authored operation
			// (notably pattern_match -> matches_regex).  The collection-parameter
			// literal adapter is only for literal acquisition arguments.
			op = mappedOperation(mapping, sourceOperation)
			op = normalizeSelectorOperation(mapping, name, op)
		} else {
			var err error
			op, collectionParameter, err = collectionParameterOperation(mapping, target, name, sourceOperation)
			if err != nil {
				return nil, err
			}
		}
		if !collectionParameter {
			op = mappedOperation(mapping, sourceOperation)
			op = normalizeSelectorOperation(mapping, name, op)
		}
		if op == "" {
			return nil, fmt.Errorf("OVAL Object field %q has unsupported operation", name)
		}
		predicate := map[string]any{op: value}
		if ref := source.AttributeValue(child, "var_ref"); ref != "" {
			predicate["value_match"] = mappedCheck(mapping, source.AttributeValue(child, "var_check"), "every")
		}
		if check := source.AttributeValue(child, "entity_check"); check != "" {
			predicate["values_matching"] = mappedCheck(mapping, check, "every")
		}
		out[target] = predicate
	}
	// OVAL Object Sets are compositions of already-typed Objects. Their
	// operands carry the collection parameters; requiring the enclosing set
	// node to repeat those parameters would invent values and rejects valid
	// source such as a shellcommand set built from command-bearing operands.
	// Preserve any explicitly authored set/filter structure and do not apply
	// collection defaults to the composition node itself.
	if setSeen {
		if directFieldSeen || behaviorsSeen {
			return nil, fmt.Errorf("source-invalid: OVAL Object Set contains direct fields or behaviors")
		}
		return out, nil
	}
	if err := materializeObjectSchemaDefaults(mapping, out, variables); err != nil {
		return nil, err
	}
	defaultNames := make([]string, 0, len(mapping.MigrationCrosswalk.MaterializedDefaults))
	for sourceDefault := range mapping.MigrationCrosswalk.MaterializedDefaults {
		defaultNames = append(defaultNames, sourceDefault)
	}
	sort.Strings(defaultNames)
	for _, sourceDefault := range defaultNames {
		value := mapping.MigrationCrosswalk.MaterializedDefaults[sourceDefault]
		if !strings.HasPrefix(sourceDefault, "behaviors.") {
			continue
		}
		behavior := strings.TrimPrefix(sourceDefault, "behaviors.")
		targetRef, ok := mapping.MigrationCrosswalk.Behaviors[behavior]
		if !ok {
			if _, parameterExists := mapping.Native.CollectionParameters[behavior]; parameterExists {
				targetRef = "object." + behavior
				ok = true
			}
		}
		if !ok {
			return nil, fmt.Errorf("default behavior %q is absent from the pinned mapping", behavior)
		}
		target, ok := objectTarget(targetRef)
		if !ok {
			continue
		}
		if _, exists := out[target]; !exists {
			out[target] = value
		}
	}
	parameterNames := make([]string, 0, len(mapping.Native.CollectionParameters))
	for target := range mapping.Native.CollectionParameters {
		parameterNames = append(parameterNames, target)
	}
	sort.Strings(parameterNames)
	for _, target := range parameterNames {
		parameter := mapping.Native.CollectionParameters[target]
		if _, exists := out[target]; exists || !parameter.Required {
			continue
		}
		if value, ok, err := collectionParameterDefault(mapping, target, parameter, variables); err != nil {
			return nil, err
		} else if ok {
			out[target] = value
			continue
		}
		return nil, fmt.Errorf("required collection parameter %q has no source value or materialized default", target)
	}
	return out, nil
}

// materializeObjectSchemaDefaults preserves source XSD defaults that affect
// collection scope.  OVAL's recurse_file_system defaults to "all" even when
// <behaviors> is omitted; omitting the native filesystem selector changes the
// acquisition domain.  The default is admitted only from the pinned source
// schema and the mapping's explicit traversal crosswalk.
func materializeObjectSchemaDefaults(mapping profile.Mapping, out map[string]any, variables *variableLowerer) error {
	if variables == nil || variables.sourceDefaults == nil || out["filesystem"] != nil {
		return nil
	}
	if _, alreadyPresent := out["filesystem"]; alreadyPresent {
		return nil
	}
	// recurse_file_system is a filesystem acquisition default. A hierarchy
	// traversal (registry, NT-user, SID, etc.) is not a filesystem traversal;
	// applying this default there invents a native selector and creates false
	// schema-mapping holds. Some capability mappings (notably the OVAL
	// textfilecontent adapter) describe the file scope only in the pinned
	// traversal crosswalk, rather than setting UsesFileTraversal or naming a
	// traversal definition. Treat that crosswalk as authoritative too; testing
	// only the convenience flags silently drops the source XSD default.
	fileTraversal := mapping.Native.UsesFileTraversal || strings.Contains(mapping.Native.TraversalDefinition, "file")
	if !fileTraversal {
		for key := range mapping.MigrationCrosswalk.Traversal {
			if strings.HasPrefix(key, "recurse_file_system.") {
				fileTraversal = true
				break
			}
		}
	}
	if !fileTraversal {
		return nil
	}
	raw, ok := variables.sourceDefaults.UniqueAttributeDefaults["recurse_file_system"]
	if !ok {
		return nil
	}
	target, ok := mapping.MigrationCrosswalk.Traversal["recurse_file_system."+raw]
	if !ok || target == "" {
		return fmt.Errorf("%s source default recurse_file_system=%q has no pinned native crosswalk", mapping.Capability, raw)
	}
	out["filesystem"] = target
	return nil
}

func collectionParameterDefault(mapping profile.Mapping, target string, parameter profile.Parameter, variables *variableLowerer) (any, bool, error) {
	if variables == nil || variables.sourceDefaults == nil {
		return nil, false, nil
	}
	sourceName := target
	if mapped, ok, err := collectionParameterSourceField(mapping, target); err != nil {
		return nil, false, err
	} else if ok {
		sourceName = mapped
	} else {
		// The 0.4.1 mapping contract already identifies the source behavior
		// name in migration_crosswalk.behaviors. Resolve the reverse edge here
		// instead of requiring a second hand-maintained source-name registry.
		// Ambiguous reverse mappings remain a hold rather than guessing.
		candidates := make([]string, 0, 1)
		for sourceBehavior, targetRef := range mapping.MigrationCrosswalk.Behaviors {
			if targetRef == "object."+target {
				candidates = append(candidates, sourceBehavior)
			}
		}
		if len(candidates) == 1 {
			sourceName = candidates[0]
		} else if len(candidates) > 1 {
			return nil, false, fmt.Errorf("collection parameter %q has ambiguous source behavior mappings", target)
		}
	}
	raw, ok := variables.sourceDefaults.UniqueAttributeDefaults[sourceName]
	if !ok {
		return nil, false, nil
	}
	literal, err := typedLiteral(raw, parameter.Type)
	if err != nil {
		return nil, false, fmt.Errorf("source-schema default for collection parameter %q: %w", target, err)
	}
	return literal, true, nil
}

func validateSQLSourceContext(object, behaviors *source.Node, mapping profile.Mapping) error {
	if mapping.Capability != "independent.sql" {
		return nil
	}
	context := source.AttributeValue(behaviors, "context")
	if context == "" {
		return nil
	}
	if context != "instance" && context != "database" {
		return fmt.Errorf("independent.sql behavior %q has unsupported value %q", "context", context)
	}
	// SQLEXT context is source provenance, not an executable selector. SCC
	// accepts declarations that combine context=instance with a database
	// selector (notably source Test 27130602); native sql512 preserves the
	// actual selector and the compatibility sidecar retains the authored
	// context. Reject only values outside the source vocabulary.
	return nil
}

func lowerObjectBehaviors(behaviors *source.Node, mapping profile.Mapping, out map[string]any) error {
	traversal := map[string]any{}
	traversalSeen := false
	direction := source.AttributeValue(behaviors, "recurse_direction")
	if direction == "" {
		direction = "none"
	}
	for _, behavior := range behaviors.Attributes {
		switch behavior.Name {
		case "recurse_direction":
			if behavior.Value != "none" && behavior.Value != "down" && behavior.Value != "up" {
				return fmt.Errorf("%s behavior %q has unsupported value %q", mapping.Capability, behavior.Name, behavior.Value)
			}
			if behavior.Value == "up" {
				return fmt.Errorf("%s behavior recurse_direction=up is deprecated and not representable", mapping.Capability)
			}
		case "max_depth":
			if direction == "down" {
				depth, err := strconv.Atoi(behavior.Value)
				if err != nil || depth < -1 {
					return fmt.Errorf("%s behavior max_depth has invalid value %q", mapping.Capability, behavior.Value)
				}
				if depth == -1 {
					traversal["max_depth"] = "unlimited"
				} else {
					traversal["max_depth"] = depth
				}
				traversalSeen = true
			}
		case "recurse":
			if direction == "down" {
				target, ok := mapping.MigrationCrosswalk.Traversal["recurse."+behavior.Value]
				if !ok {
					return fmt.Errorf("%s behavior recurse=%q is absent from the pinned mapping", mapping.Capability, behavior.Value)
				}
				traversal["recurse"] = target
				traversalSeen = true
			}
		case "context":
			// SQLEXT used context=instance/database to document the same
			// scope now expressed by sql512's nullable database selector.
			// validateSQLSourceContext performed the source consistency check;
			// context is not an executable native selector.
			if mapping.Capability != "independent.sql" || (behavior.Value != "instance" && behavior.Value != "database") {
				return fmt.Errorf("%s behavior %q has unsupported value %q", mapping.Capability, behavior.Name, behavior.Value)
			}
		case "recurse_file_system":
			target, ok := mapping.MigrationCrosswalk.Traversal["recurse_file_system."+behavior.Value]
			if !ok {
				return fmt.Errorf("%s behavior recurse_file_system=%q is absent from the pinned mapping", mapping.Capability, behavior.Value)
			}
			out["filesystem"] = target
		default:
			targetRef, ok := mapping.MigrationCrosswalk.Behaviors[behavior.Name]
			if !ok {
				if _, parameterExists := mapping.Native.CollectionParameters[behavior.Name]; parameterExists {
					targetRef = "object." + behavior.Name
					ok = true
				}
			}
			if !ok {
				return fmt.Errorf("%s behavior %q is absent from the pinned mapping", mapping.Capability, behavior.Name)
			}
			target, ok := objectTarget(targetRef)
			if !ok {
				return fmt.Errorf("%s behavior %q has non-object mapping %q", mapping.Capability, behavior.Name, targetRef)
			}
			literal, err := typedLiteral(behavior.Value, parameterDatatype(mapping, target))
			if err != nil {
				return fmt.Errorf("behavior %q: %w", behavior.Name, err)
			}
			out[target] = literal
		}
	}
	if direction == "down" {
		if _, ok := traversal["recurse"]; !ok {
			defaultRecurse := "symlinks and directories"
			if strings.Contains(mapping.Native.TraversalDefinition, "windows") {
				defaultRecurse = "junctions and directories"
			}
			target, exists := mapping.MigrationCrosswalk.Traversal["recurse."+defaultRecurse]
			if exists {
				traversal["recurse"] = target
			} else {
				// Hierarchical capabilities such as windows.registry model
				// recursion through direction/depth only. When the canonical
				// mapping has no recurse.* vocabulary, do not invent a file
				// recursion token or turn an omitted OVAL default into a hold.
				hasRecurseVocabulary := false
				for key := range mapping.MigrationCrosswalk.Traversal {
					if strings.HasPrefix(key, "recurse.") {
						hasRecurseVocabulary = true
						break
					}
				}
				if hasRecurseVocabulary {
					return fmt.Errorf("%s has no pinned default traversal for recurse=%q", mapping.Capability, defaultRecurse)
				}
			}
		}
		if _, ok := traversal["max_depth"]; !ok {
			traversal["max_depth"] = "unlimited"
		}
		traversalSeen = true
	}
	if direction == "none" {
		traversalSeen = false
	}
	if traversalSeen {
		out["traversal"] = traversal
	} else {
		delete(out, "traversal")
	}
	return nil
}

func lowerSet(setNode *source.Node, mapping profile.Mapping, index source.OVALIndex, variables *variableLowerer, seen map[string]bool) (map[string]any, error) {
	op := strings.ToLower(source.AttributeValue(setNode, "set_operator"))
	if op == "" {
		op = "union"
	}
	switch op {
	case "union", "intersection":
	case "complement":
		op = "difference"
	default:
		return nil, fmt.Errorf("OVAL set operator %q is unsupported", op)
	}
	operands := make([]any, 0)
	for _, child := range setNode.Children {
		switch child.Name {
		case "object_reference":
			ref := source.NodeText(child)
			if ref == "" {
				return nil, fmt.Errorf("OVAL set object_reference is empty")
			}
			object, err := index.Object(ref)
			if err != nil {
				return nil, err
			}
			objectValue, err := lowerObjectSeen(object, mapping, index, variables, seen)
			if err != nil {
				return nil, err
			}
			operands = append(operands, map[string]any{"object": objectValue, "filters": []any{}})
		case "filter":
			// A filter belongs to the immediately preceding Object operand.
			if len(operands) == 0 {
				return nil, fmt.Errorf("OVAL set filter has no preceding object operand")
			}
			filter, err := lowerStateFilter(child, mapping, index, variables)
			if err != nil {
				return nil, err
			}
			operand, ok := operands[len(operands)-1].(map[string]any)
			if !ok {
				return nil, fmt.Errorf("internal set operand shape")
			}
			filters, _ := operand["filters"].([]any)
			operand["filters"] = append(filters, filter)
		case "set":
			nested, err := lowerSet(child, mapping, index, variables, seen)
			if err != nil {
				return nil, err
			}
			operands = append(operands, map[string]any{"set": nested})
		default:
			return nil, fmt.Errorf("OVAL set child %q is unsupported", child.Name)
		}
	}
	if len(operands) == 0 {
		return nil, fmt.Errorf("OVAL set has no operands")
	}
	if op == "difference" && len(operands) > 2 {
		return nil, fmt.Errorf("OVAL difference set has %d operands", len(operands))
	}
	return map[string]any{"operator": op, "operands": operands}, nil
}

func lowerStateFilter(filter *source.Node, mapping profile.Mapping, index source.OVALIndex, variables *variableLowerer) (map[string]any, error) {
	action := strings.ToLower(source.AttributeValue(filter, "action"))
	if action == "" {
		// OVAL FilterActionEnumeration defaults to exclude.
		action = "exclude"
	}
	if action != "include" && action != "exclude" {
		return nil, fmt.Errorf("OVAL filter action %q is unsupported", action)
	}
	stateRef := source.NodeText(filter)
	state, err := index.State(stateRef)
	if err != nil {
		return nil, err
	}
	fields, err := lowerStateWithResolverMode(state, mapping, variables, true)
	if err != nil {
		return nil, err
	}
	return map[string]any{action: stateFilterExpression(fields)}, nil
}

func stateFilterExpression(fields map[string]any) map[string]any {
	if len(fields) <= 1 {
		return fields
	}
	names := make([]string, 0, len(fields))
	for name := range fields {
		names = append(names, name)
	}
	sort.Strings(names)
	entries := make([]any, 0, len(names))
	for _, name := range names {
		entries = append(entries, map[string]any{name: fields[name]})
	}
	return map[string]any{"and": entries}
}

func normalizeSourceOperation(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.ReplaceAll(value, "_", " ")
	value = strings.ReplaceAll(value, "-", " ")
	return strings.Join(strings.Fields(value), " ")
}

func nullableSelector(mapping profile.Mapping, sourceName, target string) bool {
	for _, selector := range mapping.Native.NullableSelectors {
		if selector == sourceName || selector == target {
			return true
		}
	}
	if parameter, ok := mapping.Native.CollectionParameters[target]; ok && parameter.Nullable {
		return true
	}
	return false
}

func lowerObjectRecord(node *source.Node, target string, variables *variableLowerer) (map[string]any, error) {
	fields := map[string]any{}
	for _, field := range node.Children {
		if field.Name != "field" {
			return nil, fmt.Errorf("OVAL Object record contains unsupported child %q", field.Name)
		}
		name := source.AttributeValue(field, "name")
		if name == "" {
			return nil, fmt.Errorf("OVAL Object record field has no name")
		}
		if _, exists := fields[name]; exists {
			return nil, fmt.Errorf("OVAL Object record field %q occurs more than once", name)
		}
		if source.IsNil(field) {
			return nil, fmt.Errorf("OVAL Object record field %q is nil", name)
		}
		var value any
		var err error
		var variableDatatype string
		if ref := source.AttributeValue(field, "var_ref"); ref != "" {
			if variables == nil {
				return nil, fmt.Errorf("OVAL Object record field %q uses Variable reference %q but no Variable resolver is available", name, ref)
			}
			value, err = variables.reference(ref)
			if variable := variables.index.Variables[ref]; variable != nil {
				variableDatatype = nativeVariableDatatype(source.AttributeValue(variable, "datatype"))
			}
		} else {
			datatype := source.AttributeValue(field, "datatype")
			if datatype == "" {
				datatype = "string"
			}
			value, err = typedLiteral(source.LexicalNodeText(field), datatype)
		}
		if err != nil {
			return nil, fmt.Errorf("record field %q: %w", name, err)
		}
		operation := source.AttributeValue(field, "operation")
		if operation == "" {
			operation = "equals"
		}
		if operation != "equals" {
			return nil, fmt.Errorf("OVAL Object record field %q has unsupported operation %q", name, operation)
		}
		field := map[string]any{"equals": value, "selection_match": "every"}
		if variableDatatype != "" {
			// Preserve the source Variable result type at the native selector
			// boundary. A missing field datatype is common in OVAL record
			// members, but the referenced local_variable datatype remains an
			// explicit source contract and must not be silently inferred later.
			field["datatype"] = variableDatatype
		}
		// OVAL models Select-Object's property list as one comma-delimited
		// lexical field, while the native cmdlet boundary passes an explicit
		// typed list to -Property. This adaptation is limited to the
		// capability-owned select.property record field; commas remain data for
		// ordinary cmdlet parameters.
		if target == "select" && strings.EqualFold(name, "property") {
			// A deferred Variable remains a deferred scalar at the native
			// boundary. The Windows adapter splits its comma-delimited
			// Select-Object property value only after resolving the Variable.
			deferredValue, deferred := value.(map[string]any)
			if deferred && deferredValue["variable"] != nil {
				field["value_match"] = "every"
				fields[name] = field
				continue
			}
			raw, ok := value.(string)
			if !ok {
				return nil, fmt.Errorf("Select-Object property list must be a literal string")
			}
			parts := strings.Split(raw, ",")
			if len(parts) == 0 {
				return nil, fmt.Errorf("Select-Object property list is empty")
			}
			properties := make([]any, len(parts))
			for i, part := range parts {
				part = strings.TrimSpace(part)
				if part == "" || strings.Contains(part, "*") {
					return nil, fmt.Errorf("Select-Object property list contains an empty or wildcard property")
				}
				properties[i] = part
			}
			field["equals"] = properties
			field["value_match"] = "every"
		}
		fields[name] = field
	}
	return map[string]any{"fields": fields}, nil
}

// collectionParameterSourceField accepts both historical target->source
// fixtures and the canonical mapping-file source->target direction. The
// canonical schema owns the latter; the former remains accepted only for
// existing unit fixtures and embeddings. Ambiguous reverse mappings fail
// closed rather than choosing a source field.
func collectionParameterSourceField(mapping profile.Mapping, target string) (string, bool, error) {
	if sourceField := mapping.Native.CollectionParameterSourceMap[target]; sourceField != "" {
		return sourceField, true, nil
	}
	candidates := make([]string, 0, 1)
	for sourceField, nativeTarget := range mapping.Native.CollectionParameterSourceMap {
		if nativeTarget == target {
			candidates = append(candidates, sourceField)
		}
	}
	switch len(candidates) {
	case 0:
		return "", false, nil
	case 1:
		return candidates[0], true, nil
	default:
		sort.Strings(candidates)
		return "", false, fmt.Errorf("collection parameter %q has ambiguous source field mappings: %s", target, strings.Join(candidates, ", "))
	}
}

// collectionParameterOperation lowers an OVAL Object collection parameter as
// a native literal selector. A source pattern_match here describes the regex
// value consumed by the command collector; it is not a native predicate over
// the command parameter itself. The mapping's allowed source operations are
// the sole authority for this conversion.
func collectionParameterOperation(mapping profile.Mapping, target, sourceName, sourceOperation string) (string, bool, error) {
	parameter, ok := mapping.Native.CollectionParameters[target]
	if !ok {
		return "", false, nil
	}
	sourceField, profiled, err := collectionParameterSourceField(mapping, target)
	if err != nil {
		return "", false, err
	}
	if !profiled || sourceField == "" || sourceField != sourceName {
		return "", false, nil
	}
	allowed := mapping.Native.CollectionParameterSourceOperations[target]
	if len(allowed) == 0 {
		return "", true, fmt.Errorf("collection parameter %q has no profiled source operations", target)
	}
	for _, candidate := range allowed {
		if normalizeSourceOperation(candidate) == normalizeSourceOperation(sourceOperation) {
			if parameter.Type == "" {
				return "", true, fmt.Errorf("collection parameter %q has no profiled datatype", target)
			}
			return "equals", true, nil
		}
	}
	return "", true, fmt.Errorf("collection parameter %q does not permit source operation %q", target, sourceOperation)
}

func collectionParameterDirect(mapping profile.Mapping, target, sourceName, sourceOperation string) bool {
	parameter, ok := mapping.Native.CollectionParameters[target]
	if !ok || (parameter.Type == "" && parameter.SchemaRef == "") {
		return false
	}
	sourceField, profiled, err := collectionParameterSourceField(mapping, target)
	if err != nil || !profiled || sourceField == "" || sourceField != sourceName {
		return false
	}
	// An absent operation profile is the schema mapping's explicit shape for a
	// direct acquisition operand. Do not broaden that contract to non-equals
	// source operations: those remain held until the mapping names them.
	if len(mapping.Native.CollectionParameterSourceOperations[target]) != 0 {
		return false
	}
	return normalizeSourceOperation(sourceOperation) == "equals"
}

func collectionParameterDirectVariable(mapping profile.Mapping, target, sourceName, sourceOperation string) bool {
	parameter, ok := mapping.Native.CollectionParameters[target]
	if !ok || !parameter.AllowVariable {
		return false
	}
	sourceField, profiled, err := collectionParameterSourceField(mapping, target)
	if err != nil || !profiled || sourceField == "" || sourceField != sourceName {
		return false
	}
	normalized := normalizeSourceOperation(sourceOperation)
	return normalized == "equals" || normalized == "case insensitive equals"
}

func objectTarget(target string) (string, bool) {
	if !strings.HasPrefix(target, "object.") {
		return "", false
	}
	target = strings.TrimPrefix(target, "object.")
	if target == "" || strings.Contains(target, "=") || strings.Contains(target, ".") {
		return "", false
	}
	return target, true
}

func objectCrosswalkTarget(mapping profile.Mapping, sourceName string) (string, bool) {
	return objectTarget(mapping.MigrationCrosswalk.Object[sourceName])
}

func parameterDatatype(mapping profile.Mapping, target string) string {
	if parameter, ok := mapping.Native.CollectionParameters[target]; ok {
		return parameter.Type
	}
	return ""
}

func lowerState(state *source.Node, mapping profile.Mapping) (map[string]any, error) {
	return lowerStateWithResolver(state, mapping, nil)
}

func lowerStateWithResolver(state *source.Node, mapping profile.Mapping, variables *variableLowerer) (map[string]any, error) {
	return lowerStateWithResolverContext(state, mapping, variables, compatibilityContext{})
}

func lowerStateWithResolverMode(state *source.Node, mapping profile.Mapping, variables *variableLowerer, forFilter bool) (map[string]any, error) {
	return lowerStateWithResolverModeContext(state, mapping, variables, forFilter, compatibilityContext{})
}

func lowerStateRecord(node *source.Node, mapping profile.Mapping, variables *variableLowerer) (map[string]any, error) {
	recordsFound := mappedExistence(mapping, source.AttributeValue(node, "check_existence"))
	if recordsFound == "" {
		recordsFound = "one_or_more"
	}
	recordsMatching := mappedCheck(mapping, source.AttributeValue(node, "entity_check"), "every")
	fields := map[string]any{}
	for _, field := range node.Children {
		if field.Name != "field" {
			return nil, fmt.Errorf("OVAL State record contains unsupported child %q", field.Name)
		}
		name := source.AttributeValue(field, "name")
		if name == "" {
			return nil, fmt.Errorf("OVAL State record field has no name")
		}
		if _, exists := fields[name]; exists {
			return nil, fmt.Errorf("OVAL State record field %q occurs more than once", name)
		}
		if source.IsNil(field) {
			return nil, fmt.Errorf("OVAL State record field %q is nil", name)
		}
		var value any
		var err error
		if ref := source.AttributeValue(field, "var_ref"); ref != "" {
			if variables == nil {
				return nil, fmt.Errorf("OVAL State record field %q uses Variable reference %q but no Variable resolver is available", name, ref)
			}
			value, err = variables.referenceFor(ref, mapping, name)
		} else {
			value, err = typedLiteral(source.LexicalNodeText(field), source.AttributeValue(field, "datatype"))
		}
		if err != nil {
			return nil, fmt.Errorf("record field %q: %w", name, err)
		}
		operation := source.AttributeValue(field, "operation")
		if operation == "" {
			operation = "equals"
		}
		op := normalizeStateOperation(mapping, name, mappedOperation(mapping, operation), source.AttributeValue(field, "datatype"))
		if op == "" {
			return nil, fmt.Errorf("OVAL State record field %q has unsupported operation %q", name, operation)
		}
		valuesFound := mappedExistence(mapping, source.AttributeValue(field, "check_existence"))
		if valuesFound == "" {
			valuesFound = "one_or_more"
		}
		predicate := map[string]any{op: value, "values_found": valuesFound, "values_matching": mappedCheck(mapping, source.AttributeValue(field, "entity_check"), "every")}
		if source.AttributeValue(field, "var_ref") != "" {
			predicate["value_match"] = mappedCheck(mapping, source.AttributeValue(field, "var_check"), "every")
		}
		fields[name] = predicate
	}
	if len(fields) == 0 {
		return nil, fmt.Errorf("OVAL State record has no fields")
	}
	return map[string]any{"record": map[string]any{
		"records_found": recordsFound, "records_matching": recordsMatching, "fields": fields,
	}}, nil
}

// compatibilityContext carries source Test-level cardinality into the
// state lowering proof. It is deliberately not inferred from native output.
type compatibilityContext struct {
	StateOperator    string
	TestExistence    string
	ExpectedDatatype string
}

func lowerStateWithResolverContext(state *source.Node, mapping profile.Mapping, variables *variableLowerer, context compatibilityContext) (map[string]any, error) {
	return lowerStateWithResolverModeContext(state, mapping, variables, false, context)
}

func lowerStateWithResolverModeContext(state *source.Node, mapping profile.Mapping, variables *variableLowerer, forFilter bool, context compatibilityContext) (map[string]any, error) {
	if state == nil {
		return nil, nil
	}
	compatibilityFacts, err := datatypeCompatibilityFacts(state, mapping, variables, context)
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	for _, child := range state.Children {
		// A nil OVAL State entity imposes no predicate on that field.
		if source.IsNil(child) {
			continue
		}
		target, ok := mapping.Native.StateFieldMap[child.Name]
		if !ok {
			target = mapping.MigrationCrosswalk.State[child.Name]
			if strings.Contains(target, ".") {
				return nil, fmt.Errorf("OVAL State field %q maps to structured target %q", child.Name, target)
			}
			if target == "" {
				return nil, fmt.Errorf("OVAL State field %q is absent from the pinned capability mapping", child.Name)
			}
		}
		// OVAL's field-level check_existence=none_exist is a presence
		// predicate, not an empty-string comparison.  It is valid on a
		// non-nil State entity (for example textfilecontent54 text) and the
		// native schema represents it as the field-local values_found:none
		// form.  Lower it before reading a lexical value or operation.
		if found := source.AttributeValue(child, "check_existence"); found != "" {
			mappedFound := mappedExistence(mapping, found)
			if mappedFound == "" {
				return nil, fmt.Errorf("OVAL State field %q has unsupported check_existence %q", child.Name, found)
			}
			if mappedFound == "none" {
				out[target] = map[string]any{"values_found": "none"}
				continue
			}
		}
		// The SCC SQLEXT schema declares result as EntityStateRecordType;
		// several signed SQL STIGs omit the lexical datatype="record" even
		// though the schema type and child field structure make the record
		// shape unambiguous.  Use the pinned capability field contract plus
		// the required field children, never a generic string heuristic.
		isSQLRecord := mapping.Capability == "independent.sql" && child.Name == "result" && len(source.Children(child, "field")) > 0
		if source.AttributeValue(child, "datatype") == "record" || isSQLRecord {
			if forFilter {
				return nil, fmt.Errorf("OVAL State record field %q is not supported in a Set filter", child.Name)
			}
			record, recordErr := lowerStateRecord(child, mapping, variables)
			if recordErr != nil {
				return nil, recordErr
			}
			out[target] = record
			continue
		}
		var value any
		var err error
		valueUsesVariable := false
		if ref := source.AttributeValue(child, "var_ref"); ref != "" {
			if variables == nil {
				return nil, fmt.Errorf("OVAL State field %q uses Variable reference %q but no Variable resolver is available", child.Name, ref)
			}
			if narrowed, ok, narrowErr := narrowCompatibleValue(child, mapping, compatibilityFacts, variables); narrowErr != nil {
				return nil, narrowErr
			} else if ok {
				value = narrowed
			} else {
				value, err = variables.reference(ref)
				valueUsesVariable = true
			}
		} else {
			datatype := source.AttributeValue(child, "datatype")
			if datatype == "" && context.ExpectedDatatype != "" {
				datatype = context.ExpectedDatatype
			}
			value, err = typedLiteral(source.LexicalNodeText(child), datatype)
			if err == nil {
				value, err = mappedStateValue(mapping, child.Name, value)
				if err == nil {
					var narrowed any
					var narrowedOK bool
					narrowed, narrowedOK, err = narrowCompatibleValue(child, mapping, compatibilityFacts, variables)
					if err == nil && narrowedOK {
						value = narrowed
					}
				}
			}
		}
		if err != nil {
			return nil, fmt.Errorf("OVAL State field %q: %w", child.Name, err)
		}
		operation := source.AttributeValue(child, "operation")
		if operation == "" {
			// OVAL EntityAttributeGroup declares equals as the source default.
			operation = "equals"
		}
		op := mappedOperation(mapping, operation)
		op = normalizeStateOperation(mapping, child.Name, op, source.AttributeValue(child, "datatype"))
		if op == "" {
			return nil, fmt.Errorf("OVAL State field %q has unsupported operation %q", child.Name, operation)
		}
		predicate := map[string]any{op: value}
		if fieldExistence := source.AttributeValue(child, "check_existence"); fieldExistence != "" {
			mappedFieldExistence := mappedExistence(mapping, fieldExistence)
			if mappedFieldExistence == "" {
				return nil, fmt.Errorf("OVAL State field %q has unsupported check_existence %q", child.Name, fieldExistence)
			}
			if mappedFieldExistence != "none" {
				predicate["values_found"] = mappedFieldExistence
				predicate["values_matching"] = "every"
			}
		}
		if valueUsesVariable {
			predicate["value_match"] = mappedCheck(mapping, source.AttributeValue(child, "var_check"), "every")
		}
		// Preserve explicit State entity cardinality at the predicate that owns
		// the source comparison. This is required for multiple-State groups:
		// applying one global field requirement would change per-State meaning.
		if check := source.AttributeValue(child, "entity_check"); check != "" && !forFilter {
			mapped := mappedCheck(mapping, check, "every")
			if mapped == "" {
				return nil, fmt.Errorf("OVAL State field %q has unsupported entity_check %q", child.Name, check)
			}
			predicate["values_found"] = "one_or_more"
			predicate["values_matching"] = mapped
		}
		if check := source.AttributeValue(child, "entity_check"); check != "" && forFilter {
			predicate["values_matching"] = mappedCheck(mapping, check, "every")
		}
		if forFilter {
			found := source.AttributeValue(child, "check_existence")
			if found == "" {
				found = "at_least_one_exists"
			}
			found = mappedExistence(mapping, found)
			if found == "" {
				return nil, fmt.Errorf("OVAL State field %q has unsupported check_existence", child.Name)
			}
			if found == "none" {
				predicate = map[string]any{"values_found": "none"}
			} else {
				predicate["values_found"] = found
				if _, ok := predicate["values_matching"]; !ok {
					predicate["values_matching"] = "every"
				}
			}
		}
		out[target] = predicate
	}
	return out, nil
}

type datatypeCompatibilityFact struct {
	rule    profile.DatatypeCompatibility
	present bool
	known   bool
	matched bool
}

// sourceDefault normalizes only the OVAL defaults that are part of the
// source-language contract. The allowed values themselves remain profile data;
// this helper never decides whether an adaptation is safe.
func sourceDefault(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return strings.ToLower(strings.TrimSpace(value))
}

func allowedFold(values []string, value string) bool {
	for _, candidate := range values {
		if strings.EqualFold(strings.TrimSpace(candidate), strings.TrimSpace(value)) {
			return true
		}
	}
	return false
}

func compatibilityCardinality(rule profile.DatatypeCompatibility, child *source.Node, guard bool) error {
	entity := sourceDefault(source.AttributeValue(child, "entity_check"), "all")
	existence := sourceDefault(source.AttributeValue(child, "check_existence"), "at_least_one_exists")
	varCheck := sourceDefault(source.AttributeValue(child, "var_check"), "all")
	if guard {
		if !allowedFold(rule.GuardEntityChecks, entity) {
			return fmt.Errorf("datatype compatibility guard %q has unsupported entity_check %q", rule.GuardField, entity)
		}
		if !allowedFold(rule.GuardExistence, existence) {
			return fmt.Errorf("datatype compatibility guard %q has unsupported check_existence %q", rule.GuardField, existence)
		}
		if source.AttributeValue(child, "var_ref") != "" && !allowedFold(rule.GuardVarChecks, varCheck) {
			return fmt.Errorf("datatype compatibility guard %q has unsupported var_check %q", rule.GuardField, varCheck)
		}
		return nil
	}
	if !allowedFold(rule.ValueEntityChecks, entity) {
		return fmt.Errorf("datatype compatibility field %q has unsupported entity_check %q", rule.Field, entity)
	}
	if !allowedFold(rule.ValueExistence, existence) {
		return fmt.Errorf("datatype compatibility field %q has unsupported check_existence %q", rule.Field, existence)
	}
	return nil
}

// datatypeCompatibilityFacts computes only source proofs. It never inspects
// collected Items or host data. Every rule is supplied by the pinned
// schema/profile contract and is evaluated against the mapped native field
// names, so the lowering remains capability-generic. A proof is rejected when
// any state/test cardinality or variable matching boundary is not explicitly
// admitted by the effective profile.
func datatypeCompatibilityFacts(state *source.Node, mapping profile.Mapping, variables *variableLowerer, context compatibilityContext) ([]datatypeCompatibilityFact, error) {
	facts := make([]datatypeCompatibilityFact, 0, len(mapping.Native.DatatypeCompatibility))
	for _, rule := range mapping.Native.DatatypeCompatibility {
		fact := datatypeCompatibilityFact{rule: rule}
		for _, child := range state.Children {
			if mappedStateField(mapping, child.Name) != rule.GuardField {
				continue
			}
			if fact.present {
				return nil, fmt.Errorf("datatype compatibility guard %q occurs more than once", rule.GuardField)
			}
			fact.present = true
			if err := compatibilityCardinality(rule, child, true); err != nil {
				return nil, err
			}
			op := source.AttributeValue(child, "operation")
			if op == "" {
				op = "equals"
			}
			if mappedOperation(mapping, op) != "equals" {
				continue
			}
			value, datatype, known, err := sourceStaticString(child, variables)
			if err != nil {
				return nil, err
			}
			// OVAL registry type entities use a schema-fixed string datatype
			// and commonly omit the lexical datatype attribute. Infer that
			// default only when the pinned native field contract has exactly
			// one allowed datatype, string; never broaden this to mixed fields.
			if !known && source.AttributeValue(child, "datatype") == "" {
				target := mappedStateField(mapping, child.Name)
				allowed := mapping.Native.FieldDatatypes[target]
				if len(allowed) == 1 && strings.EqualFold(allowed[0], "string") {
					value, datatype, known = source.LexicalNodeText(child), "string", true
				}
			}
			if !known || !strings.EqualFold(datatype, "string") {
				continue
			}
			mapped, err := mappedStateValue(mapping, child.Name, value)
			if err != nil {
				return nil, err
			}
			mappedString, ok := mapped.(string)
			if !ok {
				continue
			}
			fact.known = true
			for _, guardValue := range rule.GuardValues {
				if mappedString == guardValue {
					fact.matched = true
					break
				}
			}
		}
		// A compatibility rule is conditional. Do not apply its Test/state
		// cardinality contract to unrelated native-typed values or to a state
		// whose guard is absent/nonmatching; doing so turned ordinary OVAL int
		// values into false holds merely because a string-to-integer adapter was
		// present in the capability profile.
		valueApplicable := false
		for _, child := range state.Children {
			if mappedStateField(mapping, child.Name) != rule.Field {
				continue
			}
			datatype := source.AttributeValue(child, "datatype")
			if datatype == "" || containsFold(rule.SourceDatatypes, datatype) {
				valueApplicable = true
				break
			}
		}
		if !fact.present || !valueApplicable || (fact.known && !fact.matched) {
			// A compatibility rule with no applicable source value/guard cannot
			// prove the native type. Leave it absent; normal source typing remains.
			facts = append(facts, fact)
			continue
		}
		if !allowedFold(rule.StateOperators, sourceDefault(context.StateOperator, "and")) {
			return nil, fmt.Errorf("datatype compatibility for field %q requires a profiled state_operator; got %q", rule.Field, sourceDefault(context.StateOperator, "and"))
		}
		if !allowedFold(rule.TestExistence, sourceDefault(context.TestExistence, "at_least_one_exists")) {
			return nil, fmt.Errorf("datatype compatibility for field %q requires a profiled test check_existence; got %q", rule.Field, sourceDefault(context.TestExistence, "at_least_one_exists"))
		}
		facts = append(facts, fact)
	}
	return facts, nil
}

func narrowCompatibleValue(child *source.Node, mapping profile.Mapping, facts []datatypeCompatibilityFact, variables *variableLowerer) (any, bool, error) {
	field := mappedStateField(mapping, child.Name)
	for _, fact := range facts {
		if field != fact.rule.Field || !fact.present {
			continue
		}
		value, datatype, known, err := sourceStaticString(child, variables)
		if err != nil {
			return nil, false, err
		}
		if !known || !containsFold(fact.rule.SourceDatatypes, datatype) {
			if !known && containsFold(fact.rule.SourceDatatypes, source.AttributeValue(child, "datatype")) && fact.matched {
				return nil, false, fmt.Errorf("datatype compatibility for field %q requires a statically resolved source operand", child.Name)
			}
			continue
		}
		if !fact.known {
			// Preserve the fail-closed unresolved-guard hold, but do not
			// apply a numeric-adaptation cardinality contract until the
			// guard has actually been proven to select this native type.
			if err := compatibilityCardinality(fact.rule, child, false); err != nil {
				return nil, false, err
			}
			return nil, false, fmt.Errorf("datatype compatibility for field %q has an unresolved %q guard", child.Name, fact.rule.GuardField)
		}
		if !fact.matched {
			// This value uses the capability's ordinary native datatype;
			// compatibility cardinality restrictions belong only to the
			// proven source-to-native adaptation, not to every field sharing
			// the same mapping (for example reg_sz beside reg_dword).
			continue
		}
		if err := compatibilityCardinality(fact.rule, child, false); err != nil {
			return nil, false, err
		}
		op := source.AttributeValue(child, "operation")
		if op == "" {
			op = "equals"
		}
		mappedOp := mappedOperation(mapping, op)
		if !containsFold(fact.rule.Operations, mappedOp) {
			return nil, false, fmt.Errorf("datatype compatibility for field %q does not permit operation %q", child.Name, op)
		}
		if ref := source.AttributeValue(child, "var_ref"); ref != "" {
			varCheck := sourceDefault(source.AttributeValue(child, "var_check"), "all")
			if !allowedFold(fact.rule.LiteralVariableChecks, varCheck) {
				return nil, false, fmt.Errorf("datatype compatibility for field %q cannot replace constant Variable with literal under var_check %q", child.Name, varCheck)
			}
			variable := variables.index.Variables[ref]
			if variable == nil || variable.Name != "constant_variable" || len(source.Children(variable, "value")) != 1 {
				return nil, false, fmt.Errorf("datatype compatibility for field %q requires a single-valued constant Variable for literal replacement", child.Name)
			}
		}
		parsed, err := parseCompatibilityLiteral(value, fact.rule)
		if err != nil {
			return nil, false, fmt.Errorf("datatype compatibility for field %q: %w", child.Name, err)
		}
		return parsed, true, nil
	}
	return nil, false, nil
}

func mappedStateField(mapping profile.Mapping, sourceName string) string {
	if target := mapping.Native.StateFieldMap[sourceName]; target != "" {
		return target
	}
	return objectTargetOrEmpty(mapping.MigrationCrosswalk.State[sourceName])
}

func objectTargetOrEmpty(target string) string {
	if strings.HasPrefix(target, "state.") {
		return strings.TrimPrefix(target, "state.")
	}
	if strings.Contains(target, ".") {
		return ""
	}
	return target
}

func parseCompatibilityLiteral(value string, rule profile.DatatypeCompatibility) (any, error) {
	if rule.Parser != "canonical_unsigned_decimal" {
		return nil, fmt.Errorf("unsupported profile parser %q", rule.Parser)
	}
	if rule.Bits < 1 || rule.Bits > 64 {
		return nil, fmt.Errorf("unsigned decimal parser requires bits in [1,64], got %d", rule.Bits)
	}
	parsed, err := strconv.ParseUint(value, 10, rule.Bits)
	if err != nil || strconv.FormatUint(parsed, 10) != value {
		return nil, fmt.Errorf("%q is not a canonical unsigned decimal literal in the %d-bit range", value, rule.Bits)
	}
	if parsed <= uint64(^uint64(0)>>1) {
		return int64(parsed), nil
	}
	return parsed, nil
}

func sourceStaticString(node *source.Node, variables *variableLowerer) (value, datatype string, known bool, err error) {
	if ref := source.AttributeValue(node, "var_ref"); ref != "" {
		if variables == nil {
			return "", "", false, nil
		}
		variable := variables.index.Variables[ref]
		if variable == nil || variable.Name != "constant_variable" {
			return "", "", false, nil
		}
		values := source.Children(variable, "value")
		if len(values) != 1 {
			return "", "", false, fmt.Errorf("OVAL constant Variable %q has %d values; static type narrowing requires exactly one", ref, len(values))
		}
		return source.LexicalNodeText(values[0]), source.AttributeValue(variable, "datatype"), true, nil
	}
	datatype = source.AttributeValue(node, "datatype")
	if datatype == "" {
		return "", "", false, nil
	}
	return source.LexicalNodeText(node), datatype, true, nil
}

func containsFold(values []string, wanted string) bool {
	for _, value := range values {
		if strings.EqualFold(value, wanted) {
			return true
		}
	}
	return false
}

func mappedSelectorValue(mapping profile.Mapping, field string, value any) (any, error) {
	return mappedCapabilityValue(mapping, field, value, mapping.Native.SelectorValueCrosswalk)
}

func mappedStateValue(mapping profile.Mapping, field string, value any) (any, error) {
	return mappedCapabilityValue(mapping, field, value, mapping.Native.StateValueCrosswalk)
}

func mappedCapabilityValue(mapping profile.Mapping, field string, value any, crosswalk map[string]string) (any, error) {
	literal, ok := value.(string)
	if !ok {
		return value, nil
	}
	mapName := field
	if mappedName := crosswalk[field]; mappedName != "" {
		mapName = mappedName
	}
	values := mapping.MigrationCrosswalk.ValueMaps[mapName]
	if len(values) == 0 {
		return value, nil
	}
	mapped, ok := values[literal]
	if !ok {
		return nil, fmt.Errorf("source value %q for field %q is absent from pinned %s crosswalk", literal, field, mapName)
	}
	if strings.Contains(mapped, "variable_reference_artifact") {
		return nil, fmt.Errorf("source value %q for field %q is a non-native variable-reference artifact", literal, field)
	}
	return mapped, nil
}

func normalizeSelectorOperation(mapping profile.Mapping, field, operation string) string {
	if operation == "case_insensitive_equals" && len(mapping.Native.SelectorValueEnums[field]) > 0 {
		// The schema-owned enum crosswalk canonicalizes the source value before
		// comparison; enum equality is therefore the native operation.
		return "equals"
	}
	return operation
}

func normalizeStateOperation(mapping profile.Mapping, field, operation, sourceDatatype string) string {
	if operation == "case_insensitive_equals" && len(mapping.Native.StateValueEnums[field]) > 0 {
		return "equals"
	}
	// Typed comparison operators are part of the canonical schema contract.
	// Select the schema-owned spelling from the source entity datatype rather
	// than emitting a generic operator whose numeric/structured domain is
	// ambiguous to the RI.
	datatype := nativeVariableDatatype(sourceDatatype)
	if typed := typedOperation(datatype, operation); typed != "" {
		return typed
	}
	return operation
}

func typedOperation(datatype, operation string) string {
	prefixes := map[string]string{
		"float": "float_", "binary": "binary_", "version": "version_",
		"ios_version": "ios_version_", "rpm_evr": "rpm_evr_",
		"debian_evr": "debian_evr_", "fileset_revision": "fileset_revision_",
		"ipv4": "ipv4_", "ipv6": "ipv6_",
	}
	prefix, ok := prefixes[datatype]
	if !ok {
		return ""
	}
	switch operation {
	case "equals", "not_equal", "greater_than", "greater_than_or_equal", "less_than", "less_than_or_equal", "subset_of", "superset_of":
		return prefix + operation
	default:
		return ""
	}
}

func mappedCheck(mapping profile.Mapping, check, defaultValue string) string {
	if check == "" {
		return defaultValue
	}
	if mapping.MigrationCrosswalk.Check != nil {
		if mapped := mapping.MigrationCrosswalk.Check[check]; mapped != "" {
			return mapped
		}
		return ""
	}
	switch strings.ToLower(strings.TrimSpace(check)) {
	case "all":
		return "every"
	case "at least one":
		return "one_or_more"
	case "only one":
		return "exactly_one"
	case "none satisfy", "none exist":
		return "none"
	default:
		return ""
	}
}

func mappedOperation(mapping profile.Mapping, operation string) string {
	if mapping.MigrationCrosswalk.Operation != nil {
		if mapped := mapping.MigrationCrosswalk.Operation[operation]; mapped != "" {
			if mapped == "pattern_match" {
				return "matches_regex"
			}
			return mapped
		}
		return ""
	}
	return nativeOperation(operation)
}

func nativeOperation(operation string) string {
	normalized := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(operation), "-", "_"), " ", "_"))
	if normalized == "pattern_match" {
		// The canonical 0.4.1 predicate/selector token is matches_regex;
		// pattern_match remains source vocabulary only.
		return "matches_regex"
	}
	switch normalized {
	case "equals", "not_equal", "less_than", "less_than_or_equal", "greater_than", "greater_than_or_equal", "case_insensitive_equals", "case_insensitive_not_equal", "bitwise_and", "bitwise_or", "subset_of", "superset_of":
		return normalized
	default:
		return ""
	}
}

func typedLiteral(value, datatype string) (any, error) {
	// Keep string lexical content byte-for-byte. XML Schema string values
	// preserve leading/trailing whitespace, and it can be semantic for shell
	// commands, regexes, and exact comparisons. Numeric/boolean lexical forms
	// use the XML Schema whitespace-collapsed convention.
	switch strings.ToLower(datatype) {
	case "int", "integer", "long", "unsigned_int", "unsigned_long":
		parsed, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid %s literal %q: %w", datatype, value, err)
		}
		return parsed, nil
	case "boolean":
		parsed, err := strconv.ParseBool(strings.TrimSpace(value))
		if err != nil {
			return nil, fmt.Errorf("invalid boolean literal %q: %w", value, err)
		}
		return parsed, nil
	case "float":
		parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
		if err != nil {
			return nil, fmt.Errorf("invalid float literal %q: %w", value, err)
		}
		return parsed, nil
	default:
		return value, nil
	}
}

func parseBool(value string) bool {
	return strings.EqualFold(strings.TrimSpace(value), "true") || strings.TrimSpace(value) == "1"
}

func mappingTestAttr(test *source.Node, name string) string { return source.AttributeValue(test, name) }

func mappedExistence(mapping profile.Mapping, value string) string {
	if mapping.MigrationCrosswalk.Existence != nil {
		if mapped := mapping.MigrationCrosswalk.Existence[value]; mapped != "" {
			return mapped
		}
		return ""
	}
	return existence(mapping, value)
}

func existence(mapping profile.Mapping, value string) string {
	if mapping.MigrationCrosswalk.Existence != nil {
		if value == "" {
			value = "at_least_one_exists"
		}
		if mapped := mapping.MigrationCrosswalk.Existence[value]; mapped != "" {
			return mapped
		}
		return ""
	}
	switch strings.ToLower(value) {
	case "none_exist":
		return "none"
	case "any_exist":
		// OVAL any_exist is true for an empty population.  It is
		// therefore materially different from at_least_one_exists and
		// must not be widened to one_or_more.
		return "zero_or_more"
	case "only_one_exists":
		return "exactly_one"
	case "at_least_one_exists", "one_or_more_exist", "all_exist", "":
		return "one_or_more"
	default:
		return "one_or_more"
	}
}

func firstTitle(titles []source.Text) string {
	if len(titles) == 0 {
		return "Converted SCAP Assessment"
	}
	return titles[0].Value
}

func stableNativeID(prefix, sourceID, suffix string) string {
	slug := strings.ToLower(sourceID)
	var b strings.Builder
	for _, r := range slug {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else if b.Len() > 0 && !strings.HasSuffix(b.String(), "-") {
			b.WriteByte('-')
		}
	}
	slug = strings.Trim(b.String(), "-")
	if slug == "" {
		slug = "source"
	}
	sum := sha256.Sum256([]byte(sourceID))
	short := hex.EncodeToString(sum[:])[:8]
	id := strings.Trim(prefix+"-"+slug+"-"+short+suffix, "-")
	if len(id) > 64 {
		id = strings.Trim(prefix+"-"+short+suffix, "-")
	}
	return id
}
