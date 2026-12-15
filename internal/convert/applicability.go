package convert

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/vanderpol/scap-ng-tools/internal/profile"
	"github.com/vanderpol/scap-ng-tools/internal/source"
)

const cpeLanguageNamespace = "http://cpe.mitre.org/language/2.0"

// applicabilityLowering is the intermediate representation between source
// XCCDF/CPE hierarchy and native applicability documents. It deliberately
// contains source identities, expressions, and holds separately: an
// unresolved source CPE is never turned into a guessed native PASS/FAIL.
type applicabilityLowering struct {
	Catalog             *NativeDocument
	Documents           []NativeDocument
	BenchmarkExpression map[string]any
	GroupExpressions    map[string]map[string]any
	RuleExpressions     map[string]map[string]any
	Holds               []string
}

type applicabilityBuilder struct {
	pkg         source.Package
	benchmark   source.Benchmark
	index       source.OVALIndex
	mappings    map[string]profile.Mapping
	sourceDefs  *source.OVALSchemaDefaults
	platforms   map[string]*source.Node
	cpeItems    map[string]*source.Node
	conditions  map[string]any
	documents   []NativeDocument
	holds       []string
	holdSet     map[string]bool
	definitions map[string]string
	failedDefs  map[string]bool
}

// buildApplicability lowers the complete XCCDF hierarchy for one Benchmark.
// Benchmark, Group, and Rule platform restrictions are combined as
// all_of(parent, local); multiple platform references at one source level are
// combined as any_of. CPE logical-test operators and negation are preserved in
// the native expression tree. Direct CPE URI identities and unsupported source
// definitions remain schema-valid explicit RI-error holds.
func buildApplicability(pkg source.Package, benchmark source.Benchmark, index source.OVALIndex, mappings map[string]profile.Mapping, sourceDefs *source.OVALSchemaDefaults) (*applicabilityLowering, error) {
	b := &applicabilityBuilder{
		pkg: pkg, benchmark: benchmark, index: index, mappings: mappings, sourceDefs: sourceDefs,
		platforms: map[string]*source.Node{}, cpeItems: map[string]*source.Node{}, conditions: map[string]any{},
		holdSet: map[string]bool{}, definitions: map[string]string{}, failedDefs: map[string]bool{},
	}
	// A data-stream stores the XCCDF Benchmark and CPE dictionary as sibling
	// components. Index the package root when available, not only the
	// Benchmark component, so direct CPE references can resolve their checks.
	indexRoot := pkg.SourceTree
	if indexRoot == nil {
		indexRoot = benchmark.SourceTree
	}
	b.indexCPEPlatforms(indexRoot)

	var err error
	result := &applicabilityLowering{GroupExpressions: map[string]map[string]any{}, RuleExpressions: map[string]map[string]any{}}
	result.BenchmarkExpression, err = b.platformReferences(source.Children(benchmark.SourceTree, "platform"))
	if err != nil {
		return nil, err
	}

	visitedRules := map[string]bool{}
	for _, group := range source.Children(benchmark.SourceTree, "Group") {
		if err := b.walkGroup(group, result.BenchmarkExpression, result, visitedRules); err != nil {
			return nil, err
		}
	}
	for _, rule := range benchmark.Rules {
		if visitedRules[rule.ID] {
			continue
		}
		local, err := b.platformReferences(source.Children(rule.SourceTree, "platform"))
		if err != nil {
			return nil, err
		}
		if effective := combineApplicabilityAll(result.BenchmarkExpression, local); effective != nil {
			if prior, exists := result.RuleExpressions[rule.ID]; exists && !equalJSON(prior, effective) {
				return nil, fmt.Errorf("Rule %q appears with conflicting applicability paths", rule.ID)
			}
			result.RuleExpressions[rule.ID] = effective
		}
	}

	result.Documents = append(result.Documents, b.documents...)
	if len(b.conditions) > 0 {
		catalogID := stableNativeID("applicability", benchmark.ID, "-catalog")
		document := map[string]any{"applicability": map[string]any{"id": catalogID, "conditions": b.conditions}}
		hash, err := nativeDocumentHash(document)
		if err != nil {
			return nil, fmt.Errorf("marshal applicability catalog: %w", err)
		}
		result.Catalog = &NativeDocument{Kind: "applicability", Path: "applicability/" + catalogID + ".json", SourceHash: pkg.SourceSHA256, DocumentSHA256: hash, Document: document}
		result.Documents = append([]NativeDocument{*result.Catalog}, result.Documents...)
	}
	result.Holds = append(result.Holds, b.holds...)
	return result, nil
}

func (b *applicabilityBuilder) indexCPEPlatforms(root *source.Node) {
	if root == nil {
		return
	}
	if root.Namespace == cpeLanguageNamespace && strings.EqualFold(root.Name, "platform") {
		if id := source.AttributeValue(root, "id"); id != "" {
			b.platforms[id] = root
		}
	}
	// A direct XCCDF platform reference such as cpe:/o:... is resolved
	// through the embedded CPE dictionary item.  Retaining this index keeps
	// CPE applicability schema-driven and source-faithful instead of turning
	// an otherwise valid CPE check into an unconditional/guessed result.
	if strings.EqualFold(root.Name, "cpe-item") {
		if name := source.AttributeValue(root, "name"); name != "" {
			b.cpeItems[name] = root
		}
	}
	for _, child := range root.Children {
		b.indexCPEPlatforms(child)
	}
}

func (b *applicabilityBuilder) walkGroup(group *source.Node, parent map[string]any, result *applicabilityLowering, visitedRules map[string]bool) error {
	id := source.AttributeValue(group, "id")
	if id == "" {
		return fmt.Errorf("XCCDF Group has no id while building applicability")
	}
	local, err := b.platformReferences(source.Children(group, "platform"))
	if err != nil {
		return err
	}
	effective := combineApplicabilityAll(parent, local)
	if effective != nil {
		if prior, exists := result.GroupExpressions[id]; exists && !equalJSON(prior, effective) {
			return fmt.Errorf("Group %q appears with conflicting applicability paths", id)
		}
		result.GroupExpressions[id] = effective
	}
	for _, rule := range source.Children(group, "Rule") {
		ruleID := source.AttributeValue(rule, "id")
		if ruleID == "" {
			return fmt.Errorf("XCCDF Rule inside Group %q has no id", id)
		}
		if visitedRules[ruleID] {
			return fmt.Errorf("XCCDF Rule %q appears in multiple applicability paths", ruleID)
		}
		visitedRules[ruleID] = true
		ruleLocal, err := b.platformReferences(source.Children(rule, "platform"))
		if err != nil {
			return err
		}
		if ruleEffective := combineApplicabilityAll(effective, ruleLocal); ruleEffective != nil {
			result.RuleExpressions[ruleID] = ruleEffective
		}
	}
	for _, child := range source.Children(group, "Group") {
		if err := b.walkGroup(child, effective, result, visitedRules); err != nil {
			return err
		}
	}
	return nil
}

func (b *applicabilityBuilder) platformReferences(refs []*source.Node) (map[string]any, error) {
	if len(refs) == 0 {
		return nil, nil
	}
	parts := make([]any, 0, len(refs))
	for _, ref := range refs {
		idref := source.AttributeValue(ref, "idref")
		if idref == "" {
			return nil, fmt.Errorf("XCCDF platform has no idref")
		}
		expression, err := b.platformReference(idref, ref)
		if err != nil {
			return nil, err
		}
		parts = append(parts, expression)
	}
	if len(parts) == 1 {
		return parts[0].(map[string]any), nil
	}
	return map[string]any{"any_of": parts}, nil
}

func (b *applicabilityBuilder) platformReference(idref string, ref *source.Node) (map[string]any, error) {
	lookupID := strings.TrimPrefix(idref, "#")
	if platform := b.platforms[lookupID]; platform != nil {
		return b.cpePlatformExpression(lookupID, platform)
	}
	if item := b.cpeItems[idref]; item != nil {
		return b.cpeItemExpression(idref, item)
	}
	kind := "xccdf_platform"
	if isDirectCPEIdentity(idref) {
		kind = "cpe_platform"
	}
	conditionID := stableNativeID("applicability-condition", idref, "-condition")
	b.addCondition(conditionID, map[string]any{
		"source": map[string]any{"kind": kind, "id": idref, "idref": idref, "sha256": source.CanonicalNodeSHA256(ref)},
	})
	b.addHold("applicability " + idref + " has no executable CPE platform definition; condition remains an RI error hold")
	return map[string]any{"condition": conditionID}, nil
}

func (b *applicabilityBuilder) cpeItemExpression(cpeID string, item *source.Node) (map[string]any, error) {
	parts := make([]any, 0)
	for i, check := range source.Children(item, "check") {
		definitionID := strings.TrimSpace(source.NodeText(check))
		if definitionID == "" {
			continue
		}
		system := source.AttributeValue(check, "system")
		if system != "" && !strings.Contains(strings.ToLower(system), "oval") {
			b.addHold("CPE item " + cpeID + " has unsupported check system " + system)
			continue
		}
		conditionID := stableNativeID("applicability-cpe-check", cpeID+"\x00"+fmt.Sprintf("%d", i)+"\x00"+definitionID, "-condition")
		sourceMap := map[string]any{
			"kind": "cpe_platform", "id": cpeID, "idref": cpeID,
			"sha256": source.CanonicalNodeSHA256(check),
		}
		if href := source.AttributeValue(check, "href"); href != "" {
			sourceMap["href"] = href
		}
		condition := map[string]any{"source": sourceMap}
		if assessmentID, ok := b.lowerDefinition(definitionID); ok {
			condition["assessment"] = assessmentID
		}
		b.addCondition(conditionID, condition)
		parts = append(parts, map[string]any{"condition": conditionID})
	}
	if len(parts) == 0 {
		conditionID := stableNativeID("applicability-condition", cpeID, "-condition")
		b.addCondition(conditionID, map[string]any{"source": map[string]any{
			"kind": "cpe_platform", "id": cpeID, "idref": cpeID,
			"sha256": source.CanonicalNodeSHA256(item),
		}})
		b.addHold("CPE item " + cpeID + " has no executable OVAL check")
		return map[string]any{"condition": conditionID}, nil
	}
	if len(parts) == 1 {
		return parts[0].(map[string]any), nil
	}
	return map[string]any{"any_of": parts}, nil
}

func (b *applicabilityBuilder) cpePlatformExpression(platformID string, platform *source.Node) (map[string]any, error) {
	logicalTests := source.Children(platform, "logical-test")
	if len(logicalTests) == 0 {
		return b.platformReference("cpe-platform:"+platformID, platform)
	}
	parts := make([]any, 0, len(logicalTests))
	for i, logical := range logicalTests {
		expression, err := b.cpeLogicalExpression(platformID, logical, fmt.Sprintf("%d", i))
		if err != nil {
			return nil, err
		}
		parts = append(parts, expression)
	}
	return combineApplicabilityAllAny(parts, "all_of"), nil
}

func (b *applicabilityBuilder) cpeLogicalExpression(platformID string, logical *source.Node, path string) (map[string]any, error) {
	children := make([]any, 0, len(logical.Children))
	for i, child := range logical.Children {
		var expression map[string]any
		var err error
		switch {
		case strings.EqualFold(child.Name, "check-fact-ref"):
			expression, err = b.factReference(platformID, child, path+"/"+fmt.Sprintf("%d", i))
		case strings.EqualFold(child.Name, "logical-test"):
			expression, err = b.cpeLogicalExpression(platformID, child, path+"/"+fmt.Sprintf("%d", i))
		default:
			return nil, fmt.Errorf("CPE logical-test contains unsupported child %q", child.Name)
		}
		if err != nil {
			return nil, err
		}
		children = append(children, expression)
	}
	if len(children) == 0 {
		return nil, fmt.Errorf("CPE logical-test %q has no operands", platformID)
	}
	op := strings.ToLower(source.AttributeValue(logical, "operator"))
	if op == "" {
		op = "and"
	}
	var expression map[string]any
	switch op {
	case "and":
		expression = combineApplicabilityAllAny(children, "all_of")
	case "or":
		expression = combineApplicabilityAllAny(children, "any_of")
	default:
		return nil, fmt.Errorf("CPE logical-test operator %q is unsupported", op)
	}
	if strings.EqualFold(source.AttributeValue(logical, "negate"), "true") {
		expression = map[string]any{"not": expression}
	}
	return expression, nil
}

func (b *applicabilityBuilder) factReference(platformID string, ref *source.Node, path string) (map[string]any, error) {
	definitionID := source.AttributeValue(ref, "id-ref")
	if definitionID == "" {
		return nil, fmt.Errorf("CPE check-fact-ref in %q has no id-ref", platformID)
	}
	conditionID := stableNativeID("applicability-fact", platformID+"\x00"+path+"\x00"+definitionID, "-condition")
	sourceMap := map[string]any{
		"kind": "cpe_logical_test", "id": definitionID, "sha256": source.CanonicalNodeSHA256(ref),
		"idref": definitionID,
	}
	if href := source.AttributeValue(ref, "href"); href != "" {
		sourceMap["href"] = href
	}
	definitionExpressionSHA := source.CanonicalNodeSHA256(ref)
	sourceMap["expression_sha256"] = definitionExpressionSHA
	condition := map[string]any{"source": sourceMap}
	if assessmentID, ok := b.lowerDefinition(definitionID); ok {
		condition["assessment"] = assessmentID
	}
	b.addCondition(conditionID, condition)
	return map[string]any{"condition": conditionID}, nil
}

func (b *applicabilityBuilder) lowerDefinition(definitionID string) (string, bool) {
	if id, ok := b.definitions[definitionID]; ok {
		return id, true
	}
	if b.failedDefs[definitionID] {
		return "", false
	}
	assessmentID := stableNativeID("applicability-assessment", definitionID, "-assessment")
	definition, err := b.index.Definition(definitionID)
	if err != nil {
		b.failedDefs[definitionID] = true
		b.addHold("applicability Definition " + definitionID + ": " + err.Error())
		return "", false
	}
	variables := &variableLowerer{index: b.index, mappings: b.mappings, external: map[string]externalBinding{}, inputs: map[string]any{}, inputBindings: map[string]string{}, declarations: map[string]any{}, resolving: map[string]bool{}, sourceDefaults: b.sourceDefs}
	lowerer := &definitionLowerer{index: b.index, mappings: b.mappings, assessmentID: assessmentID, variables: variables, tests: map[string]loweredTest{}, nativeIDs: map[string]string{}, definitions: map[string]bool{}}
	expression, err := lowerer.lowerDefinition(definitionID)
	if err != nil || len(lowerer.tests) == 0 {
		b.failedDefs[definitionID] = true
		if err != nil {
			b.addHold("applicability Definition " + definitionID + ": " + err.Error())
		} else {
			b.addHold("applicability Definition " + definitionID + " contains no lowerable Test")
		}
		return "", false
	}
	tests := make(map[string]any, len(lowerer.tests))
	for _, loweredTest := range lowerer.tests {
		tests[loweredTest.ID] = loweredTest.Document
	}
	assessment := map[string]any{
		"id": assessmentID, "version": 1, "assessment_title": deepNodeText(source.Child(definition, "title")),
		"mode": "automated", "class": "compliance", "specification": map[string]any{"id": "scap-ng.pre-alpha.assessment", "version": "0.4.1"},
		"tests": tests, "evaluate": expression,
	}
	if len(variables.declarations) > 0 {
		assessment["variables"] = variables.declarations
	}
	if len(variables.inputs) > 0 {
		assessment["inputs"] = variables.inputs
	}
	document := map[string]any{"assessment": assessment}
	hash, err := nativeDocumentHash(document)
	if err != nil {
		b.failedDefs[definitionID] = true
		b.addHold("applicability Definition " + definitionID + " cannot be hashed: " + err.Error())
		return "", false
	}
	b.definitions[definitionID] = assessmentID
	b.documents = append(b.documents, NativeDocument{Kind: "assessment", Path: "assessments/" + assessmentID + ".json", SourceRule: "", SourceHash: b.pkg.SourceSHA256, DocumentSHA256: hash, Document: document})
	return assessmentID, true
}

func (b *applicabilityBuilder) addCondition(id string, condition map[string]any) {
	if prior, exists := b.conditions[id]; exists {
		if !equalJSON(prior, condition) {
			b.addHold("applicability condition ID collision for " + id)
		}
		return
	}
	b.conditions[id] = condition
}

func (b *applicabilityBuilder) addHold(hold string) {
	if !b.holdSet[hold] {
		b.holdSet[hold] = true
		b.holds = append(b.holds, hold)
	}
}

func combineApplicabilityAll(parent, local map[string]any) map[string]any {
	if parent == nil {
		return local
	}
	if local == nil {
		return parent
	}
	return map[string]any{"all_of": []any{parent, local}}
}

func combineApplicabilityAllAny(parts []any, operator string) map[string]any {
	if len(parts) == 1 {
		return parts[0].(map[string]any)
	}
	return map[string]any{operator: parts}
}

func isDirectCPEIdentity(id string) bool {
	lower := strings.ToLower(id)
	return strings.HasPrefix(lower, "cpe:/") || strings.HasPrefix(lower, "cpe:2.3:")
}

func nativeDocumentHash(document map[string]any) (string, error) {
	canonical, err := json.Marshal(document)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

func equalJSON(a, b any) bool {
	left, err := json.Marshal(a)
	if err != nil {
		return false
	}
	right, err := json.Marshal(b)
	return err == nil && string(left) == string(right)
}

func applyApplicabilityToRuleDocuments(documents []NativeDocument, ruleID string, expression map[string]any) error {
	if expression == nil {
		return nil
	}
	found := false
	for i := range documents {
		if documents[i].Kind != "rule" {
			continue
		}
		rule, ok := documents[i].Document["rule"].(map[string]any)
		if !ok || documents[i].SourceRule != ruleID {
			continue
		}
		rule["applicability"] = expression
		hash, err := nativeDocumentHash(documents[i].Document)
		if err != nil {
			return err
		}
		documents[i].DocumentSHA256 = hash
		found = true
	}
	if !found {
		return fmt.Errorf("native Rule document for source Rule %q was not emitted", ruleID)
	}
	return nil
}

func applyApplicabilityToBenchmarkDocument(document *NativeDocument, benchmark source.Benchmark, lowering *applicabilityLowering) error {
	if document == nil || lowering == nil {
		return nil
	}
	benchmarkValue, ok := document.Document["benchmark"].(map[string]any)
	if !ok {
		return fmt.Errorf("native Benchmark document has no benchmark object")
	}
	if lowering.Catalog != nil {
		benchmarkValue["applicability_catalog"] = lowering.Catalog.Document["applicability"].(map[string]any)["id"]
	}
	if lowering.BenchmarkExpression != nil {
		platform, ok := benchmarkValue["platform"].(map[string]any)
		if !ok {
			return fmt.Errorf("native Benchmark document has no platform object")
		}
		platform["applicability"] = lowering.BenchmarkExpression
	}
	groups, _ := benchmarkValue["groups"].([]any)
	sourceGroups := source.Children(benchmark.SourceTree, "Group")
	if len(groups) != len(sourceGroups) {
		return fmt.Errorf("native Group count %d differs from source Group count %d", len(groups), len(sourceGroups))
	}
	for i, raw := range groups {
		if err := applyGroupApplicability(raw, sourceGroups[i], lowering.GroupExpressions); err != nil {
			return err
		}
	}
	hash, err := nativeDocumentHash(document.Document)
	if err != nil {
		return err
	}
	document.DocumentSHA256 = hash
	return nil
}

func applyGroupApplicability(native any, sourceGroup *source.Node, expressions map[string]map[string]any) error {
	group, ok := native.(map[string]any)
	if !ok {
		return fmt.Errorf("native group is not an object")
	}
	if sourceGroup == nil {
		return fmt.Errorf("source Group is nil")
	}
	id := source.AttributeValue(sourceGroup, "id")
	if expression := expressions[id]; expression != nil {
		group["applicability"] = expression
	}
	sourceChildren := source.Children(sourceGroup, "Group")
	nativeChildren, _ := group["groups"].([]any)
	if len(nativeChildren) != len(sourceChildren) {
		return fmt.Errorf("native child Group count %d differs from source child Group count %d for %s", len(nativeChildren), len(sourceChildren), id)
	}
	for i, child := range nativeChildren {
		if err := applyGroupApplicability(child, sourceChildren[i], expressions); err != nil {
			return err
		}
	}
	return nil
}

// Keep deterministic IR inspection useful to independent audit tooling.
func (a *applicabilityLowering) conditionIDs() []string {
	if a == nil || a.Catalog == nil {
		return nil
	}
	conditions := a.Catalog.Document["applicability"].(map[string]any)["conditions"].(map[string]any)
	ids := make([]string, 0, len(conditions))
	for id := range conditions {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}
