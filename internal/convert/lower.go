package convert

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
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

type Lowered struct {
	Document      *NativeDocument
	Documents     []NativeDocument
	NativeIDs     map[string]string
	AssessmentIDs map[string]string
	Status        string
	Reason        string
}

type loweredTest struct {
	ID        string
	Document  map[string]any
	NativeIDs map[string]string
}

func lowerManualRule(pkg source.Package, benchmark source.Benchmark, rule source.Rule) Lowered {
	result := Lowered{NativeIDs: map[string]string{}, AssessmentIDs: map[string]string{}}
	assessmentID := stableNativeID("assessment", benchmark.ID+"\x00"+rule.ID, "-manual-assessment")
	procedure := ""
	for _, check := range source.Children(rule.SourceTree, "check") {
		if text := source.NodeText(source.Child(check, "check-content")); text != "" {
			procedure = text
			break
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
	references := make([]any, 0, len(rule.CheckRefs))
	for _, check := range rule.CheckRefs {
		references = append(references, map[string]any{"source_check_ref": check.Name, "system": check.System, "href": check.Href})
		result.NativeIDs[check.Name] = assessmentID
	}
	document := map[string]any{"assessment": map[string]any{
		"id": assessmentID, "version": 1, "assessment_title": firstTitle(rule.Titles), "mode": "manual", "class": "compliance",
		"procedure":  procedure,
		"response":   map[string]any{"type": "source-manual", "choices": choices, "allow_comment": true, "allow_evidence": true},
		"references": references,
	}}
	result.Document = &NativeDocument{Kind: "manual-assessment", Path: "assessments/" + assessmentID + ".json", SourceRule: rule.ID, SourceHash: pkg.SourceSHA256, Document: document}
	canonical, err := json.Marshal(document)
	if err != nil {
		return held(result, "marshal manual native document for hashing: "+err.Error())
	}
	sum := sha256.Sum256(canonical)
	result.Document.DocumentSHA256 = hex.EncodeToString(sum[:])
	ruleID := stableNativeID("rule", rule.ID, "")
	ruleDocument, err := makeNativeRule(rule, ruleID, assessmentID, pkg.SourceSHA256)
	if err != nil {
		return held(result, err.Error())
	}
	result.Documents = append(result.Documents, *result.Document, *ruleDocument)
	result.NativeIDs[rule.ID] = ruleID
	result.AssessmentIDs[rule.ID] = assessmentID
	result.Status = "converted_with_hold"
	result.Reason = "schema-directed manual Assessment preserved from non-OVAL source check; source equivalence and RI qualification remain unqualified"
	return result
}

func makeNativeRule(rule source.Rule, ruleID, assessmentID, sourceHash string) (*NativeDocument, error) {
	version := rule.Version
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
	document := map[string]any{"rule": map[string]any{
		"id": ruleID, "version": version, "title": firstTitle(rule.Titles), "severity": rule.Severity,
		"role": rule.Role, "weight": weight, "requires": []any{}, "conflicts": []any{}, "parameters": map[string]any{},
		"assessment_choices": map[string]any{"source": choice}, "default_assessment_choice": "source",
	}}
	if document["rule"].(map[string]any)["severity"] == "" {
		document["rule"].(map[string]any)["severity"] = "unknown"
	}
	if document["rule"].(map[string]any)["role"] == "" {
		document["rule"].(map[string]any)["role"] = "full"
	}
	canonical, err := json.Marshal(document)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(canonical)
	return &NativeDocument{Kind: "rule", Path: "rules/" + ruleID + ".json", SourceRule: rule.ID, SourceHash: sourceHash, DocumentSHA256: hex.EncodeToString(sum[:]), Document: document}, nil
}

type definitionLowerer struct {
	index        source.OVALIndex
	mappings     map[string]profile.Mapping
	assessmentID string
	tests        map[string]loweredTest
	nativeIDs    map[string]string
	definitions  map[string]bool
}

func LowerRule(pkg source.Package, benchmark source.Benchmark, rule source.Rule, index source.OVALIndex, mappings map[string]profile.Mapping) Lowered {
	result := Lowered{NativeIDs: map[string]string{}, AssessmentIDs: map[string]string{}}
	if len(rule.CheckRefs) == 0 {
		return held(result, "Rule has no check-content-ref")
	}
	check := source.CheckRef{}
	for _, candidate := range rule.CheckRefs {
		if strings.Contains(strings.ToLower(candidate.System), "oval") || strings.HasPrefix(candidate.Name, "oval:") {
			check = candidate
			break
		}
	}
	if check.Name == "" {
		return held(result, "Rule has no OVAL check-content-ref")
	}
	definition, err := index.Definition(check.Name)
	if err != nil {
		return held(result, err.Error())
	}
	assessmentID := stableNativeID("assessment", benchmark.ID+"\x00"+rule.ID, "-assessment")
	lowerer := &definitionLowerer{
		index: index, mappings: mappings, assessmentID: assessmentID,
		tests: map[string]loweredTest{}, nativeIDs: map[string]string{}, definitions: map[string]bool{},
	}
	expression, err := lowerer.lowerDefinition(check.Name)
	if err != nil {
		return held(result, err.Error())
	}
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
	result.Document = &NativeDocument{Kind: "assessment", Path: "assessments/" + assessmentID + ".json", SourceRule: rule.ID, SourceHash: pkg.SourceSHA256, Document: document}
	canonical, err := json.Marshal(document)
	if err != nil {
		return held(result, "marshal native document for hashing: "+err.Error())
	}
	sum := sha256.Sum256(canonical)
	result.Document.DocumentSHA256 = hex.EncodeToString(sum[:])
	ruleID := stableNativeID("rule", rule.ID, "")
	ruleDocument, err := makeNativeRule(rule, ruleID, assessmentID, pkg.SourceSHA256)
	if err != nil {
		return held(result, err.Error())
	}
	result.Documents = append(result.Documents, *result.Document, *ruleDocument)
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
	result.Reason = "schema-directed native lowering; source linkage and full semantic equivalence remain unqualified"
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
	if len(expressions) == 1 {
		return expressions[0].(map[string]any), nil
	}
	return map[string]any{operator: expressions}, nil
}

func (l *definitionLowerer) lowerTestRef(id string) (map[string]any, error) {
	if existing, ok := l.tests[id]; ok {
		return map[string]any{"test": existing.ID}, nil
	}
	test, err := l.index.Test(id)
	if err != nil {
		return nil, err
	}
	lowered, err := lowerSourceTest(test, l.index, l.mappings)
	if err != nil {
		return nil, err
	}
	l.tests[id] = lowered
	for sourceID, nativeID := range lowered.NativeIDs {
		l.nativeIDs[sourceID] = nativeID
	}
	return map[string]any{"test": lowered.ID}, nil
}

func lowerSourceTest(test *source.Node, index source.OVALIndex, mappings map[string]profile.Mapping) (loweredTest, error) {
	result := loweredTest{ID: stableNativeID("test", source.AttributeValue(test, "id"), "-test"), NativeIDs: map[string]string{}}
	mapping, ok := mappingForTest(test, mappings)
	if !ok {
		return result, fmt.Errorf("no pinned capability mapping for OVAL Test %q", test.Name)
	}
	if !strings.EqualFold(test.Name, mapping.Source.Test) {
		return result, fmt.Errorf("OVAL Test %q does not match mapping %q", test.Name, mapping.Source.Test)
	}
	objectRef := source.AttributeValue(source.Child(test, "object"), "object_ref")
	if objectRef == "" {
		return result, fmt.Errorf("OVAL Test %q has no object_ref", source.AttributeValue(test, "id"))
	}
	object, err := index.Object(objectRef)
	if err != nil {
		return result, err
	}
	if mapping.Source.Object == "" || !strings.EqualFold(object.Name, mapping.Source.Object) {
		return result, fmt.Errorf("OVAL Object %q does not match mapping %q", object.Name, mapping.Source.Object)
	}
	stateRef := source.AttributeValue(source.Child(test, "state"), "state_ref")
	var state *source.Node
	if stateRef != "" {
		state, err = index.State(stateRef)
		if err != nil {
			return result, err
		}
		if mapping.Source.State == "" || !strings.EqualFold(state.Name, mapping.Source.State) {
			return result, fmt.Errorf("OVAL State %q does not match mapping %q", state.Name, mapping.Source.State)
		}
	}
	objectValue, err := lowerObject(object, mapping)
	if err != nil {
		return result, err
	}
	fields, err := lowerState(state, mapping)
	if err != nil {
		return result, err
	}
	require := map[string]any{"item_requirement": map[string]any{"items_found": existence(source.AttributeValue(test, "check_existence"))}}
	if len(fields) > 0 {
		require["item_requirement"].(map[string]any)["items_satisfying"] = "every"
		require["field_requirement"] = map[string]any{"values_found": "one_or_more", "values_matching": "every"}
		require["fields"] = fields
	}
	comment := source.AttributeValue(test, "comment")
	if comment == "" {
		comment = "Converted source Test " + source.AttributeValue(test, "id")
	}
	result.Document = map[string]any{"test_title": comment, "capability": mapping.Capability, "object": objectValue, "require": require, "reported_elements": "all"}
	result.NativeIDs[objectRef] = result.ID + ":object"
	if stateRef != "" {
		result.NativeIDs[stateRef] = result.ID + ":state"
	}
	return result, nil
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
	if object == nil {
		return nil, fmt.Errorf("OVAL Object is missing")
	}
	out := map[string]any{}
	for _, child := range object.Children {
		name := child.Name
		if name == "behaviors" {
			for _, behavior := range child.Attributes {
				targetRef, ok := mapping.MigrationCrosswalk.Behaviors[behavior.Name]
				if !ok {
					if _, parameterExists := mapping.Native.CollectionParameters[behavior.Name]; parameterExists {
						targetRef = "object." + behavior.Name
						ok = true
					}
				}
				if !ok {
					return nil, fmt.Errorf("%s behavior %q is absent from the pinned mapping", mapping.Capability, behavior.Name)
				}
				target, ok := objectTarget(targetRef)
				if !ok {
					return nil, fmt.Errorf("%s behavior %q has non-object mapping %q", mapping.Capability, behavior.Name, targetRef)
				}
				literal, err := typedLiteral(behavior.Value, parameterDatatype(mapping, target))
				if err != nil {
					return nil, fmt.Errorf("behavior %q: %w", behavior.Name, err)
				}
				out[target] = literal
			}
			continue
		}
		if strings.HasSuffix(name, "_entity") || name == "set" || name == "filter" {
			return nil, fmt.Errorf("OVAL Object child %q requires Set/Filter lowering", name)
		}
		target, ok := mapping.Native.SelectorMap[name]
		if !ok {
			target, ok = objectCrosswalkTarget(mapping, name)
		}
		if !ok {
			return nil, fmt.Errorf("OVAL Object field %q is absent from the pinned capability mapping", name)
		}
		if ref := source.AttributeValue(child, "var_ref"); ref != "" {
			return nil, fmt.Errorf("OVAL Object field %q uses unsupported Variable reference %q", name, ref)
		}
		op := source.AttributeValue(child, "operation")
		if op == "" {
			op = "equals"
		}
		op = nativeOperation(op)
		if op == "" {
			return nil, fmt.Errorf("OVAL Object field %q has unsupported operation", name)
		}
		literal, err := typedLiteral(source.NodeText(child), source.AttributeValue(child, "datatype"))
		if err != nil {
			return nil, fmt.Errorf("OVAL Object field %q: %w", name, err)
		}
		out[target] = map[string]any{op: literal}
	}
	for sourceDefault, value := range mapping.MigrationCrosswalk.MaterializedDefaults {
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
		if _, exists := out[target]; exists {
			continue
		}
		out[target] = value
	}
	for target, parameter := range mapping.Native.CollectionParameters {
		if _, exists := out[target]; exists {
			continue
		}
		if !parameter.Required {
			continue
		}
		return nil, fmt.Errorf("required collection parameter %q has no source value or materialized default", target)
	}
	return out, nil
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
	if state == nil {
		return nil, nil
	}
	out := map[string]any{}
	for _, child := range state.Children {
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
		if ref := source.AttributeValue(child, "var_ref"); ref != "" {
			return nil, fmt.Errorf("OVAL State field %q uses unsupported Variable reference %q", child.Name, ref)
		}
		op := nativeOperation(source.AttributeValue(child, "operation"))
		if op == "" {
			return nil, fmt.Errorf("OVAL State field %q has no supported operation", child.Name)
		}
		literal, err := typedLiteral(source.NodeText(child), source.AttributeValue(child, "datatype"))
		if err != nil {
			return nil, fmt.Errorf("OVAL State field %q: %w", child.Name, err)
		}
		out[target] = map[string]any{op: literal}
	}
	return out, nil
}

func nativeOperation(operation string) string {
	switch strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(operation), "-", "_"), " ", "_")) {
	case "equals", "not_equal", "less_than", "less_than_or_equal", "greater_than", "greater_than_or_equal", "pattern_match", "case_insensitive_equals", "case_insensitive_not_equal", "bitwise_and", "bitwise_or", "subset_of", "superset_of":
		return strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(operation), "-", "_"), " ", "_"))
	default:
		return ""
	}
}

func typedLiteral(value, datatype string) (any, error) {
	value = strings.TrimSpace(value)
	switch strings.ToLower(datatype) {
	case "int", "integer", "long", "unsigned_int", "unsigned_long":
		parsed, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid %s literal %q: %w", datatype, value, err)
		}
		return parsed, nil
	case "boolean":
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return nil, fmt.Errorf("invalid boolean literal %q: %w", value, err)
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

func existence(value string) string {
	switch strings.ToLower(value) {
	case "none_exist":
		return "none"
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
