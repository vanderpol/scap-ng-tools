package convert

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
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
	Document  *NativeDocument
	NativeIDs map[string]string
	Status    string
	Reason    string
}

func LowerRule(pkg source.Package, benchmark source.Benchmark, rule source.Rule, index source.OVALIndex, mappings map[string]profile.Mapping) Lowered {
	result := Lowered{NativeIDs: map[string]string{}}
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
	refs, err := index.ResolvedDefinitionTestRefs(check.Name)
	if err != nil {
		return held(result, err.Error())
	}
	if len(refs) != 1 {
		return held(result, fmt.Sprintf("definition has %d direct test references; inheritance or compound criteria require a generic lowering", len(refs)))
	}
	test, err := index.Test(refs[0])
	if err != nil {
		return held(result, err.Error())
	}
	mapping, ok := mappingForTest(test, mappings)
	if !ok {
		return held(result, fmt.Sprintf("no pinned capability mapping for OVAL Test %q", test.Name))
	}
	if strings.ToLower(test.Name) != strings.ToLower(mapping.Source.Test) {
		return held(result, fmt.Sprintf("OVAL Test %q does not match mapping %q", test.Name, mapping.Source.Test))
	}
	objectRef := source.AttributeValue(source.Child(test, "object"), "object_ref")
	object, err := index.Object(objectRef)
	if err != nil {
		return held(result, err.Error())
	}
	if !strings.EqualFold(object.Name, mapping.Source.Object) {
		return held(result, fmt.Sprintf("OVAL Object %q does not match mapping %q", object.Name, mapping.Source.Object))
	}
	stateRef := source.AttributeValue(source.Child(test, "state"), "state_ref")
	var state *source.Node
	if stateRef != "" {
		state, err = index.State(stateRef)
		if err != nil {
			return held(result, err.Error())
		}
		if !strings.EqualFold(state.Name, mapping.Source.State) {
			return held(result, fmt.Sprintf("OVAL State %q does not match mapping %q", state.Name, mapping.Source.State))
		}
	}

	objectValue, err := lowerObject(object, mapping)
	if err != nil {
		return held(result, err.Error())
	}
	fields, err := lowerState(state, mapping)
	if err != nil {
		return held(result, err.Error())
	}
	assessmentID := stableNativeID("assessment", benchmark.ID+"\x00"+rule.ID, "-assessment")
	testID := stableNativeID("test", refs[0], "-test")
	testDoc := map[string]any{
		"test_title": firstTitle(rule.Titles),
		"capability": mapping.Capability,
		"object":     objectValue,
		"require": map[string]any{
			"item_requirement": map[string]any{"items_found": existence(mappingTestAttr(test, "check_existence"))},
		},
		"reported_elements": "all",
	}
	if len(fields) > 0 {
		testDoc["require"].(map[string]any)["item_requirement"].(map[string]any)["items_satisfying"] = "every"
		testDoc["require"].(map[string]any)["field_requirement"] = map[string]any{"values_found": "one_or_more", "values_matching": "every"}
		testDoc["require"].(map[string]any)["fields"] = fields
	}
	document := map[string]any{"assessment": map[string]any{
		"id":               assessmentID,
		"version":          1,
		"assessment_title": firstTitle(rule.Titles),
		"mode":             "automated",
		"class":            "compliance",
		"specification":    map[string]any{"id": "scap-ng.pre-alpha.assessment", "version": "0.4.1"},
		"tests":            map[string]any{testID: testDoc},
		"evaluate":         map[string]any{"test": testID},
	}}
	result.Document = &NativeDocument{Kind: "assessment", Path: "assessments/" + assessmentID + ".json", SourceRule: rule.ID, SourceHash: pkg.SourceSHA256, Document: document}
	canonical, err := json.Marshal(document)
	if err != nil {
		return held(result, "marshal native document for hashing: "+err.Error())
	}
	sum := sha256.Sum256(canonical)
	result.Document.DocumentSHA256 = hex.EncodeToString(sum[:])
	result.NativeIDs[rule.ID] = assessmentID
	result.NativeIDs[check.Name] = assessmentID
	result.NativeIDs[definitionID(definition)] = assessmentID
	result.NativeIDs[refs[0]] = testID
	result.NativeIDs[objectRef] = testID + ":object"
	if stateRef != "" {
		result.NativeIDs[stateRef] = testID + ":state"
	}
	result.Status = "converted_with_hold"
	result.Reason = "first schema-directed linux.rpminfo lowering; source linkage and full semantic equivalence remain unqualified"
	return result
}

func held(result Lowered, reason string) Lowered {
	result.Status = "held"
	result.Reason = reason
	return result
}

func definitionID(n *source.Node) string { return source.AttributeValue(n, "id") }

func mappingForTest(test *source.Node, mappings map[string]profile.Mapping) (profile.Mapping, bool) {
	for _, mapping := range mappings {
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
				if behavior.Name != "filepaths" {
					return nil, fmt.Errorf("linux.rpminfo behavior %q is not represented by the pinned mapping", behavior.Name)
				}
				out["include_file_paths"] = parseBool(behavior.Value)
			}
			continue
		}
		if strings.HasSuffix(name, "_entity") || name == "set" || name == "filter" {
			return nil, fmt.Errorf("OVAL Object child %q requires Set/Filter lowering", name)
		}
		if operation := source.AttributeValue(child, "operation"); operation != "" && !strings.EqualFold(operation, "equals") {
			return nil, fmt.Errorf("OVAL Object field %q operation %q is not representable in this slice", name, operation)
		}
		target, ok := mappingTarget(mapping, name)
		if !ok {
			return nil, fmt.Errorf("OVAL Object field %q is absent from the pinned capability mapping", name)
		}
		if ref := source.AttributeValue(child, "var_ref"); ref != "" {
			return nil, fmt.Errorf("OVAL Object field %q uses unsupported Variable reference %q", name, ref)
		}
		literal, err := typedLiteral(source.NodeText(child), source.AttributeValue(child, "datatype"))
		if err != nil {
			return nil, fmt.Errorf("OVAL Object field %q: %w", name, err)
		}
		out[target] = map[string]any{"equals": literal}
	}
	if _, ok := out["include_file_paths"]; !ok {
		parameter, ok := mapping.Native.CollectionParameters["include_file_paths"]
		if !ok || parameter.Type != "boolean" {
			return nil, fmt.Errorf("mapping does not declare the required include_file_paths parameter")
		}
		out["include_file_paths"] = false
	}
	return out, nil
}

func lowerState(state *source.Node, mapping profile.Mapping) (map[string]any, error) {
	if state == nil {
		return nil, nil
	}
	out := map[string]any{}
	for _, child := range state.Children {
		target, ok := mappingTarget(mapping, child.Name)
		if !ok {
			return nil, fmt.Errorf("OVAL State field %q is absent from the pinned capability mapping", child.Name)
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
	switch strings.ToLower(strings.ReplaceAll(operation, "-", "_")) {
	case "equals", "not_equal", "less_than", "less_than_or_equal", "greater_than", "greater_than_or_equal", "pattern_match", "case_insensitive_equals", "case_insensitive_not_equal", "bitwise_and", "bitwise_or", "subset_of", "superset_of":
		return strings.ToLower(strings.ReplaceAll(operation, "-", "_"))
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
