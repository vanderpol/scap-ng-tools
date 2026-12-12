package convert

import (
	"sort"
	"strings"

	"github.com/vanderpol/scap-ng-tools/internal/source"
)

// SourceRefs is a bounded source-graph identity summary for one XCCDF Rule.
// It is provenance only: it does not flatten OVAL semantics or make a held
// construct executable. Keeping the closure IDs on the Rule record makes every
// conversion hold independently auditable without parsing the full sidecar.
type SourceRefs struct {
	CheckIDs      []string
	DefinitionIDs []string
	TestIDs       []string
	ObjectIDs     []string
	StateIDs      []string
	VariableIDs   []string
}

func sourceRuleRefs(rule source.Rule, index source.OVALIndex) SourceRefs {
	refs := SourceRefs{}
	sets := sourceRefSets{
		checks: map[string]bool{}, definitions: map[string]bool{}, tests: map[string]bool{},
		objects: map[string]bool{}, states: map[string]bool{}, variables: map[string]bool{},
		visitedDefinitions: map[string]bool{}, visitedTests: map[string]bool{},
		visitedObjects: map[string]bool{}, visitedStates: map[string]bool{},
	}
	for _, check := range rule.CheckRefs {
		id := check.Name
		if id == "" {
			id = check.IDRef
		}
		sets.checks[id] = id != ""
		if id == "" {
			continue
		}
		if index.Definitions[id] != nil || len(index.DuplicateIDs[id]) > 0 {
			collectDefinitionRefs(id, index, &sets)
		}
	}
	refs.CheckIDs = sortedRefIDs(sets.checks)
	refs.DefinitionIDs = sortedRefIDs(sets.definitions)
	refs.TestIDs = sortedRefIDs(sets.tests)
	refs.ObjectIDs = sortedRefIDs(sets.objects)
	refs.StateIDs = sortedRefIDs(sets.states)
	refs.VariableIDs = sortedRefIDs(sets.variables)
	return refs
}

type sourceRefSets struct {
	checks, definitions, tests, objects, states, variables          map[string]bool
	visitedDefinitions, visitedTests, visitedObjects, visitedStates map[string]bool
}

func collectDefinitionRefs(id string, index source.OVALIndex, sets *sourceRefSets) {
	if id == "" {
		return
	}
	sets.definitions[id] = true
	if sets.visitedDefinitions[id] {
		return
	}
	sets.visitedDefinitions[id] = true
	definition := index.Definitions[id]
	if definition == nil {
		return
	}
	walkSourceNode(definition, func(node *source.Node) {
		name := strings.ToLower(node.Name)
		if name == "criterion" || strings.HasSuffix(name, ":criterion") {
			collectTestRefs(source.AttributeValue(node, "test_ref"), index, sets)
		}
		if name == "extend_definition" || strings.HasSuffix(name, ":extend_definition") {
			collectDefinitionRefs(source.AttributeValue(node, "definition_ref"), index, sets)
		}
	})
}

func collectTestRefs(id string, index source.OVALIndex, sets *sourceRefSets) {
	if id == "" {
		return
	}
	sets.tests[id] = true
	if sets.visitedTests[id] {
		return
	}
	sets.visitedTests[id] = true
	test := index.Tests[id]
	if test == nil {
		return
	}
	collectNodeRefs(test, sets)
	for _, child := range source.Children(test, "object") {
		collectObjectRef(source.AttributeValue(child, "object_ref"), index, sets)
	}
	for _, child := range source.Children(test, "state") {
		collectStateRef(source.AttributeValue(child, "state_ref"), index, sets)
	}
}

func collectObjectRef(id string, index source.OVALIndex, sets *sourceRefSets) {
	if id == "" {
		return
	}
	sets.objects[id] = true
	if sets.visitedObjects[id] {
		return
	}
	sets.visitedObjects[id] = true
	object := index.Objects[id]
	if object == nil {
		return
	}
	collectNodeRefs(object, sets)
	walkSourceNode(object, func(child *source.Node) {
		name := strings.ToLower(child.Name)
		if name == "object_reference" || strings.HasSuffix(name, ":object_reference") {
			collectObjectRef(source.NodeText(child), index, sets)
		}
		if name == "filter" || strings.HasSuffix(name, ":filter") {
			collectStateRef(source.NodeText(child), index, sets)
		}
	})
}

func collectStateRef(id string, index source.OVALIndex, sets *sourceRefSets) {
	if id == "" {
		return
	}
	sets.states[id] = true
	if sets.visitedStates[id] {
		return
	}
	sets.visitedStates[id] = true
	if state := index.States[id]; state != nil {
		collectNodeRefs(state, sets)
	}
}

func collectNodeRefs(node *source.Node, sets *sourceRefSets) {
	walkSourceNode(node, func(current *source.Node) {
		for _, attr := range current.Attributes {
			if attr.Name == "var_ref" || strings.HasSuffix(attr.Name, ":var_ref") {
				sets.variables[attr.Value] = attr.Value != ""
			}
		}
		name := strings.ToLower(current.Name)
		if name == "var_ref" || strings.HasSuffix(name, ":var_ref") {
			id := source.NodeText(current)
			sets.variables[id] = id != ""
		}
	})
}

func walkSourceNode(node *source.Node, visit func(*source.Node)) {
	if node == nil {
		return
	}
	visit(node)
	for _, child := range node.Children {
		walkSourceNode(child, visit)
	}
}

func sortedRefIDs(values map[string]bool) []string {
	out := make([]string, 0, len(values))
	for value, present := range values {
		if present && value != "" {
			out = append(out, value)
		}
	}
	sort.Strings(out)
	return out
}
