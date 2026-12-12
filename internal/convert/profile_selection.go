package convert

import (
	"fmt"
	"strings"

	"github.com/vanderpol/scap-ng-tools/internal/source"
)

// profileSelection is the source-faithful effective XCCDF Profile result.  It
// is deliberately resolved before native serialization: SCAP-NG profiles have
// a flat disabled_rules contract, while XCCDF permits inheritance and group
// selectors.  Raw selector/refinement nodes remain in Parameters for audit.
type profileSelection struct {
	ID              string
	Title           string
	Description     string
	DisabledRuleIDs []string
	Parameters      map[string]any
}

type xccdfProfileResolver struct {
	benchmark       source.Benchmark
	rules           map[string]bool
	groups          map[string][]string
	ruleGroups      map[string][]string
	profiles        map[string]*source.Node
	values          map[string]bool
	defaultSelected map[string]bool
	ruleChecks      map[string]map[string]bool
}

func resolveNativeProfiles(benchmark source.Benchmark, nativeIDs map[string]string) ([]any, error) {
	resolver := newProfileResolver(benchmark)
	ids := make([]string, 0, len(resolver.profiles))
	for id := range resolver.profiles {
		ids = append(ids, id)
	}
	// Preserve Benchmark source order, not map order.
	ordered := make([]string, 0, len(ids))
	if benchmark.SourceTree != nil {
		for _, node := range source.Children(benchmark.SourceTree, "Profile") {
			if id := source.AttributeValue(node, "id"); id != "" {
				ordered = append(ordered, id)
			}
		}
	} else {
		ordered = ids
	}
	out := make([]any, 0, len(ordered))
	for _, id := range ordered {
		resolved, err := resolver.resolve(id, map[string]bool{})
		if err != nil {
			return nil, err
		}
		disabled := make([]any, 0, len(resolved.DisabledRuleIDs))
		for _, sourceID := range resolved.DisabledRuleIDs {
			if nativeID := nativeIDs[sourceID]; nativeID != "" {
				disabled = append(disabled, nativeID)
			}
		}
		parameters := resolved.Parameters
		if parameters == nil {
			parameters = map[string]any{}
		}
		out = append(out, map[string]any{
			"id": resolved.ID, "title": nullableString(resolved.Title), "description": nullableString(resolved.Description),
			"disabled_rules": disabled, "parameters": parameters,
		})
	}
	return out, nil
}

func newProfileResolver(benchmark source.Benchmark) *xccdfProfileResolver {
	r := &xccdfProfileResolver{
		benchmark: benchmark, rules: map[string]bool{}, groups: map[string][]string{},
		ruleGroups: map[string][]string{}, profiles: map[string]*source.Node{}, values: map[string]bool{},
		defaultSelected: map[string]bool{}, ruleChecks: map[string]map[string]bool{},
	}
	for _, rule := range benchmark.Rules {
		r.rules[rule.ID] = true
		selected := !strings.EqualFold(rule.Selected, "false")
		r.defaultSelected[rule.ID] = selected
		checks := map[string]bool{}
		for _, check := range rule.CheckRefs {
			checks[check.Selector] = true
		}
		r.ruleChecks[rule.ID] = checks
	}
	for _, value := range benchmark.Values {
		r.values[value.ID] = true
	}
	if benchmark.SourceTree != nil {
		for _, p := range source.Children(benchmark.SourceTree, "Profile") {
			if id := source.AttributeValue(p, "id"); id != "" {
				r.profiles[id] = p
			}
		}
		for _, value := range source.Children(benchmark.SourceTree, "Value") {
			if id := source.AttributeValue(value, "id"); id != "" {
				r.values[id] = true
			}
		}
		var walkGroup func(*source.Node, []string)
		walkGroup = func(group *source.Node, ancestors []string) {
			id := source.AttributeValue(group, "id")
			if id == "" {
				return
			}
			members := make([]string, 0)
			var walk func(*source.Node)
			walk = func(n *source.Node) {
				for _, child := range source.Children(n, "Rule") {
					if rid := source.AttributeValue(child, "id"); rid != "" {
						members = append(members, rid)
						r.ruleGroups[rid] = append(r.ruleGroups[rid], id)
						for _, ancestor := range ancestors {
							r.ruleGroups[rid] = append(r.ruleGroups[rid], ancestor)
						}
					}
				}
				for _, child := range source.Children(n, "Group") {
					walk(child)
				}
			}
			walk(group)
			r.groups[id] = uniqueStrings(members)
			for _, child := range source.Children(group, "Group") {
				walkGroup(child, append(ancestors, id))
			}
		}
		for _, group := range source.Children(benchmark.SourceTree, "Group") {
			walkGroup(group, nil)
		}
	} else {
		for _, p := range benchmark.Profiles {
			r.profiles[p.ID] = p.SourceTree
		}
		for _, group := range benchmark.Groups {
			r.groups[group.ID] = uniqueStrings(append([]string(nil), group.RuleIDs...))
			for _, id := range group.RuleIDs {
				r.ruleGroups[id] = append(r.ruleGroups[id], group.ID)
			}
		}
	}
	return r
}

func (r *xccdfProfileResolver) resolve(id string, visiting map[string]bool) (profileSelection, error) {
	p := r.profiles[id]
	if p == nil {
		return profileSelection{}, fmt.Errorf("Profile %q not found", id)
	}
	if visiting[id] {
		return profileSelection{}, fmt.Errorf("Profile inheritance cycle at %q", id)
	}
	visiting[id] = true
	defer delete(visiting, id)
	selected := map[string]bool{}
	for rid := range r.rules {
		selected[rid] = r.defaultSelected[rid]
	}
	groupSelected := map[string]bool{}
	for gid := range r.groups {
		groupSelected[gid] = true
	}
	parameters := map[string]any{}
	chain := []any{}
	if parent := source.AttributeValue(p, "extends"); parent != "" {
		if r.profiles[parent] == nil {
			return profileSelection{}, fmt.Errorf("Profile %q extends missing Profile %q", id, parent)
		}
		parentResult, err := r.resolve(parent, visiting)
		if err != nil {
			return profileSelection{}, fmt.Errorf("Profile %q extends %q: %w", id, parent, err)
		}
		for rid := range r.rules {
			selected[rid] = true
		}
		// Reconstruct the parent's effective state from its disabled set. The
		// parent raw parameters are retained separately in the chain.
		for _, rid := range parentResult.DisabledRuleIDs {
			selected[rid] = false
		}
		if parentResult.Parameters != nil {
			parameters["parent"] = parentResult.Parameters
			for _, key := range []string{"effective_refine_rule_check_selectors", "effective_value_overrides"} {
				if inherited, ok := parentResult.Parameters[key].(map[string]any); ok {
					copy := map[string]any{}
					for name, value := range inherited {
						copy[name] = value
					}
					parameters[key] = copy
				}
			}
		}
		chain = append(chain, map[string]any{"id": parentResult.ID, "source_node": parentResult.Parameters})
	}
	// Group state is recomputed from the complete inheritance chain by applying
	// selectors in lineage order. Parent disabled groups cannot be bypassed by
	// a child Rule selector; a child Group selector may intentionally restore a
	// group, matching XCCDF profile semantics.
	if parent := source.AttributeValue(p, "extends"); parent != "" {
		if err := r.applySelectorLineage(parent, selected, groupSelected, parameters, map[string]bool{}); err != nil {
			return profileSelection{}, err
		}
	}
	if err := r.applyProfileSelectors(p, selected, groupSelected, parameters); err != nil {
		return profileSelection{}, fmt.Errorf("Profile %q: %w", id, err)
	}
	for rid := range r.rules {
		for _, gid := range r.ruleGroups[rid] {
			if !groupSelected[gid] {
				selected[rid] = false
			}
		}
	}
	disabled := make([]string, 0)
	for rid := range r.rules {
		if !selected[rid] {
			disabled = append(disabled, rid)
		}
	}
	sortStrings(disabled)
	parameters["source_profile_id"] = id
	parameters["source_selects"] = profileSelectNodes(p)
	if len(chain) > 0 {
		parameters["source_profile_chain"] = chain
	}
	return profileSelection{ID: id, Title: source.NodeText(source.Child(p, "title")), Description: source.NodeText(source.Child(p, "description")), DisabledRuleIDs: disabled, Parameters: parameters}, nil
}

func (r *xccdfProfileResolver) applySelectorLineage(id string, selected, groups map[string]bool, parameters map[string]any, visiting map[string]bool) error {
	if visiting[id] {
		return fmt.Errorf("Profile inheritance cycle at %q", id)
	}
	p := r.profiles[id]
	if p == nil {
		return fmt.Errorf("Profile %q extends missing Profile", id)
	}
	visiting[id] = true
	defer delete(visiting, id)
	if parent := source.AttributeValue(p, "extends"); parent != "" {
		if err := r.applySelectorLineage(parent, selected, groups, parameters, visiting); err != nil {
			return err
		}
	}
	return r.applyProfileSelectors(p, selected, groups, parameters)
}

func (r *xccdfProfileResolver) applyProfileSelectors(p *source.Node, selected, groups map[string]bool, parameters map[string]any) error {
	seen := map[string]bool{}
	for _, node := range source.Children(p, "select") {
		id := source.AttributeValue(node, "idref")
		if id == "" {
			return fmt.Errorf("Profile select has no idref")
		}
		if seen[id] {
			return fmt.Errorf("repeated/noncanonical select for %q", id)
		}
		seen[id] = true
		enabled := strings.EqualFold(source.AttributeValue(node, "selected"), "true") || source.AttributeValue(node, "selected") == ""
		if raw := source.AttributeValue(node, "selected"); raw != "" && !strings.EqualFold(raw, "true") && !strings.EqualFold(raw, "false") {
			return fmt.Errorf("Profile select %q has invalid selected value %q", id, raw)
		}
		if members, ok := r.groups[id]; ok {
			groups[id] = enabled
			for _, rid := range members {
				selected[rid] = enabled
			}
		} else if r.rules[id] {
			selected[id] = enabled
		} else {
			return fmt.Errorf("unresolved Profile idref %q", id)
		}
	}
	refineSelectors := map[string]any{}
	if prior, ok := parameters["effective_refine_rule_check_selectors"].(map[string]any); ok {
		for key, value := range prior {
			refineSelectors[key] = value
		}
	}
	for _, node := range source.Children(p, "refine-rule") {
		id := source.AttributeValue(node, "idref")
		if id == "" || !r.rules[id] {
			return fmt.Errorf("refine-rule unresolved idref %q", id)
		}
		selector := source.AttributeValue(node, "selector")
		if selector != "" && !r.ruleChecks[id][selector] {
			return fmt.Errorf("refine-rule %q selector %q does not resolve to a Rule check", id, selector)
		}
		if selector != "" {
			refineSelectors[id] = selector
		}
	}
	for _, node := range source.Children(p, "set-value") {
		id := source.AttributeValue(node, "idref")
		if id == "" {
			return fmt.Errorf("set-value has no idref")
		}
		if !r.values[id] {
			return fmt.Errorf("set-value unresolved Value idref %q", id)
		}
	}
	for _, node := range source.Children(p, "set-complex-value") {
		id := source.AttributeValue(node, "idref")
		if id == "" {
			return fmt.Errorf("set-complex-value has no idref")
		}
		if !r.values[id] {
			return fmt.Errorf("set-complex-value unresolved Value idref %q", id)
		}
	}
	for _, node := range source.Children(p, "refine-value") {
		id := source.AttributeValue(node, "idref")
		if id == "" {
			return fmt.Errorf("refine-value has no idref")
		}
		if !r.values[id] {
			return fmt.Errorf("refine-value unresolved Value idref %q", id)
		}
	}
	parameters["source_refine_rules"] = nodeValues(source.Children(p, "refine-rule"))
	if len(refineSelectors) > 0 {
		parameters["effective_refine_rule_check_selectors"] = refineSelectors
	}
	valueOverrides := map[string]any{}
	if prior, ok := parameters["effective_value_overrides"].(map[string]any); ok {
		for key, value := range prior {
			valueOverrides[key] = value
		}
	}
	for _, node := range source.Children(p, "set-value") {
		id := source.AttributeValue(node, "idref")
		value := source.AttributeValue(node, "value")
		if value == "" {
			value = source.NodeText(node)
		}
		valueOverrides[id] = map[string]any{"native_parameter": stableNativeID("input", id, "-input"), "source_value": value}
	}
	if len(valueOverrides) > 0 {
		parameters["effective_value_overrides"] = valueOverrides
	}
	parameters["source_set_values"] = nodeValues(source.Children(p, "set-value"))
	parameters["source_set_complex_values"] = nodeValues(source.Children(p, "set-complex-value"))
	parameters["source_refine_values"] = nodeValues(source.Children(p, "refine-value"))
	return nil
}

func profileSelectNodes(p *source.Node) []any {
	if p == nil {
		return []any{}
	}
	return nodeValues(source.Children(p, "select"))
}
func uniqueStrings(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, v := range values {
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}
func sortStrings(values []string) {
	for i := 1; i < len(values); i++ {
		for j := i; j > 0 && values[j] < values[j-1]; j-- {
			values[j], values[j-1] = values[j-1], values[j]
		}
	}
}
