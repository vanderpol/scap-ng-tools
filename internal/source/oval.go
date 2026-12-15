package source

import (
	"fmt"
	"strings"
)

// OVALIndex is a namespace-aware index over OVAL components embedded in a
// datastream. It retains the original Node tree and only exposes references
// needed by a generic lowering pass.
type OVALIndex struct {
	Definitions  map[string]*Node
	Tests        map[string]*Node
	Objects      map[string]*Node
	States       map[string]*Node
	Variables    map[string]*Node
	DuplicateIDs map[string][]string
}

func IndexOVAL(pkg Package) OVALIndex {
	index := OVALIndex{
		Definitions: map[string]*Node{}, Tests: map[string]*Node{},
		Objects: map[string]*Node{}, States: map[string]*Node{}, Variables: map[string]*Node{},
		DuplicateIDs: map[string][]string{},
	}
	seen := map[string]string{}
	walkNodes(pkg.SourceTree, func(n *Node) {
		id := AttributeValue(n, "id")
		if id == "" {
			return
		}
		if prior, ok := seen[id]; ok {
			index.DuplicateIDs[id] = append(index.DuplicateIDs[id], prior, n.Name)
		} else {
			seen[id] = n.Name
		}
		lowerName := strings.ToLower(n.Name)
		switch {
		case lowerName == "definition":
			index.Definitions[id] = n
		case lowerName == "test" || strings.HasSuffix(lowerName, "_test"):
			// OVAL capability families are open through substitution groups; do
			// not maintain a handwritten list of Test names here.
			index.Tests[id] = n
		case lowerName == "object" || strings.HasSuffix(lowerName, "_object"):
			index.Objects[id] = n
		case lowerName == "state" || strings.HasSuffix(lowerName, "_state"):
			index.States[id] = n
		case lowerName == "variable" || strings.HasSuffix(lowerName, "_variable"):
			index.Variables[id] = n
		}
	})
	return index
}

func walkNodes(n *Node, visit func(*Node)) {
	if n == nil {
		return
	}
	visit(n)
	for _, child := range n.Children {
		walkNodes(child, visit)
	}
}

// IsNil reports an XML Schema instance with xsi:nil=true. A nil OVAL
// entity is absent, not an empty string selector or predicate.
func IsNil(n *Node) bool {
	value := strings.ToLower(strings.TrimSpace(AttributeValue(n, "nil")))
	return value == "true" || value == "1"
}

func AttributeValue(n *Node, name string) string {
	if n == nil {
		return ""
	}
	for _, a := range n.Attributes {
		if a.Name == name || strings.HasSuffix(a.Name, ":"+name) {
			return a.Value
		}
	}
	return ""
}

func Child(n *Node, name string) *Node {
	for _, child := range Children(n, name) {
		return child
	}
	return nil
}

func Children(n *Node, name string) []*Node {
	var out []*Node
	if n == nil {
		return out
	}
	for _, child := range n.Children {
		if child.Name == name || strings.EqualFold(child.Name, name) || strings.HasSuffix(child.Name, ":"+name) {
			out = append(out, child)
		}
	}
	return out
}

func NodeText(n *Node) string {
	if n == nil {
		return ""
	}
	return strings.Join(strings.Fields(n.Text), " ")
}

// LexicalNodeText returns the source lexical text unchanged. OVAL string and
// regex operands use XML Schema whitespace-preserving semantics; trimming here
// changes commands, patterns, and string comparisons. Numeric and boolean
// conversion trims only where their lexical parsers require it. NodeText
// remains available for presentation-normalized text and identifiers.
func LexicalNodeText(n *Node) string {
	if n == nil {
		return ""
	}
	return n.Text
}

func (i OVALIndex) ambiguous(id string) bool { return len(i.DuplicateIDs[id]) > 0 }

func (i OVALIndex) Definition(id string) (*Node, error) {
	if i.ambiguous(id) {
		return nil, fmt.Errorf("source ID %q is duplicated", id)
	}
	if n := i.Definitions[id]; n != nil {
		return n, nil
	}
	return nil, fmt.Errorf("OVAL Definition %q not found", id)
}

func (i OVALIndex) Test(id string) (*Node, error) {
	if i.ambiguous(id) {
		return nil, fmt.Errorf("source ID %q is duplicated", id)
	}
	if n := i.Tests[id]; n != nil {
		return n, nil
	}
	return nil, fmt.Errorf("OVAL Test %q not found", id)
}

func (i OVALIndex) Object(id string) (*Node, error) {
	if i.ambiguous(id) {
		return nil, fmt.Errorf("source ID %q is duplicated", id)
	}
	if n := i.Objects[id]; n != nil {
		return n, nil
	}
	return nil, fmt.Errorf("OVAL Object %q not found", id)
}

func (i OVALIndex) State(id string) (*Node, error) {
	if i.ambiguous(id) {
		return nil, fmt.Errorf("source ID %q is duplicated", id)
	}
	if n := i.States[id]; n != nil {
		return n, nil
	}
	return nil, fmt.Errorf("OVAL State %q not found", id)
}

// DefinitionTestRefs returns direct test_ref values in criteria trees. The
// caller decides whether extend_definition is representable; this function
// deliberately does not flatten or repair inheritance.
func DefinitionTestRefs(definition *Node) []string {
	var refs []string
	walkNodes(definition, func(n *Node) {
		if n.Name == "criterion" || strings.HasSuffix(n.Name, ":criterion") {
			if ref := AttributeValue(n, "test_ref"); ref != "" {
				refs = append(refs, ref)
			}
		}
	})
	return refs
}

// ResolvedDefinitionTestRefs follows a single extend_definition chain. It
// intentionally refuses compound inheritance so the lowering pass cannot
// silently change Boolean semantics.
func (i OVALIndex) ResolvedDefinitionTestRefs(id string) ([]string, error) {
	seen := map[string]bool{}
	var resolve func(string, int) ([]string, error)
	resolve = func(current string, depth int) ([]string, error) {
		if depth > 32 {
			return nil, fmt.Errorf("Definition inheritance exceeds 32 levels")
		}
		if seen[current] {
			return nil, fmt.Errorf("Definition inheritance cycle at %q", current)
		}
		seen[current] = true
		defer delete(seen, current)
		definition, err := i.Definition(current)
		if err != nil {
			return nil, err
		}
		refs := DefinitionTestRefs(definition)
		if len(refs) > 0 {
			return refs, nil
		}
		var parents []string
		walkNodes(definition, func(n *Node) {
			if n.Name == "extend_definition" || strings.HasSuffix(n.Name, ":extend_definition") {
				if ref := AttributeValue(n, "definition_ref"); ref != "" {
					parents = append(parents, ref)
				}
			}
		})
		if len(parents) != 1 {
			return nil, nil
		}
		return resolve(parents[0], depth+1)
	}
	return resolve(id, 0)
}
