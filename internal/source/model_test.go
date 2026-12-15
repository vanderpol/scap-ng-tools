package source

import "testing"

func TestCanonicalNodeSHA256IsDeterministicAndMutationSensitive(t *testing.T) {
	node := &Node{Name: "Rule", Attributes: []Attribute{{Name: "id", Value: "rule-1"}}, Children: []*Node{{Name: "title", Text: "Example"}}}
	first := CanonicalNodeSHA256(node)
	second := CanonicalNodeSHA256(node)
	if first == "" || first != second {
		t.Fatalf("hashes are not deterministic: %q %q", first, second)
	}
	node.Children[0].Text = "Changed"
	if changed := CanonicalNodeSHA256(node); changed == first {
		t.Fatalf("AST mutation did not change hash: %q", changed)
	}
	if CanonicalNodeSHA256(nil) != "" {
		t.Fatal("nil node produced an identity hash")
	}
}
