package source

import "testing"

func TestIndexOVALAndResolveSingleInheritanceChain(t *testing.T) {
	pkg := Package{SourceTree: &Node{Name: "root", Children: []*Node{
		{Name: "definition", Attributes: []Attribute{{Name: "id", Value: "oval:def:child"}}, Children: []*Node{
			{Name: "criteria", Children: []*Node{{Name: "extend_definition", Attributes: []Attribute{{Name: "definition_ref", Value: "oval:def:parent"}}}}},
		}},
		{Name: "definition", Attributes: []Attribute{{Name: "id", Value: "oval:def:parent"}}, Children: []*Node{
			{Name: "criteria", Children: []*Node{{Name: "criterion", Attributes: []Attribute{{Name: "test_ref", Value: "oval:test:1"}}}}},
		}},
		{Name: "rpminfo_test", Attributes: []Attribute{{Name: "id", Value: "oval:test:1"}}},
	}}}
	index := IndexOVAL(pkg)
	refs, err := index.ResolvedDefinitionTestRefs("oval:def:child")
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 1 || refs[0] != "oval:test:1" {
		t.Fatalf("refs=%v", refs)
	}
}

func TestResolvedDefinitionRefusesCompoundInheritance(t *testing.T) {
	pkg := Package{SourceTree: &Node{Name: "root", Children: []*Node{
		{Name: "definition", Attributes: []Attribute{{Name: "id", Value: "oval:def:child"}}, Children: []*Node{
			{Name: "criteria", Children: []*Node{
				{Name: "extend_definition", Attributes: []Attribute{{Name: "definition_ref", Value: "oval:def:one"}}},
				{Name: "extend_definition", Attributes: []Attribute{{Name: "definition_ref", Value: "oval:def:two"}}},
			}},
		}},
	}}}
	index := IndexOVAL(pkg)
	refs, err := index.ResolvedDefinitionTestRefs("oval:def:child")
	if err != nil {
		t.Fatal(err)
	}
	if refs != nil {
		t.Fatalf("compound inheritance was silently flattened: %v", refs)
	}
}

func TestIndexOVALMarksDuplicateIDsAmbiguous(t *testing.T) {
	pkg := Package{SourceTree: &Node{Name: "root", Children: []*Node{
		{Name: "rpminfo_test", Attributes: []Attribute{{Name: "id", Value: "oval:test:duplicate"}}},
		{Name: "rpminfo_test", Attributes: []Attribute{{Name: "id", Value: "oval:test:duplicate"}}},
	}}}
	index := IndexOVAL(pkg)
	if _, err := index.Test("oval:test:duplicate"); err == nil {
		t.Fatal("duplicate source ID was resolved instead of held")
	}
}

func TestIndexOVALIndexesOpenCapabilitySubstitutionGroups(t *testing.T) {
	pkg := Package{SourceTree: &Node{Name: "oval_definitions", Children: []*Node{
		{Name: "partition_test", Attributes: []Attribute{{Name: "id", Value: "oval:example:tst:1"}}},
		{Name: "partition_object", Attributes: []Attribute{{Name: "id", Value: "oval:example:obj:1"}}},
		{Name: "partition_state", Attributes: []Attribute{{Name: "id", Value: "oval:example:ste:1"}}},
		{Name: "constant_variable", Attributes: []Attribute{{Name: "id", Value: "oval:example:var:1"}}},
	}}}
	index := IndexOVAL(pkg)
	if index.Tests["oval:example:tst:1"] == nil || index.Objects["oval:example:obj:1"] == nil || index.States["oval:example:ste:1"] == nil || index.Variables["oval:example:var:1"] == nil {
		t.Fatalf("index=%#v", index)
	}
}

func TestLexicalNodeTextPreservesAllWhitespace(t *testing.T) {
	n := &Node{Text: "  hello\nxyz  "}
	if got := LexicalNodeText(n); got != "  hello\nxyz  " {
		t.Fatalf("LexicalNodeText=%q", got)
	}
	if got := NodeText(n); got != "hello xyz" {
		t.Fatalf("NodeText=%q", got)
	}
}

func TestIsNilRecognizesXMLSchemaNil(t *testing.T) {
	if !IsNil(&Node{Attributes: []Attribute{{Name: "xsi:nil", Value: "1"}}}) {
		t.Fatal("xsi:nil=1 was not recognized")
	}
	if IsNil(&Node{Attributes: []Attribute{{Name: "xsi:nil", Value: "false"}}}) {
		t.Fatal("xsi:nil=false was recognized as nil")
	}
}
