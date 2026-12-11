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
