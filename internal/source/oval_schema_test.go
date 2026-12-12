package source

import "testing"

func TestParseOVALSchemaMetadataCapturesDefaultsAndDeprecations(t *testing.T) {
	data := []byte(`<xsd:schema xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:oval="http://oval.mitre.org/XMLSchema/oval-definitions-5"><xsd:element name="old_test"><xsd:annotation><xsd:appinfo><oval:deprecated_info><oval:version>5.7</oval:version></oval:deprecated_info></xsd:appinfo></xsd:annotation></xsd:element><xsd:attribute name="include_group" default="true"/></xsd:schema>`)
	occurrences := map[string]map[string]bool{}
	deprecated := map[string]bool{}
	if err := parseOVALSchemaMetadata(data, occurrences, deprecated); err != nil {
		t.Fatal(err)
	}
	if !deprecated["old_test"] {
		t.Fatalf("deprecated=%#v", deprecated)
	}
	if !occurrences["include_group"]["true"] {
		t.Fatalf("occurrences=%#v", occurrences)
	}
}
