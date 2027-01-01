package source

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBenchmarkTitleDoesNotCollectRuleTitles(t *testing.T) {
	xml := `<?xml version="1.0"?>
<data-stream-collection xmlns="http://scap.nist.gov/schema/scap/source/1.2">
  <Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="xccdf.example.benchmark" version="7">
    <title>Example benchmark</title>
    <status date="2026-12-11">accepted</status>
    <version>7</version>
    <metadata><publisher>Example publisher</publisher></metadata>
    <front-matter><p>Front matter</p></front-matter>
    <rear-matter><p>Rear matter</p></rear-matter>
    <Group id="xccdf.example.group"><title>Example group</title>
      <Rule id="xccdf.example.rule" severity="medium"><description><version>nested-not-rule-version</version></description><version>rule-7</version><title>Example rule</title>
        <requires idref="xccdf.example.one xccdf.example.two"/><conflicts idref="xccdf.example.three"/>
        <check><check-content-ref system="http://oval.mitre.org" name="oval:example:def:1"/>
        </check>
      </Rule>
    </Group>
  </Benchmark>
</data-stream-collection>`
	dir := t.TempDir()
	path := filepath.Join(dir, "source.xml")
	if err := os.WriteFile(path, []byte(xml), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := ParsePath(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Benchmarks) != 1 {
		t.Fatalf("benchmarks=%d", len(p.Benchmarks))
	}
	b := p.Benchmarks[0]
	if len(b.Titles) != 1 || b.Titles[0].Value != "Example benchmark" {
		t.Fatalf("benchmark titles=%#v", b.Titles)
	}
	if len(b.Rules) != 1 || len(b.Rules[0].Titles) != 1 || b.Rules[0].Titles[0].Value != "Example rule" {
		t.Fatalf("rules=%#v", b.Rules)
	}
	if b.Rules[0].VersionValue != "rule-7" {
		t.Fatalf("rule version value=%q", b.Rules[0].VersionValue)
	}
	if len(b.Rules[0].CheckRefs) != 1 || b.Rules[0].CheckRefs[0].Name != "oval:example:def:1" {
		t.Fatalf("check refs=%#v", b.Rules[0].CheckRefs)
	}
	if len(b.Rules[0].Requires) != 1 || b.Rules[0].Requires[0] != "xccdf.example.one xccdf.example.two" || len(b.Rules[0].Conflicts) != 1 || b.Rules[0].Conflicts[0] != "xccdf.example.three" {
		t.Fatalf("relationships requires=%#v conflicts=%#v", b.Rules[0].Requires, b.Rules[0].Conflicts)
	}
	if b.Rules[0].SourceTree == nil || Child(b.Rules[0].SourceTree, "title") == nil {
		t.Fatalf("rule source tree=%#v", b.Rules[0].SourceTree)
	}
	if len(p.SourceEntities) < 3 {
		t.Fatalf("source entities=%#v", p.SourceEntities)
	}
	foundRuleVersion := false
	for _, entity := range p.SourceEntities {
		if entity.XMLName == "Rule" && entity.ID == "xccdf.example.rule" {
			foundRuleVersion = entity.VersionValue == "rule-7"
		}
	}
	if !foundRuleVersion {
		t.Fatalf("rule source entity version=%#v", p.SourceEntities)
	}
}

func TestParsePathWithSourcesResolvesReferencedExternalComponent(t *testing.T) {
	dir := t.TempDir()
	primary := `<?xml version="1.0"?><data-stream-collection xmlns="http://scap.nist.gov/schema/scap/source/1.2"><Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="xccdf.example.benchmark"><title>Example</title><Rule id="xccdf.example.rule"><title>Rule</title><check system="http://oval.mitre.org"><check-content-ref href="external-oval.xml" name="oval:example:def:1"/></check></Rule></Benchmark></data-stream-collection>`
	external := `<?xml version="1.0"?><oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"><definitions><definition id="oval:example:def:1"><criteria><criterion test_ref="oval:example:tst:1"/></criteria></definition></definitions><tests><rpminfo_test id="oval:example:tst:1"/></tests></oval_definitions>`
	primaryPath := filepath.Join(dir, "benchmark.xml")
	if err := os.WriteFile(primaryPath, []byte(primary), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "external-oval.xml"), []byte(external), 0o600); err != nil {
		t.Fatal(err)
	}
	pkg, err := ParsePathWithSources(primaryPath, dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkg.SourceComponents) != 1 || !pkg.SourceComponents[0].Present {
		t.Fatalf("components=%#v", pkg.SourceComponents)
	}
	if _, err := IndexOVAL(pkg).Definition("oval:example:def:1"); err != nil {
		t.Fatal(err)
	}
}

func TestParsePathWithSourcesRecognizesEmbeddedDataStreamComponent(t *testing.T) {
	dir := t.TempDir()
	primary := `<?xml version="1.0"?>
<data-stream-collection xmlns="http://scap.nist.gov/schema/scap/source/1.2">
  <data-stream id="stream">
    <component-ref id="cref" xlink:href="#scap_comp_example-oval.xml" xmlns:xlink="http://www.w3.org/1999/xlink"/>
  </data-stream>
  <component id="scap_comp_example-oval.xml">
    <oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"><definitions><definition id="oval:example:def:1"><criteria/></definition></definitions></oval_definitions>
  </component>
  <Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="xccdf.example.benchmark"><title>Example</title><Rule id="xccdf.example.rule"><title>Rule</title><check system="http://oval.mitre.org"><check-content-ref href="example-oval.xml" name="oval:example:def:1"/></check></Rule></Benchmark>
</data-stream-collection>`
	path := filepath.Join(dir, "stream.xml")
	if err := os.WriteFile(path, []byte(primary), 0o600); err != nil {
		t.Fatal(err)
	}
	pkg, err := ParsePath(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkg.SourceComponents) != 1 || !pkg.SourceComponents[0].Present || !pkg.SourceComponents[0].Embedded {
		t.Fatalf("components=%#v", pkg.SourceComponents)
	}
	if _, err := IndexOVAL(pkg).Definition("oval:example:def:1"); err != nil {
		t.Fatal(err)
	}
}

func TestParsePathWithSourcesLoadsSiblingCPEDictionary(t *testing.T) {
	dir := t.TempDir()
	primary := `<?xml version="1.0"?><Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="xccdf.example.benchmark"><title>Example</title><platform idref="cpe:/o:example:windows"/><Rule id="xccdf.example.rule"><title>Rule</title></Rule></Benchmark>`
	cpe := `<?xml version="1.0"?><cpe-list xmlns="http://cpe.mitre.org/dictionary/2.0"><cpe-item name="cpe:/o:example:windows"><title>Example Windows</title><check href="cpe-oval.xml">oval:example:def:1</check></cpe-item></cpe-list>`
	primaryPath := filepath.Join(dir, "benchmark.xml")
	if err := os.WriteFile(primaryPath, []byte(primary), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cpe-dictionary.xml"), []byte(cpe), 0o600); err != nil {
		t.Fatal(err)
	}
	oval := `<?xml version="1.0"?><oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"><definitions><definition id="oval:example:def:1"><criteria/></definition></definitions></oval_definitions>`
	if err := os.WriteFile(filepath.Join(dir, "cpe-oval.xml"), []byte(oval), 0o600); err != nil {
		t.Fatal(err)
	}
	pkg, err := ParsePathWithSources(primaryPath, dir)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, child := range pkg.SourceTree.Children {
		if child.Name == "cpe-list" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("CPE dictionary was not loaded: components=%#v", pkg.SourceComponents)
	}
	if len(pkg.SourceComponents) != 2 || !pkg.SourceComponents[0].Present || !pkg.SourceComponents[1].Present {
		t.Fatalf("components=%#v", pkg.SourceComponents)
	}
	if _, err := IndexOVAL(pkg).Definition("oval:example:def:1"); err != nil {
		t.Fatalf("CPE OVAL definition was not loaded: %v", err)
	}
}
