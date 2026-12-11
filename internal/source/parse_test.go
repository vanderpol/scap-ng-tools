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
      <Rule id="xccdf.example.rule" severity="medium"><title>Example rule</title>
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
	if len(b.Rules[0].CheckRefs) != 1 || b.Rules[0].CheckRefs[0].Name != "oval:example:def:1" {
		t.Fatalf("check refs=%#v", b.Rules[0].CheckRefs)
	}
	if len(p.SourceEntities) < 3 {
		t.Fatalf("source entities=%#v", p.SourceEntities)
	}
}
