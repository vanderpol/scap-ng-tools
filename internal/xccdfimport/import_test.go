package xccdfimport

import (
	"os"
	"path/filepath"
	"testing"
)

func writeXML(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "content.xml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadStandaloneXCCDF12(t *testing.T) {
	path := writeXML(t, `<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="xccdf.example.benchmark" version="2" style="SCAP"><title xml:lang="en">Manual STIG</title><version>2.0.1</version><status date="2026-12-11">draft</status><metadata><dc-status>draft</dc-status></metadata><metadata><publisher>Example</publisher></metadata><front-matter><p>front</p></front-matter><rear-matter><p>rear</p></rear-matter><notice id="notice-1">notice</notice><reference href="https://example.test">ref</reference><platform id="cpe:/o">platform</platform><Rule id="xccdf.example.rule" severity="medium"><version>R-1</version><title xml:lang="en">Rule</title><check system="http://scap.nist.gov/schema/ocil/2"><check-content-ref name="ocil:example:questionnaire:1"/></check></Rule></Benchmark>`)
	pkg, err := Load(path, "")
	if err != nil {
		t.Fatal(err)
	}
	b := pkg.Benchmarks[0]
	if b.ID != "xccdf.example.benchmark" || b.Version != "2" || b.VersionValue != "2.0.1" || len(b.Rules) != 1 {
		t.Fatalf("unexpected benchmark: %#v", b)
	}
	if len(b.Statuses) != 1 || b.Statuses[0].Date != "2026-12-11" || b.Statuses[0].Value != "draft" {
		t.Fatalf("status metadata was not preserved: %#v", b.Statuses)
	}
	if len(b.Metadata) != 2 || len(b.FrontMatter) != 1 || len(b.RearMatter) != 1 || len(b.Notices) != 1 || len(b.References) != 1 || len(b.Platforms) != 1 {
		t.Fatalf("front/back metadata counts: metadata=%d front=%d rear=%d notices=%d refs=%d platforms=%d", len(b.Metadata), len(b.FrontMatter), len(b.RearMatter), len(b.Notices), len(b.References), len(b.Platforms))
	}
	if got := b.Titles[0].Language; got != "en" {
		t.Fatalf("benchmark title language=%q", got)
	}
	if got := b.Rules[0].VersionValue; got != "R-1" || b.Rules[0].Titles[0].Language != "en" {
		t.Fatalf("rule metadata was not preserved: version=%q title=%#v", got, b.Rules[0].Titles[0])
	}
}

func TestLoadRejectsDatastream(t *testing.T) {
	path := writeXML(t, `<data-stream-collection xmlns="http://scap.nist.gov/schema/scap/source/1.2" id="scap.example"/>`)
	if _, err := Load(path, ""); err == nil {
		t.Fatal("expected standalone XCCDF admission error")
	}
}
