// Package xccdfimport provides the standalone XCCDF 1.2 admission boundary.
// It preserves source data through the shared source model and deliberately
// does not infer executable automation from manual prose.
package xccdfimport

import (
	"fmt"
	"strings"

	"github.com/vanderpol/scap-ng-tools/internal/source"
)

const XCCDF12Namespace = "http://checklists.nist.gov/xccdf/1.2"

// Load admits exactly one standalone XCCDF 1.2 Benchmark. Referenced OVAL,
// CPE, or OCIL components are resolved only when sourceRoot is supplied; the
// caller may still preserve unresolved references as explicit holds.
func Load(path, sourceRoot string) (source.Package, error) {
	pkg, err := source.ParsePathWithSources(path, sourceRoot)
	if err != nil {
		return source.Package{}, err
	}
	if pkg.SourceDocument.XMLName != "Benchmark" || pkg.SourceDocument.Namespace != XCCDF12Namespace {
		return source.Package{}, fmt.Errorf("%s is not a standalone XCCDF 1.2 Benchmark (root=%q namespace=%q)", path, pkg.SourceDocument.XMLName, pkg.SourceDocument.Namespace)
	}
	if len(pkg.Benchmarks) != 1 {
		return source.Package{}, fmt.Errorf("standalone XCCDF import requires exactly one Benchmark, got %d", len(pkg.Benchmarks))
	}
	if strings.TrimSpace(pkg.Benchmarks[0].ID) == "" {
		return source.Package{}, fmt.Errorf("standalone XCCDF Benchmark has no ID")
	}
	return pkg, nil
}
