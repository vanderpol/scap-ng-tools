// scapng-import-xccdf imports a standalone XCCDF 1.2 Benchmark through the
// same schema-first lowering boundary as the SCAP package converter. It never
// invents executable checks from manual prose.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/vanderpol/scap-ng-tools/internal/convert"
	"github.com/vanderpol/scap-ng-tools/internal/profile"
	xccdfimport "github.com/vanderpol/scap-ng-tools/internal/xccdfimport"
)

type receipt struct {
	Format             string `json:"format"`
	Mode               string `json:"mode"`
	SourcePath         string `json:"source_path"`
	SourceSHA256       string `json:"source_sha256"`
	BenchmarkID        string `json:"benchmark_id"`
	RuleCount          int    `json:"rule_count"`
	ProfileDigest      string `json:"compatibility_profile_sha256"`
	AutomationBoundary string `json:"automation_boundary"`
	Qualification      string `json:"qualification"`
}

func main() {
	input := flag.String("input", "", "standalone XCCDF 1.2 Benchmark XML")
	schemaRoot := flag.String("schema-root", "", "exact canonical SCAP-NG schema directory")
	pin := flag.String("pin-file", "canonical-schema-pin.json", "canonical profile pin")
	sourceRoot := flag.String("source-root", "", "optional directory for referenced OVAL/CPE/OCIL XML")
	output := flag.String("output", "", "output directory")
	flag.Parse()
	if *input == "" || *schemaRoot == "" || *output == "" {
		flag.Usage()
		fmt.Fprintln(os.Stderr, "--input, --schema-root, and --output are required")
		os.Exit(2)
	}
	if filepath.Ext(*input) != ".xml" {
		fmt.Fprintln(os.Stderr, "--input must be standalone XCCDF XML, not a ZIP/datastream")
		os.Exit(2)
	}
	pkg, err := xccdfimport.Load(*input, *sourceRoot)
	if err != nil {
		fmt.Fprintf(os.Stderr, "XCCDF import admission failed: %v\n", err)
		os.Exit(1)
	}
	prof, err := profile.Load(*schemaRoot, *pin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "profile error: %v\n", err)
		os.Exit(1)
	}
	if err := convert.RunWithOptions([]string{*input}, prof, *output, 1, convert.Options{SourceRoot: *sourceRoot}); err != nil {
		fmt.Fprintf(os.Stderr, "XCCDF import failed: %v\n", err)
		os.Exit(1)
	}
	r := receipt{Format: "scap-ng-tools/xccdf-1.2-import/1", Mode: "standalone_xccdf_1_2", SourcePath: *input, SourceSHA256: pkg.SourceSHA256, BenchmarkID: pkg.Benchmarks[0].ID, RuleCount: len(pkg.Benchmarks[0].Rules), ProfileDigest: prof.Identity.CompatibilityProfileSHA256, AutomationBoundary: "manual checks are preserved; executable automation requires an explicitly supplied and schema-qualified source graph", Qualification: "imported authoring content; no runtime PASS/FAIL or automation equivalence claim"}
	data, _ := json.MarshalIndent(r, "", "  ")
	data = append(data, '\n')
	if err := os.WriteFile(filepath.Join(*output, "xccdf-import.json"), data, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write import receipt: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("XCCDF import complete: benchmark=%s rules=%d output=%s\n", r.BenchmarkID, r.RuleCount, *output)
}
