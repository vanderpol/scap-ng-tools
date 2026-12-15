// scapng-bundle assembles one RI-compatible 0.4.1 package from a converted
// or normalized authoring tree. Signing is a separate operation.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/vanderpol/scap-ng-tools/internal/authoringcompile"
	"github.com/vanderpol/scap-ng-tools/internal/bundle"
	"github.com/vanderpol/scap-ng-tools/internal/profile"
)

func main() {
	input := flag.String("input", "", "converted or normalized SCAP-NG authoring root")
	output := flag.String("output", "", "RI-compatible .scapng bundle path")
	schemaRoot := flag.String("schema-root", "", "exact canonical SCAP-NG schema directory")
	pin := flag.String("pin-file", "canonical-schema-pin.json", "canonical profile pin")
	workers := flag.Int("workers", runtime.GOMAXPROCS(0), "maximum concurrent Benchmark compilers")
	flag.Parse()
	if *input == "" || *output == "" || *schemaRoot == "" {
		flag.Usage()
		fmt.Fprintln(os.Stderr, "--input, --output, and --schema-root are required")
		os.Exit(2)
	}
	prof, err := profile.Load(*schemaRoot, *pin)
	if err != nil {
		fatal(fmt.Errorf("profile: %w", err))
	}
	staging, err := os.MkdirTemp("", "scapng-bundle-")
	if err != nil {
		fatal(err)
	}
	defer os.RemoveAll(staging)
	compileOutput := filepath.Join(staging, "compiled")
	summary, err := authoringcompile.Compile(authoringcompile.Options{Root: *input, Output: compileOutput, Profile: prof, Workers: *workers})
	if err != nil {
		fatal(err)
	}
	if summary.Bundles != 1 || len(summary.Benchmarks) != 1 {
		fatal(fmt.Errorf("--output requires exactly one Benchmark, got %d", summary.Bundles))
	}
	source := filepath.Join(compileOutput, summary.Benchmarks[0].Path)
	if err := bundle.ValidateArchive(source); err != nil {
		fatal(fmt.Errorf("package preflight: %w", err))
	}
	if _, err := os.Stat(*output); err == nil {
		fatal(fmt.Errorf("refusing to overwrite bundle: %s", *output))
	} else if !os.IsNotExist(err) {
		fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(*output), 0o755); err != nil {
		fatal(err)
	}
	data, err := os.ReadFile(source)
	if err != nil {
		fatal(err)
	}
	if err := os.WriteFile(*output, data, 0o644); err != nil {
		fatal(err)
	}
	fmt.Printf("SCAP-NG RI package created: %s benchmark=%s objects=%d\n", *output, summary.Benchmarks[0].BenchmarkID, summary.Benchmarks[0].Objects)
}
func fatal(err error) { fmt.Fprintln(os.Stderr, "bundle creation failed:", err); os.Exit(1) }
