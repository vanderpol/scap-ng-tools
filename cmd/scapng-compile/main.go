package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"runtime"

	"github.com/vanderpol/scap-ng-tools/internal/authoringcompile"
	"github.com/vanderpol/scap-ng-tools/internal/profile"
)

func main() {
	input := flag.String("input", "", "normalized shared authoring repository")
	output := flag.String("output", "", "new directory for self-contained .scapng bundles")
	schemaRoot := flag.String("schema-root", "", "exact canonical SCAP-NG schema directory")
	pin := flag.String("pin-file", "canonical-schema-pin.json", "canonical profile pin")
	workers := flag.Int("workers", runtime.GOMAXPROCS(0), "maximum concurrent Benchmark compilers")
	converterProvenancePath := flag.String("converter-provenance", "", "source-pinned converter provenance JSON")
	requireConverterProvenance := flag.Bool("require-converter-provenance", false, "reject qualification compilation without converter provenance")
	flag.Parse()
	if *input == "" || *output == "" || *schemaRoot == "" {
		fmt.Fprintln(os.Stderr, "--input, --output, and --schema-root are required")
		os.Exit(2)
	}
	if *workers < 1 {
		*workers = 1
	}
	pinAbs, err := os.Getwd()
	if err != nil {
		fatal(err)
	}
	_ = pinAbs
	prof, err := profile.Load(*schemaRoot, *pin)
	if err != nil {
		fatal(fmt.Errorf("profile: %w", err))
	}
	var converterProvenance map[string]any
	if *converterProvenancePath != "" {
		raw, readErr := os.ReadFile(*converterProvenancePath)
		if readErr != nil {
			fatal(fmt.Errorf("read converter provenance: %w", readErr))
		}
		if err := json.Unmarshal(raw, &converterProvenance); err != nil {
			fatal(fmt.Errorf("parse converter provenance: %w", err))
		}
	}
	if *requireConverterProvenance && converterProvenance == nil {
		fatal(fmt.Errorf("--require-converter-provenance requires --converter-provenance"))
	}
	summary, err := authoringcompile.Compile(authoringcompile.Options{Root: *input, Output: *output, Profile: prof, Workers: *workers, ConverterProvenance: converterProvenance, RequireConverterProvenance: *requireConverterProvenance})
	if err != nil {
		fatal(err)
	}
	data, _ := json.MarshalIndent(summary, "", "  ")
	fmt.Println(string(data))
}
func fatal(err error) { fmt.Fprintln(os.Stderr, "compile failed:", err); os.Exit(1) }
