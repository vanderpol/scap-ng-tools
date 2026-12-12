package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/vanderpol/scap-ng-tools/internal/convert"
	"github.com/vanderpol/scap-ng-tools/internal/profile"
)

func main() {
	input := flag.String("input", "", "SCAP 1.4 ZIP/XML file or directory")
	schemaRoot := flag.String("schema-root", "", "exact canonical SCAP-NG schema directory")
	pin := flag.String("pin-file", "canonical-schema-pin.json", "canonical profile pin")
	out := flag.String("output", "", "output directory")
	workers := flag.Int("workers", convert.DefaultWorkers(), "maximum concurrent source packages")
	sourceRoot := flag.String("source-root", "", "directory containing referenced external SCAP XML components")
	ovalSchemaRoot := flag.String("oval-schema-root", "", "exact OVAL-Community 5.12.3 checkout for source-schema defaults")
	strict := flag.Bool("strict", false, "fail after writing diagnostics if any source Rule remains held")
	inventoryOnly := flag.Bool("inventory-only", false, "discover source identities/provenance without native lowering")
	flag.Parse()
	if *input == "" || *schemaRoot == "" || *out == "" {
		flag.Usage()
		fmt.Fprintln(os.Stderr, "--input, --schema-root, and --output are required")
		os.Exit(2)
	}
	if abs, err := filepath.Abs(*pin); err == nil {
		*pin = abs
	}
	prof, err := profile.Load(*schemaRoot, *pin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "profile error: %v\n", err)
		os.Exit(1)
	}
	inputs, err := convert.FindInputs(*input)
	if err != nil {
		fmt.Fprintf(os.Stderr, "input error: %v\n", err)
		os.Exit(1)
	}
	if err := convert.RunWithOptions(inputs, prof, *out, *workers, convert.Options{SourceRoot: *sourceRoot, OVALSchemaRoot: *ovalSchemaRoot, Strict: *strict, InventoryOnly: *inventoryOnly}); err != nil {
		fmt.Fprintf(os.Stderr, "conversion error: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("prototype conversion complete: %d package(s), output=%s\n", len(inputs), *out)
}
