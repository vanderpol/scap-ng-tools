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
	summary, err := authoringcompile.Compile(authoringcompile.Options{Root: *input, Output: *output, Profile: prof, Workers: *workers})
	if err != nil {
		fatal(err)
	}
	data, _ := json.MarshalIndent(summary, "", "  ")
	fmt.Println(string(data))
}
func fatal(err error) { fmt.Fprintln(os.Stderr, "compile failed:", err); os.Exit(1) }
