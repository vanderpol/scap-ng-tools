// scapng-bundle packages validated SCAP-NG authoring output. Signing is a
// separate operation and is never performed by this command.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/vanderpol/scap-ng-tools/internal/bundle"
)

func main() {
	input := flag.String("input", "", "validated SCAP-NG output directory")
	output := flag.String("output", "", "deterministic .scapng bundle path")
	flag.Parse()
	if *input == "" || *output == "" {
		flag.Usage()
		fmt.Fprintln(os.Stderr, "--input and --output are required")
		os.Exit(2)
	}
	manifest, err := bundle.Create(*input, *output)
	if err != nil {
		fmt.Fprintf(os.Stderr, "bundle creation failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("SCAP-NG bundle created: %s entries=%d schema=%s\n", *output, len(manifest.Entries), manifest.SchemaVersion)
}
