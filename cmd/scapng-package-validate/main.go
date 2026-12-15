// scapng-package-validate performs the local, fail-closed 0.4.1 package
// preflight. RI installation remains the authoritative downstream admission.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/vanderpol/scap-ng-tools/internal/bundle"
)

func main() {
	packagePath := flag.String("package", "", ".scapng archive or extracted RI package directory")
	flag.Parse()
	if *packagePath == "" {
		fmt.Fprintln(os.Stderr, "--package is required")
		os.Exit(2)
	}
	var err error
	if strings.HasSuffix(strings.ToLower(*packagePath), ".scapng") {
		err = bundle.ValidateArchive(*packagePath)
	} else {
		err = bundle.ValidateDirectory(*packagePath)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "package validation failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("package validation passed: %s\n", *packagePath)
}
