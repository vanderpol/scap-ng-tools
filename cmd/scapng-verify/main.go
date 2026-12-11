// scapng-verify verifies a detached SCAP-NG bundle signature envelope.
package main

import (
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/vanderpol/scap-ng-tools/internal/signing"
)

func main() {
	bundle := flag.String("bundle", "", "SCAP-NG bundle")
	signature := flag.String("signature", "", "detached signature JSON")
	var trustRootPaths stringList
	flag.Var(&trustRootPaths, "trust-root", "trusted root PEM file; may be repeated (omitting this flag performs mathematical verification only)")
	flag.Parse()
	if *bundle == "" || *signature == "" {
		flag.Usage()
		fmt.Fprintln(os.Stderr, "--bundle and --signature are required")
		os.Exit(2)
	}
	data, err := os.ReadFile(*signature)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read signature: %v\n", err)
		os.Exit(1)
	}
	var env signing.Envelope
	if err := json.Unmarshal(data, &env); err != nil {
		fmt.Fprintf(os.Stderr, "parse signature: %v\n", err)
		os.Exit(1)
	}
	if len(trustRootPaths) == 0 {
		if err := signing.Verify(*bundle, env, nil); err != nil {
			fmt.Fprintf(os.Stderr, "signature verification failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("signature valid: bundle_sha256=%s backend=%s trust=not-checked\n", env.BundleSHA256, env.Backend)
		return
	}
	var roots []*x509.Certificate
	for _, path := range trustRootPaths {
		loaded, err := signing.LoadCertificates(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read trust root %s: %v\n", path, err)
			os.Exit(1)
		}
		roots = append(roots, loaded...)
	}
	if err := signing.VerifyTrusted(*bundle, env, roots); err != nil {
		fmt.Fprintf(os.Stderr, "trusted signature verification failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("signature valid: bundle_sha256=%s backend=%s trust=verified\n", env.BundleSHA256, env.Backend)
}

type stringList []string

func (s *stringList) String() string { return fmt.Sprint([]string(*s)) }
func (s *stringList) Set(value string) error {
	*s = append(*s, value)
	return nil
}
