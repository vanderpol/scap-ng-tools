// scapng-sign creates a detached signature envelope for an existing bundle.
// It supports software keys and PKCS#11 smart-card keys; it never rewrites
// the bundle or stores a PIN in the envelope.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/vanderpol/scap-ng-tools/internal/signing"
)

func main() {
	bundle := flag.String("bundle", "", "SCAP-NG bundle to sign")
	output := flag.String("output", "", "detached signature JSON")
	key := flag.String("key", "", "PEM software private key")
	cert := flag.String("cert", "", "PEM signing certificate chain")
	module := flag.String("pkcs11-module", "", "PKCS#11 module path")
	slot := flag.Uint("pkcs11-slot", 0, "PKCS#11 slot ID; zero selects the first token slot")
	label := flag.String("pkcs11-key-label", "", "PKCS#11 private-key label")
	pinEnv := flag.String("pkcs11-pin-env", "SCAPNG_PKCS11_PIN", "environment variable containing the PKCS#11 PIN")
	flag.Parse()
	if *bundle == "" || *output == "" || *cert == "" {
		flag.Usage()
		fmt.Fprintln(os.Stderr, "--bundle, --output, and --cert are required")
		os.Exit(2)
	}
	if *module != "" {
		pin := os.Getenv(*pinEnv)
		if pin == "" {
			fmt.Fprintf(os.Stderr, "PKCS#11 PIN environment variable %s is empty\n", *pinEnv)
			os.Exit(1)
		}
		signer, chain, closeFn, err := signing.LoadPKCS11Signer(signing.PKCS11Config{Module: *module, Slot: uint(*slot), KeyLabel: *label, PIN: pin, CertPath: *cert})
		if err != nil {
			fmt.Fprintf(os.Stderr, "PKCS#11 signer failed: %v\n", err)
			os.Exit(1)
		}
		env, signErr := signing.Sign(*bundle, signer, chain, "pkcs11")
		_ = closeFn()
		if signErr != nil {
			fmt.Fprintf(os.Stderr, "signing failed: %v\n", signErr)
			os.Exit(1)
		}
		write(*output, env)
		return
	}
	if *key == "" {
		fmt.Fprintln(os.Stderr, "supply --key for a software signer or --pkcs11-module for a smart card")
		os.Exit(2)
	}
	signer, chain, err := signing.LoadSoftSigner(*key, *cert)
	if err != nil {
		fmt.Fprintf(os.Stderr, "software signer failed: %v\n", err)
		os.Exit(1)
	}
	env, err := signing.Sign(*bundle, signer, chain, "soft-cert")
	if err != nil {
		fmt.Fprintf(os.Stderr, "signing failed: %v\n", err)
		os.Exit(1)
	}
	write(*output, env)
}

func write(path string, env signing.Envelope) {
	data, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "encode signature: %v\n", err)
		os.Exit(1)
	}
	data = append(data, '\n')
	if err := os.WriteFile(path, data, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write signature: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("detached signature written: %s backend=%s\n", path, env.Backend)
}
