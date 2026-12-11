package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestValidateXCCDFRecordsExternalValidatorFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell validator fixture is POSIX-specific")
	}
	dir := t.TempDir()
	validator := filepath.Join(dir, "validator.sh")
	if err := os.WriteFile(validator, []byte("#!/bin/sh\necho synthetic-invalid >&2\nexit 17\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	result := validateXCCDF(filepath.Join(dir, "benchmark.xml"), validator)
	if result.Status != "invalid" || result.ExitCode != 17 || result.Diagnostics != "synthetic-invalid" {
		t.Fatalf("validation=%#v", result)
	}
}

func TestValidateXCCDFRecordsSuccessfulExternalValidator(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX validator fixture is not available")
	}
	result := validateXCCDF("unused.xml", "/bin/true")
	if result.Status != "valid" {
		t.Fatalf("validation=%#v", result)
	}
}

func TestEquivalenceStatusSeparatesValidationAndLoss(t *testing.T) {
	valid := &xccdfValidation{Status: "valid"}
	if got := equivalenceStatus(valid, []issue{{Kind: "oval_semantics_not_reconstructed", Disposition: "unsupported"}}); got != "expected-noninvertible" {
		t.Fatalf("expected noninvertible status=%q", got)
	}
	if got := equivalenceStatus(valid, []issue{{Kind: "source_rules_not_emitted", Disposition: "held"}}); got != "unsupported" {
		t.Fatalf("unsupported status=%q", got)
	}
	if got := equivalenceStatus(&xccdfValidation{Status: "invalid"}, nil); got != "invalid" {
		t.Fatalf("invalid status=%q", got)
	}
}

func TestSourceNodeHelpersReadCompatibilityAST(t *testing.T) {
	node := map[string]any{
		"attributes": []any{map[string]any{"name": "idref", "value": "rule-1"}},
		"children":   []any{map[string]any{"name": "description"}},
	}
	if got := sourceNodeAttribute(node, "idref"); got != "rule-1" {
		t.Fatalf("idref=%q", got)
	}
	children := sourceNodeChildren(node)
	if len(children) != 1 || children[0]["name"] != "description" {
		t.Fatalf("children=%#v", children)
	}
}
