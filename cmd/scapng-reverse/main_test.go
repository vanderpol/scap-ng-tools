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
