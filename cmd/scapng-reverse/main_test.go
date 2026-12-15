package main

import (
	"bytes"
	"encoding/xml"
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

func TestEmitRulePreservesVersionAndRelationships(t *testing.T) {
	var buf bytes.Buffer
	enc := xml.NewEncoder(&buf)
	rule := map[string]any{
		"id":            "xccdf.example.rule",
		"version":       "source-attribute",
		"version_value": "source-element",
		"titles":        []any{map[string]any{"value": "Example rule"}},
		"requires":      []any{"xccdf.example.required"},
		"conflicts":     []any{"xccdf.example.conflict"},
	}
	if err := emitRule(enc, rule); err != nil {
		t.Fatal(err)
	}
	if err := enc.Flush(); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Version  string `xml:"version"`
		Requires []struct {
			IDRef string `xml:"idref,attr"`
		} `xml:"requires"`
		Conflicts []struct {
			IDRef string `xml:"idref,attr"`
		} `xml:"conflicts"`
	}
	if err := xml.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("xml=%s err=%v", buf.Bytes(), err)
	}
	if got.Version != "source-element" || len(got.Requires) != 1 || got.Requires[0].IDRef != "xccdf.example.required" || len(got.Conflicts) != 1 || got.Conflicts[0].IDRef != "xccdf.example.conflict" {
		t.Fatalf("decoded=%#v xml=%s", got, buf.Bytes())
	}
}

func TestMissingSourceComponentPathsSortsUnavailableReferences(t *testing.T) {
	got := missingSourceComponentPaths([]any{
		map[string]any{"path": "z.xml", "present": false},
		map[string]any{"path": "a.xml", "present": false},
		map[string]any{"path": "ok.xml", "present": true},
	})
	if len(got) != 2 || got[0] != "a.xml" || got[1] != "z.xml" {
		t.Fatalf("missing=%#v", got)
	}
}
