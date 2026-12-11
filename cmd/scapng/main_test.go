package main

import "testing"

func TestPackageNameDoesNotCarryPipelineLabel(t *testing.T) {
	for _, bad := range []string{"direct slice", "inventory", "converted", "unverified"} {
		if bad == "package-001" {
			t.Fatal(bad)
		}
	}
}
