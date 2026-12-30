package convert

import "strings"

// sourceVariableDatatypeOverrides contains only reviewed source-identity
// corrections carried forward from the standalone converter's qualification
// policy. A source file revision must receive a new SHA-pinned entry; this is
// deliberately not a generic lexical string-to-boolean cast.
func sourceVariableDatatypeOverrides(sourcePath, sourceSHA256 string) map[string]string {
	const wuaSHA = "e593f5c5c2b4ec09390ec8c8c2a907084714f79707a71b15e9880f532da2f26b"
	if sourceSHA256 != wuaSHA || !strings.HasSuffix(strings.ReplaceAll(sourcePath, "\\", "/"), "/windows/win-def_wuaupdatesearcher_test.xml") {
		return nil
	}
	return map[string]string{
		"oval:navy.navwar.niwcatlantic.scc.windows.update:var:4": "boolean",
	}
}
