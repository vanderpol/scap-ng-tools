package profile

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
)

type FilePin struct {
	Bytes  int    `json:"bytes"`
	SHA256 string `json:"sha256"`
}

type Pin struct {
	CanonicalSHA    string             `json:"canonical_sha"`
	SchemaVersion   string             `json:"schema_version"`
	SchemaFamilySHA string             `json:"schema_family_sha256"`
	SingleVersion   bool               `json:"single_version"`
	OVALCommit      string             `json:"oval_commit"`
	Files           map[string]FilePin `json:"files"`
	// DatatypeCompatibility is a pinned profile contract for compatibility
	// rules not yet embedded in the canonical mapping JSON. It is declarative;
	// the converter never infers a cast from a capability or source token.
	DatatypeCompatibility map[string][]DatatypeCompatibility `json:"datatype_compatibility,omitempty"`
}

type Identity struct {
	SchemaVersion              string `json:"schema_version"`
	CanonicalCommit            string `json:"canonical_commit"`
	SchemaFamilySHA            string `json:"schema_family_sha256"`
	CompatibilityProfileSHA256 string `json:"compatibility_profile_sha256"`
	FilesChecked               int    `json:"files_checked"`
	SchemaRoot                 string `json:"schema_root"`
}

type Loaded struct {
	Identity Identity
	Pin      Pin
	Root     string
	Mappings map[string]Mapping
}

func Load(schemaRoot, pinPath string) (Loaded, error) {
	raw, err := os.ReadFile(pinPath)
	if err != nil {
		return Loaded{}, fmt.Errorf("read profile pin: %w", err)
	}
	var pin Pin
	if err := json.Unmarshal(raw, &pin); err != nil {
		return Loaded{}, fmt.Errorf("parse profile pin: %w", err)
	}
	if pin.SchemaVersion != "0.4.1" || !pin.SingleVersion {
		return Loaded{}, fmt.Errorf("refusing non-single 0.4.1 profile: version=%q single_version=%v", pin.SchemaVersion, pin.SingleVersion)
	}
	if pin.CanonicalSHA == "" || pin.SchemaFamilySHA == "" || len(pin.Files) == 0 {
		return Loaded{}, errors.New("profile pin is incomplete")
	}
	root, err := filepath.Abs(schemaRoot)
	if err != nil {
		return Loaded{}, err
	}
	if st, err := os.Stat(root); err != nil || !st.IsDir() {
		return Loaded{}, fmt.Errorf("schema root is not a directory: %s", root)
	}
	keys := make([]string, 0, len(pin.Files))
	for name := range pin.Files {
		keys = append(keys, name)
	}
	sort.Strings(keys)
	family := sha256.New()
	for _, name := range keys {
		expected := pin.Files[name]
		path := filepath.Join(root, filepath.FromSlash(name))
		data, err := os.ReadFile(path)
		if err != nil {
			return Loaded{}, fmt.Errorf("profile file %s: %w", name, err)
		}
		if len(data) != expected.Bytes {
			return Loaded{}, fmt.Errorf("profile file %s byte length mismatch: got %d want %d", name, len(data), expected.Bytes)
		}
		sum := sha256.Sum256(data)
		got := hex.EncodeToString(sum[:])
		if got != expected.SHA256 {
			return Loaded{}, fmt.Errorf("profile file %s SHA-256 mismatch: got %s want %s", name, got, expected.SHA256)
		}
		family.Write([]byte(filepath.ToSlash(name)))
		family.Write([]byte{0})
		family.Write(data)
	}
	gotFamily := hex.EncodeToString(family.Sum(nil))
	if gotFamily != pin.SchemaFamilySHA {
		return Loaded{}, fmt.Errorf("profile family SHA-256 mismatch: got %s want %s", gotFamily, pin.SchemaFamilySHA)
	}
	commit := gitCommit(root)
	if commit == "" {
		return Loaded{}, fmt.Errorf("schema root is not an exact Git checkout; expected commit %s", pin.CanonicalSHA)
	}
	if commit != pin.CanonicalSHA {
		return Loaded{}, fmt.Errorf("schema commit mismatch: got %s want %s", commit, pin.CanonicalSHA)
	}
	mappings := make(map[string]Mapping)
	for name := range pin.Files {
		if filepath.Dir(name) != "capability-mappings/supported" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
		if err != nil {
			return Loaded{}, fmt.Errorf("read capability mapping %s: %w", name, err)
		}
		var mapping Mapping
		if err := json.Unmarshal(data, &mapping); err != nil {
			return Loaded{}, fmt.Errorf("parse capability mapping %s: %w", name, err)
		}
		if mapping.Capability == "" {
			return Loaded{}, fmt.Errorf("capability mapping %s has no capability", name)
		}
		mappings[mapping.Capability] = mapping
	}
	// A canonical mapping-local contract wins. A profile overlay is accepted
	// only for mappings that do not yet carry the same machine-readable
	// contract; this makes the migration explicit and prevents silent drift.
	for capability, rules := range pin.DatatypeCompatibility {
		mapping, ok := mappings[capability]
		if !ok {
			return Loaded{}, fmt.Errorf("datatype compatibility profile names unknown capability %q", capability)
		}
		if len(mapping.Native.DatatypeCompatibility) > 0 {
			if !equalDatatypeCompatibility(mapping.Native.DatatypeCompatibility, rules) {
				return Loaded{}, fmt.Errorf("datatype compatibility profile conflicts with canonical mapping for %q", capability)
			}
			continue
		}
		mapping.Native.DatatypeCompatibility = append([]DatatypeCompatibility(nil), rules...)
		mappings[capability] = mapping
	}
	for capability, mapping := range mappings {
		if err := mapping.ValidateDatatypeCompatibility(); err != nil {
			return Loaded{}, fmt.Errorf("invalid datatype compatibility for %q: %w", capability, err)
		}
	}
	compatibilityDigest, err := compatibilityProfileDigest(pin.DatatypeCompatibility, mappings)
	if err != nil {
		return Loaded{}, fmt.Errorf("hash effective datatype compatibility profile: %w", err)
	}
	return Loaded{Pin: pin, Root: root, Mappings: mappings, Identity: Identity{
		SchemaVersion: pin.SchemaVersion, CanonicalCommit: pin.CanonicalSHA,
		SchemaFamilySHA: pin.SchemaFamilySHA, CompatibilityProfileSHA256: compatibilityDigest,
		FilesChecked: len(pin.Files), SchemaRoot: root,
	}}, nil
}

func compatibilityProfileDigest(pinned map[string][]DatatypeCompatibility, effective map[string]Mapping) (string, error) {
	// Hash the effective capability-sorted contract, including mapping-local
	// rules. This remains stable across JSON object insertion order and makes
	// profile overlays auditable without changing the frozen canonical schema.
	byCapability := make(map[string][]DatatypeCompatibility, len(effective))
	for capability, mapping := range effective {
		if len(mapping.Native.DatatypeCompatibility) == 0 {
			continue
		}
		byCapability[capability] = mapping.Native.DatatypeCompatibility
	}
	data, err := json.Marshal(struct {
		Pinned    map[string][]DatatypeCompatibility `json:"pinned"`
		Effective map[string][]DatatypeCompatibility `json:"effective"`
	}{Pinned: pinned, Effective: byCapability})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

func equalDatatypeCompatibility(a, b []DatatypeCompatibility) bool {
	aa, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	return string(aa) == string(bb)
}

func gitCommit(schemaRoot string) string {
	candidates := []string{schemaRoot, filepath.Dir(schemaRoot)}
	for _, dir := range candidates {
		cmd := exec.Command("git", "-C", dir, "rev-parse", "HEAD")
		out, err := cmd.Output()
		if err == nil {
			return string(trimSpace(out))
		}
	}
	return ""
}

func trimSpace(b []byte) []byte {
	start, end := 0, len(b)
	for start < end && (b[start] == ' ' || b[start] == '\n' || b[start] == '\r' || b[start] == '\t') {
		start++
	}
	for end > start && (b[end-1] == ' ' || b[end-1] == '\n' || b[end-1] == '\r' || b[end-1] == '\t') {
		end--
	}
	return b[start:end]
}
