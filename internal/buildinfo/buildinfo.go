// Package buildinfo carries provenance embedded into qualification binaries.
//
// Release/qualification builds must set all linker-injected fields.  The
// defaults deliberately remain explicit "unknown" values so an ad-hoc
// go-build cannot be mistaken for a provenance-complete qualification tool.
package buildinfo

import "runtime"

var (
	// Commit is the exact source repository commit used for compilation.
	Commit = "unknown"
	// WorktreeState is clean or dirty as observed by the authoritative build.
	WorktreeState = "unknown"
	// WorktreeStateSHA256 identifies the tracked diff and untracked source
	// material observed by the authoritative build.
	WorktreeStateSHA256 = "unknown"
	// BuildTimestampUTC is the build timestamp supplied by the build wrapper.
	BuildTimestampUTC = "unknown"
	// BuildID is a unique build/invocation identity supplied by the build
	// wrapper, not inferred from a result directory.
	BuildID = "unknown"
)

type Provenance struct {
	SourceCommit        string `json:"source_commit"`
	WorktreeState       string `json:"worktree_state"`
	WorktreeStateSHA256 string `json:"worktree_state_sha256"`
	BuildTimestampUTC   string `json:"build_timestamp_utc"`
	BuildID             string `json:"build_id"`
	GoVersion           string `json:"go_version"`
}

func Snapshot() Provenance {
	return Provenance{
		SourceCommit:        Commit,
		WorktreeState:       WorktreeState,
		WorktreeStateSHA256: WorktreeStateSHA256,
		BuildTimestampUTC:   BuildTimestampUTC,
		BuildID:             BuildID,
		GoVersion:           runtime.Version(),
	}
}
