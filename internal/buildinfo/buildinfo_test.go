package buildinfo

import (
	"runtime"
	"testing"
)

func TestSnapshotPreservesEmbeddedBuildFields(t *testing.T) {
	old := struct{ commit, state, digest, timestamp, id string }{Commit, WorktreeState, WorktreeStateSHA256, BuildTimestampUTC, BuildID}
	t.Cleanup(func() {
		Commit, WorktreeState, WorktreeStateSHA256, BuildTimestampUTC, BuildID = old.commit, old.state, old.digest, old.timestamp, old.id
	})
	Commit = "0123456789abcdef"
	WorktreeState = "clean"
	WorktreeStateSHA256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	BuildTimestampUTC = "2027-01-01T00:00:00Z"
	BuildID = "build-1"

	got := Snapshot()
	if got.SourceCommit != Commit || got.WorktreeState != WorktreeState ||
		got.WorktreeStateSHA256 != WorktreeStateSHA256 || got.BuildTimestampUTC != BuildTimestampUTC ||
		got.BuildID != BuildID || got.GoVersion != runtime.Version() {
		t.Fatalf("Snapshot() = %#v, does not preserve embedded fields", got)
	}
}
