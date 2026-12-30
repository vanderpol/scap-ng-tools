#!/usr/bin/env bash
# Build the Go OVAL converter with explicit source/worktree provenance.
# Qualification must use this wrapper (or an equivalent reviewed builder), not
# an unadorned `go build` whose executable cannot identify its source state.
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
output=${1:-}
receipt=${2:-}
if [[ -z "$output" || -z "$receipt" ]]; then
  echo "usage: $0 OUTPUT-BINARY BUILD-RECEIPT.json" >&2
  exit 2
fi
mkdir -p "$(dirname "$output")" "$(dirname "$receipt")"

commit=$(git -C "$repo" rev-parse HEAD)
status=$(git -C "$repo" status --porcelain=v1 --untracked-files=all)
if [[ -n "$status" ]]; then state=dirty; else state=clean; fi
state_sha=$(python3 - "$repo" <<'PY'
import hashlib
import subprocess
import sys
from pathlib import Path

repo = Path(sys.argv[1])
h = hashlib.sha256()
diff = subprocess.check_output(["git", "-C", str(repo), "diff", "--binary", "HEAD"])
h.update(b"tracked-diff\0")
h.update(diff)
paths = subprocess.check_output(
    ["git", "-C", str(repo), "ls-files", "--others", "--exclude-standard", "-z"]
).split(b"\0")
for raw in sorted(p for p in paths if p):
    rel = raw.decode()
    path = repo / rel
    h.update(b"untracked\0" + raw + b"\0")
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise SystemExit(f"cannot hash untracked source {path}: {exc}")
    h.update(hashlib.sha256(data).digest())
print(h.hexdigest())
PY
)
timestamp=$(date -u +%Y-%m-%dT%H:%M:%SZ)
go_version=$(go version)
build_id="${commit:0:12}-${state_sha:0:12}-$(date -u +%Y%m%dT%H%M%SZ)"
module=github.com/vanderpol/scap-ng-tools/internal/buildinfo
ldflags="-X ${module}.Commit=${commit} -X ${module}.WorktreeState=${state} -X ${module}.WorktreeStateSHA256=${state_sha} -X ${module}.BuildTimestampUTC=${timestamp} -X ${module}.BuildID=${build_id}"

goflags=(-trimpath -ldflags "$ldflags")
(cd "$repo" && GOFLAGS="${GOFLAGS:-}" go build "${goflags[@]}" -o "$output" ./cmd/scapng-oval-self-assertion)
binary_sha=$(sha256sum "$output" | awk '{print $1}')
python3 - "$receipt" "$repo" "$output" "$commit" "$state" "$state_sha" "$timestamp" "$build_id" "$go_version" "$binary_sha" <<'PY'
import json
import sys
from pathlib import Path
out, repo, binary, commit, state, state_sha, timestamp, build_id, go_version, binary_sha = sys.argv[1:]
receipt = {
    "format": "scap-ng-tools/go-build-receipt/1",
    "tool": "scapng-oval-self-assertion",
    "source_repository": repo,
    "source_commit": commit,
    "worktree_state": state,
    "worktree_state_sha256": state_sha,
    "build_timestamp_utc": timestamp,
    "build_id": build_id,
    "go_version": go_version,
    "binary": {"path": binary, "sha256": binary_sha},
    "ldflags_provenance_embedded": True,
}
Path(out).write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
printf 'built %s (%s)\n' "$output" "$binary_sha"
