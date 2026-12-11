package instancebackup

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
)

// Problem is why Load refused a state file. It serves a reader that reports the
// state instead of running on it, and so needs a cause it can name.
type Problem string

const (
	ProblemNone       Problem = ""
	ProblemUnreadable Problem = "unreadable"
	ProblemInvalid    Problem = "invalid"
	ProblemNewer      Problem = "newer"
)

// Inspect is Load for a reader that never writes: a refused file comes back as a
// Problem with an empty state. A missing file is an empty state, as in Load.
func Inspect(dir string) (State, Problem) {
	state, err := Load(dir)
	if err == nil {
		return state, ProblemNone
	}
	return state, diagnose(dir)
}

// diagnose reads only the format and the version. Load rejects unknown fields,
// so its error for a file from a newer release does not say that it is newer.
func diagnose(dir string) Problem {
	f, err := os.Open(filepath.Join(dir, stateName))
	if err != nil {
		return ProblemUnreadable
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, stateLimit+1))
	if err != nil {
		return ProblemUnreadable
	}
	var header struct {
		Format  string `json:"format"`
		Version int    `json:"version"`
	}
	if len(raw) > stateLimit || json.Unmarshal(raw, &header) != nil || header.Format != stateFormat {
		return ProblemInvalid
	}
	if header.Version > stateVersion {
		return ProblemNewer
	}
	return ProblemInvalid
}
