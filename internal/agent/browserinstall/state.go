package browserinstall

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// The update URL an install was given is kept in the agent's data directory,
// so that a later install with none -- an MSI upgrade, a re-run of the
// one-line installer without the flag -- keeps the policy pointing where it
// did rather than dropping it.

const stateFile = "browser-extension.json"

type state struct {
	UpdateURL string `json:"update_url"`
}

// SavedUpdateURL is the update URL the last install recorded in dataDir.
func SavedUpdateURL(dataDir string) string {
	raw, err := os.ReadFile(filepath.Join(dataDir, stateFile))
	if err != nil {
		return ""
	}
	var s state
	if json.Unmarshal(raw, &s) != nil || ValidateUpdateURL(s.UpdateURL) != nil {
		return ""
	}
	return s.UpdateURL
}

// SaveUpdateURL records u in dataDir; an empty u removes the record.
func SaveUpdateURL(dataDir, u string) error {
	p := filepath.Join(dataDir, stateFile)
	if u == "" {
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	raw, _ := json.Marshal(state{UpdateURL: u})
	return os.WriteFile(p, append(raw, '\n'), 0o600)
}
