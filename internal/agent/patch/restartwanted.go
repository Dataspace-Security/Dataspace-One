package agent

import (
	"errors"
	"os"
	"path/filepath"
	"time"
)

// restartWantedFile is the marker file under the agent data directory.
const restartWantedFile = "patch/restart-wanted"

// markRestartWanted records that this boot needs a servicing restart. Without
// a known boot time nothing is recorded.
func (m *Manager) markRestartWanted() {
	boot, ok := m.bootTime()
	if !ok {
		return
	}
	p := filepath.Join(m.opt.DataDir, restartWantedFile)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		m.log.Warn("could not create restart-wanted dir", "err", err)
		return
	}
	if err := os.WriteFile(p, []byte(boot.UTC().Format(time.RFC3339)), 0o600); err != nil {
		m.log.Warn("could not record the restart wusa asked for", "err", err)
	}
}

// restartWanted reports whether a servicing restart recorded by markRestartWanted
// is still outstanding (same boot). The file is removed once the machine reboots.
func (m *Manager) restartWanted() bool {
	p := filepath.Join(m.opt.DataDir, restartWantedFile)
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return false
	}
	boot, ok := m.bootTime()
	if err == nil && !ok {
		// Boot time could not be read: keep the record rather than forget it.
		return true
	}
	at, perr := time.Parse(time.RFC3339, string(b))
	if err == nil && perr == nil && sameBoot(at, boot) {
		return true
	}
	os.Remove(p) // rebooted since
	return false
}

// sameBoot: two readings of the boot time are the same boot (the value is
// derived from uptime and drifts by a few seconds).
func sameBoot(a, b time.Time) bool {
	d := a.Sub(b)
	return d < time.Minute && d > -time.Minute
}
