package printgate

import (
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Ledger counts each person's printed pages today on this device, for a
// daily quota (policy.PrintSel.MinPagesToday). It is kept in the agent's
// data folder so a restart does not reset the day. "Today" is the device's
// local calendar day. It counts what this device released: a quota is per
// device, not across a person's devices.
type Ledger struct {
	path string
	mu   sync.Mutex
	Day  string         `json:"day"`
	Used map[string]int `json:"used"`
}

// OpenLedger reads the ledger at path, or starts an empty one.
func OpenLedger(path string) *Ledger {
	l := &Ledger{path: path, Used: map[string]int{}}
	if b, err := os.ReadFile(path); err == nil { // #nosec G304 -- the agent's own data folder
		if err := json.Unmarshal(b, l); err != nil {
			slog.Warn("print ledger is corrupt; today's counts start again", "path", path, "err", err)
			l.Day, l.Used = "", map[string]int{}
		}
		if l.Used == nil {
			l.Used = map[string]int{}
		}
	}
	return l
}

func day(t time.Time) string { return t.Local().Format("2006-01-02") }

func (l *Ledger) roll(now time.Time) {
	if d := day(now); d != l.Day {
		l.Day, l.Used = d, map[string]int{}
	}
}

// Today is the person's pages so far today.
func (l *Ledger) Today(user string, now time.Time) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.roll(now)
	return l.Used[strings.ToLower(user)]
}

// Add counts a released job's pages.
func (l *Ledger) Add(user string, pages int, now time.Time) {
	if pages <= 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.roll(now)
	l.Used[strings.ToLower(user)] += pages
	if l.path == "" {
		return
	}
	b, err := json.Marshal(l)
	if err != nil {
		return
	}
	tmp := l.path + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, l.path)
	}
}

// readBounded reads at most max bytes of path.
func readBounded(path string, max int64) ([]byte, error) {
	f, err := os.Open(filepath.Clean(path)) // #nosec G304 -- a spool file the spooler named
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, max))
}
