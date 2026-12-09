//go:build darwin

package screenwatch

import (
	"context"
	"database/sql"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite" // the TCC database

	"github.com/dataspace-security/dssone/internal/agent/appsample"
)

// New is the macOS platform: each person's screencapture location, the
// running processes, and the system TCC database.
func New() Platform { return macPlatform{} }

type macPlatform struct{}

func (macPlatform) Folders() []Folder {
	entries, err := os.ReadDir("/Users")
	if err != nil {
		return nil
	}
	var out []Folder
	for _, e := range entries {
		if !e.IsDir() || e.Name() == "Shared" || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		home := filepath.Join("/Users", e.Name())
		out = append(out, Folder{Path: filepath.Join(home, "Desktop"), User: e.Name()})
		if loc := captureLocation(home); loc != "" && loc != filepath.Join(home, "Desktop") {
			out = append(out, Folder{Path: loc, User: e.Name(), AnyImage: true})
		}
	}
	return out
}

// captureLocation is where screencapture saves for this person, when they
// changed it from the Desktop.
func captureLocation(home string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	plist := filepath.Join(home, "Library", "Preferences", "com.apple.screencapture")
	out, err := exec.CommandContext(ctx, "/usr/bin/defaults", "read", plist, "location").Output() // #nosec G204 -- fixed program; the path is a home folder
	if err != nil {
		return ""
	}
	loc := strings.TrimSpace(string(out))
	if strings.HasPrefix(loc, "~/") {
		loc = filepath.Join(home, loc[2:])
	}
	if !filepath.IsAbs(loc) {
		return ""
	}
	return loc
}

func (macPlatform) Processes() ([]Proc, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/bin/ps", "-axww", "-o", "pid=,user=,comm=").Output()
	if err != nil {
		return nil, err
	}
	var procs []Proc
	for _, p := range appsample.ParsePS(out) {
		procs = append(procs, Proc{PID: p.PID, Exe: p.Exe, User: p.User})
	}
	return procs, nil
}

const tccDB = "/Library/Application Support/com.apple.TCC/TCC.db"

// ScreenRecordingHolders reads which apps the person allowed to record the
// screen (System Settings > Privacy & Security > Screen Recording).
func (macPlatform) ScreenRecordingHolders() ([]string, error) {
	db, err := sql.Open("sqlite", "file:"+tccDB+"?mode=ro&_pragma=query_only(1)")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	return QueryHolders(db)
}
