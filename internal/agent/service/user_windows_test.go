//go:build windows

package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The Run entry starts the windowed build when it sits beside the agent, so no
// console window opens at every sign-in, and falls back to the agent itself.
// Quoted, because the per-user folder is under a profile path that may contain
// spaces, and an unquoted one would run a different program.
func TestTheRunEntryPrefersTheWindowedAgent(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "Dataspace One")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "dssone-agent.exe")
	if err := os.WriteFile(exe, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	d := Definition{Executable: exe, DataDir: filepath.Join(dir, "state"), User: true}

	entry, err := d.RunEntry()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(entry, `"`+exe+`" run -data-dir "`) {
		t.Errorf("without the windowed build: %s", entry)
	}

	w := filepath.Join(dir, WindowlessName)
	if err := os.WriteFile(w, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	entry, err = d.RunEntry()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(entry, `"`+w+`" run -data-dir "`) {
		t.Errorf("with the windowed build beside it: %s", entry)
	}
}
