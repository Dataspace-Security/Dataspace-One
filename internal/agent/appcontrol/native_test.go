package appcontrol

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A state file that cannot be written is reported, not swallowed.
func TestNativeSaveFailureIsLogged(t *testing.T) {
	notADir := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(notADir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	n := &NativeManager{Dir: notADir, Log: slog.New(slog.NewTextHandler(&buf, nil))}
	n.st.Kind = NativeAppLocker
	if err := n.saveErr(); err == nil {
		t.Fatal("saveErr reported success writing under a file")
	}
	n.save()
	if !strings.Contains(buf.String(), "could not save") {
		t.Fatalf("no warning logged: %q", buf.String())
	}
}

func TestNativeCorruptStateIsLoggedAndReset(t *testing.T) {
	dir := t.TempDir()
	var buf bytes.Buffer
	n := &NativeManager{Dir: dir, Log: slog.New(slog.NewTextHandler(&buf, nil))}
	if err := os.WriteFile(n.statePath(), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	n.load()
	if n.st.Kind != "" || !strings.Contains(buf.String(), "corrupt") || !strings.Contains(buf.String(), n.statePath()) {
		t.Fatalf("state %+v, log %q", n.st, buf.String())
	}
	n.st.Kind = NativeAppLocker
	n.save()
	m := &NativeManager{Dir: dir}
	m.load()
	if m.st.Kind != NativeAppLocker {
		t.Fatalf("saved state did not round-trip: %+v", m.st)
	}
}
