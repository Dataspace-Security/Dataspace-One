package acquire

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/acqstatus"
	"github.com/dataspace-security/dssone/internal/patch/manifest"
)

func TestRunAutoDryRunCleanupAndStatusReport(t *testing.T) {
	tmp := t.TempDir()
	work := filepath.Join(tmp, "work")
	drop := filepath.Join(tmp, "drop")
	statePath := filepath.Join(tmp, "state.json")
	lockPath := filepath.Join(tmp, "auto.lock")
	keyPath := filepath.Join(tmp, "acq.key")
	_ = os.MkdirAll(work, 0o750)

	// Create one old (>14d) file and one recent file in work dir.
	oldFile := filepath.Join(work, "stale.tmp")
	freshFile := filepath.Join(work, "fresh.tmp")
	_ = os.WriteFile(oldFile, []byte("old"), 0o600)
	_ = os.WriteFile(freshFile, []byte("fresh"), 0o600)
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	_ = os.Chtimes(oldFile, now.Add(-20*24*time.Hour), now.Add(-20*24*time.Hour))

	pub, priv, err := manifest.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, manifest.EncodePrivate(priv), 0o600); err != nil {
		t.Fatal(err)
	}

	// Pre-seed state with KB5000001-x64 already sent.
	_ = saveAutoState(statePath, AutoState{
		SentPackages: map[string]string{"KB5000001-x64": "KB5000001-x64"},
	})

	// Dry-run does not clean work dir or write drop report.
	dryRep, err := RunAuto(context.Background(), AutoConfig{
		Source:    "lab-acq",
		WorkDir:   work,
		DropDir:   drop,
		StateFile: statePath,
		LockFile:  lockPath,
		DryRun:    true,
		Windows: []AutoWindowsTarget{
			{Product: "Windows 11 Version 24H2", Arch: "x64", KB: "KB5000001"},
			{Product: "Windows 11 Version 24H2", Arch: "x64", KB: "KB5000002"},
		},
		Apps: []AutoAppTarget{{WingetID: "Git.Git", Version: "2.47.0"}},
		Now:  func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("dry-run failed: %v", err)
	}
	if dryRep.Skipped != 1 || len(dryRep.New) != 2 || dryRep.Sent {
		t.Fatalf("unexpected dry-run report: %+v", dryRep)
	}
	if _, err := os.Stat(oldFile); err != nil {
		t.Fatalf("dry-run should not clean stale files: %v", err)
	}

	// Non-dry run with Apps only cleans stale file and writes signed status report.
	rep, err := RunAuto(context.Background(), AutoConfig{
		Source:         "lab-acq",
		WorkDir:        work,
		DropDir:        drop,
		StateFile:      statePath,
		LockFile:       lockPath,
		SigningKeyPath: keyPath,
		Apps:           []AutoAppTarget{{WingetID: "Git.Git", Version: "2.47.0"}},
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("RunAuto failed: %v", err)
	}
	if !rep.Sent || rep.Outcome != "ok" {
		t.Fatalf("unexpected report: %+v", rep)
	}
	if _, err := os.Stat(oldFile); !os.IsNotExist(err) {
		t.Fatalf("expected stale file to be cleaned after 14d")
	}
	if _, err := os.Stat(freshFile); err != nil {
		t.Fatalf("expected fresh file to remain: %v", err)
	}

	entries, _ := os.ReadDir(drop)
	if len(entries) != 1 || !strings.HasSuffix(entries[0].Name(), acqstatus.FileSuffix) {
		t.Fatalf("expected one status report in drop dir, got %v", entries)
	}
	raw, _ := os.ReadFile(filepath.Join(drop, entries[0].Name()))
	var signed acqstatus.Signed
	if err := json.Unmarshal(raw, &signed); err != nil {
		t.Fatal(err)
	}
	if _, err := acqstatus.Verify(signed, map[string]ed25519.PublicKey{manifest.KeyID(pub): pub}); err != nil {
		t.Fatalf("status report verification failed: %v", err)
	}
}
