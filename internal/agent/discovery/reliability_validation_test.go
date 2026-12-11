package discovery

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReliabilityJournalStatesRequireReconciliation(t *testing.T) {
	states := []JournalHealth{
		JournalEventsLost,
		JournalOverflowDetected,
		JournalUnsupportedFS,
		JournalPermissionDenied,
		JournalReconcileRequired,
	}
	for _, st := range states {
		if !NeedsReconciliation(st) {
			t.Fatalf("state %q must trigger reconciliation", st)
		}
	}
}

func TestSecurityQuarantineRejectsSymlinkAndTamperedBlob(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real.txt")
	if err := os.WriteFile(target, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.txt")
	if err := os.Symlink(target, link); err != nil {
		t.Skip("symlinks unsupported on filesystem")
	}

	vault := &QuarantineVault{Root: filepath.Join(dir, "vault")}
	if _, err := vault.StageAndQuarantine(link, "v1", "test"); err == nil {
		t.Fatal("expected quarantine to refuse symlink")
	}

	rec, err := vault.StageAndQuarantine(target, "v1", "test")
	if err != nil {
		t.Fatalf("StageAndQuarantine failed: %v", err)
	}

	// Tamper with quarantined blob and verify Restore rejects it.
	if err := os.WriteFile(rec.VaultPath, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := vault.Restore(rec); err == nil {
		t.Fatal("expected Restore to reject tampered quarantine blob")
	}
}

func TestReliabilityQuarantineRestoreRefusesOverwrite(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "report.pdf")
	if err := os.WriteFile(src, []byte("original-content"), 0o600); err != nil {
		t.Fatal(err)
	}

	vault := &QuarantineVault{Root: filepath.Join(dir, "vault")}
	rec, err := vault.StageAndQuarantine(src, "v1", "test")
	if err != nil {
		t.Fatal(err)
	}

	// Recreate a file at OriginalPath before restore.
	if err := os.WriteFile(src, []byte("new-user-file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := vault.Restore(rec); err == nil {
		t.Fatal("expected Restore to refuse overwriting existing destination file")
	}
}
