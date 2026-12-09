package config

import (
	"os"
	"path/filepath"
	"testing"
)

// An agent from before the DSSONE folder keeps its state until the move,
// then it is in the new folder, once; a folder already there is never
// overwritten.
func TestTheLegacyFolderMovesToDSSONEOnce(t *testing.T) {
	base := t.TempDir()
	legacy := filepath.Join(base, "Dataspace", "DLP")
	dir := filepath.Join(base, "DSSONE")
	os.MkdirAll(legacy, 0o700)
	os.WriteFile(filepath.Join(legacy, "identity.json"), []byte("{}"), 0o600)

	if got := current(dir, legacy); got != legacy {
		t.Fatalf("before the move: %s", got)
	}
	if !moveDir(legacy, dir) {
		t.Fatal("not moved")
	}
	if _, err := os.Stat(filepath.Join(dir, "identity.json")); err != nil {
		t.Fatal("the identity did not move with the folder")
	}
	if got := current(dir, legacy); got != dir {
		t.Fatalf("after the move: %s", got)
	}
	// A legacy folder that reappears is not moved over the new one.
	os.MkdirAll(legacy, 0o700)
	if moveDir(legacy, dir) {
		t.Fatal("moved over an existing DSSONE folder")
	}
	if got := current(filepath.Join(base, "none"), filepath.Join(base, "none-legacy")); got != filepath.Join(base, "none") {
		t.Fatalf("a fresh machine: %s", got)
	}
}

func TestALegacyDataDirArgumentPointsAtTheNewFolder(t *testing.T) {
	if got := CanonicalDataDir(LegacySystemDataDir()); got != SystemDataDir() {
		t.Fatalf("%s -> %s", LegacySystemDataDir(), got)
	}
	if got := CanonicalDataDir("/srv/agent"); got != "/srv/agent" {
		t.Fatalf("an unrelated folder changed: %s", got)
	}
}
