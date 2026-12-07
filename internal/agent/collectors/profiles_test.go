//go:build !windows

package collectors

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// TestProfileListingSkipsWhatIsNobodysWork: DLP-1. The enumeration a root
// daemon uses returns real users' homes and their work folders, never the
// shared folder, dot-directories or a symlink to somewhere else.
func TestProfileListingSkipsWhatIsNobodysWork(t *testing.T) {
	base := t.TempDir()
	for _, d := range []string{"alice/Documents", "alice/Downloads", "bob/Desktop", "Shared/Documents", ".hidden", "lost+found"} {
		if err := os.MkdirAll(filepath.Join(base, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(base, "alice"), filepath.Join(base, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	homes := listHomes(base, skipHomeName)
	want := []string{filepath.Join(base, "alice"), filepath.Join(base, "bob")}
	if !reflect.DeepEqual(homes, want) {
		t.Fatalf("homes = %v, want %v", homes, want)
	}

	folders := workFolders(homes)
	wantFolders := []string{
		filepath.Join(base, "alice", "Documents"),
		filepath.Join(base, "alice", "Downloads"),
		filepath.Join(base, "bob", "Desktop"),
	}
	if !reflect.DeepEqual(folders, wantFolders) {
		t.Fatalf("work folders = %v, want %v", folders, wantFolders)
	}
}

// TestRootsHomeIsNeverADefault: DLP-1. root's own home is the service
// account's, so it is never what a daemon watches by default.
func TestRootsHomeIsNeverADefault(t *testing.T) {
	for _, h := range []string{"/root", "/var/root", "/root/"} {
		if !isServiceHome(h) {
			t.Errorf("isServiceHome(%q) = false", h)
		}
	}
	if isServiceHome("/home/alice") {
		t.Error("a user's home was treated as the service account's")
	}
	if got := dedupePaths([]string{"/a", "/a/", "", "/b"}); !reflect.DeepEqual(got, []string{"/a", "/b"}) {
		t.Errorf("dedupePaths = %v", got)
	}
}
