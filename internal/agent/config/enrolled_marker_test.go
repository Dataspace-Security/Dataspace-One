package config

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// The marker is plain presence beside the data directory, and EnrolledIn only
// consults it when the directory cannot be read: a readable directory with no
// identity is not enrolled, whatever a stray marker says.
func TestEnrolledMarker(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "dssone")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if got := EnrolledMarkerPath(dir); got != dir+".enrolled" {
		t.Fatalf("marker path %q", got)
	}
	if err := os.WriteFile(EnrolledMarkerPath(dir), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if EnrolledIn(dir) {
		t.Fatal("a readable directory with no identity must not count as enrolled")
	}
	if err := os.WriteFile(IdentityPath(dir), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !EnrolledIn(dir) {
		t.Fatal("identity present: enrolled")
	}
	ClearEnrolled(dir)
	if _, err := os.Stat(EnrolledMarkerPath(dir)); !os.IsNotExist(err) {
		t.Fatalf("ClearEnrolled left the marker: %v", err)
	}
}

// As a non-root user, root's 0700 directory hides the identity; the marker
// decides. Skipped as root, who can read the directory anyway.
func TestEnrolledInUnreadableDirectoryUsesMarker(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads any directory")
	}
	base := t.TempDir()
	dir := filepath.Join(base, "dssone")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(IdentityPath(dir), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if EnrolledIn(dir) {
		t.Fatal("no marker: cannot tell, so not enrolled")
	}
	if err := os.WriteFile(EnrolledMarkerPath(dir), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if !EnrolledIn(dir) {
		t.Fatal("unreadable directory with the marker beside it: enrolled")
	}
}

// The package scripts run under umask 077; a marker must still be readable
// by everyone, and an existing private one is opened up.
func TestMarkersAreWorldReadable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes")
	}
	base := t.TempDir()
	fresh := filepath.Join(base, "fresh.enrolled")
	private := filepath.Join(base, "private.enrolled")
	if err := os.WriteFile(private, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	writeMarkers([]string{fresh, private})
	for _, p := range []string{fresh, private} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o644 {
			t.Fatalf("%s is %v, want 0644", p, fi.Mode().Perm())
		}
	}
}
