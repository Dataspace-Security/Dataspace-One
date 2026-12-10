package config

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func writeFile(t *testing.T, path, body string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// An agent from before the DSSONE folder has its state moved, once, with
// everything in it, and the legacy folder (and the empty Dataspace folder
// above it) gone.
func TestTheLegacyFolderMovesToDSSONEOnce(t *testing.T) {
	base := t.TempDir()
	legacy := filepath.Join(base, "Dataspace", "DLP")
	dir := filepath.Join(base, "DSSONE")
	writeFile(t, filepath.Join(legacy, "identity.json"), `{"device_id":"d1"}`, 0o600)
	writeFile(t, filepath.Join(legacy, "spool", "1.json"), "event", 0o600)

	m, ok := migrateDir(legacy, dir)
	if !ok || m.Err != nil || m.Method != "rename" {
		t.Fatalf("migration = %+v, %v", m, ok)
	}
	if got := readFile(t, filepath.Join(dir, "identity.json")); got != `{"device_id":"d1"}` {
		t.Fatalf("identity = %q", got)
	}
	if got := readFile(t, filepath.Join(dir, "spool", "1.json")); got != "event" {
		t.Fatalf("spool = %q", got)
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatal("the legacy folder is still there")
	}
	if _, err := os.Stat(filepath.Join(base, "Dataspace")); !os.IsNotExist(err) {
		t.Fatal("the empty Dataspace folder is still there")
	}
	// Nothing left to do on the next start.
	if m, ok := migrateDir(legacy, dir); ok {
		t.Fatalf("a second start migrated again: %+v", m)
	}
}

// An installer or an earlier start may have made an empty DSSONE folder; the
// legacy state still takes its place.
func TestAnEmptyNewFolderDoesNotBlockTheMove(t *testing.T) {
	base := t.TempDir()
	legacy := filepath.Join(base, "dataspace-dlp")
	dir := filepath.Join(base, "dssone")
	writeFile(t, filepath.Join(legacy, "identity.json"), "id", 0o600)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if m, ok := migrateDir(legacy, dir); !ok || m.Err != nil {
		t.Fatalf("migration = %+v, %v", m, ok)
	}
	if readFile(t, filepath.Join(dir, "identity.json")) != "id" {
		t.Fatal("identity not moved")
	}
}

// Two identities: neither is touched, and the caller is told.
func TestANewFolderWithStateIsNeverOverwritten(t *testing.T) {
	base := t.TempDir()
	legacy := filepath.Join(base, "old")
	dir := filepath.Join(base, "new")
	writeFile(t, filepath.Join(legacy, "identity.json"), "old", 0o600)
	writeFile(t, filepath.Join(dir, "identity.json"), "new", 0o600)
	m, ok := migrateDir(legacy, dir)
	if !ok || !errors.Is(m.Err, ErrBothFolders) {
		t.Fatalf("migration = %+v, %v", m, ok)
	}
	if readFile(t, filepath.Join(dir, "identity.json")) != "new" || readFile(t, filepath.Join(legacy, "identity.json")) != "old" {
		t.Fatal("a folder was changed")
	}
}

// A DSSONE folder with no identity (something else made it) does not keep
// the device's identity from moving: it is set aside, never merged into.
func TestAFolderWithoutAnIdentityIsSetAside(t *testing.T) {
	base := t.TempDir()
	legacy := filepath.Join(base, "old")
	dir := filepath.Join(base, "new")
	writeFile(t, IdentityPath(legacy), "id", 0o600)
	writeFile(t, filepath.Join(dir, "planted.txt"), "x", 0o600)
	m, ok := migrateDir(legacy, dir)
	if !ok || m.Err != nil || m.Method != "rename" {
		t.Fatalf("migration = %+v, %v", m, ok)
	}
	if !EnrolledIn(dir) {
		t.Fatal("the identity did not move")
	}
	if _, err := os.Stat(filepath.Join(dir, "planted.txt")); !os.IsNotExist(err) {
		t.Fatal("the other folder's contents were merged in")
	}
	aside, _ := filepath.Glob(dir + ".replaced-*")
	if len(aside) != 1 {
		t.Fatalf("the other folder was not set aside: %v", aside)
	}
}

func TestNoLegacyFolderNothingToDo(t *testing.T) {
	base := t.TempDir()
	if m, ok := migrateDir(filepath.Join(base, "none"), filepath.Join(base, "new")); ok {
		t.Fatalf("migrated nothing: %+v", m)
	}
	if _, err := os.Stat(filepath.Join(base, "new")); !os.IsNotExist(err) {
		t.Fatal("created the new folder for nothing")
	}
}

// The cross-volume path: a verified copy that keeps permissions, skips a
// socket a running agent left, and leaves no temporary folder.
func TestTheCopyFallbackKeepsContentsAndPermissions(t *testing.T) {
	base := t.TempDir()
	legacy := filepath.Join(base, "old")
	dir := filepath.Join(base, "new")
	writeFile(t, filepath.Join(legacy, "identity.json"), "id", 0o600)
	writeFile(t, filepath.Join(legacy, "sub", "readable.txt"), "r", 0o640)
	if err := os.Chmod(legacy, 0o700); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink("identity.json", filepath.Join(legacy, "link")); err != nil {
			t.Fatal(err)
		}
		// A socket path must be short; the temp dir may not be.
		if l, err := net.Listen("unix", filepath.Join(legacy, "s.sock")); err == nil {
			defer l.Close()
		}
	}
	if err := copyVerified(legacy, dir); err != nil {
		t.Fatal(err)
	}
	if readFile(t, filepath.Join(dir, "identity.json")) != "id" || readFile(t, filepath.Join(dir, "sub", "readable.txt")) != "r" {
		t.Fatal("contents differ")
	}
	if _, err := os.Stat(dir + ".migrating"); !os.IsNotExist(err) {
		t.Fatal("the temporary copy was left behind")
	}
	if runtime.GOOS == "windows" {
		return
	}
	for path, want := range map[string]os.FileMode{
		dir:                                 0o700,
		filepath.Join(dir, "identity.json"): 0o600,
		filepath.Join(dir, "sub", "readable.txt"): 0o640,
	} {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s mode %v, want %v", path, fi.Mode().Perm(), want)
		}
	}
	if target, err := os.Readlink(filepath.Join(dir, "link")); err != nil || target != "identity.json" {
		t.Errorf("symlink = %q, %v", target, err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "s.sock")); !os.IsNotExist(err) {
		t.Error("a socket was copied")
	}
}

// A copy that cannot finish leaves the legacy folder whole and no
// half-copied folder in place.
func TestAFailedCopyLeavesTheLegacyFolderWhole(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs an unreadable file, which root and Windows ACLs do not give")
	}
	base := t.TempDir()
	legacy := filepath.Join(base, "old")
	dir := filepath.Join(base, "new")
	writeFile(t, filepath.Join(legacy, "identity.json"), "id", 0o600)
	writeFile(t, filepath.Join(legacy, "locked"), "x", 0o000)
	if err := copyVerified(legacy, dir); err == nil {
		t.Fatal("copied an unreadable file")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("a partial copy is in place")
	}
	if _, err := os.Stat(dir + ".migrating"); !os.IsNotExist(err) {
		t.Fatal("the temporary copy was left behind")
	}
	if readFile(t, filepath.Join(legacy, "identity.json")) != "id" {
		t.Fatal("the legacy folder was changed")
	}
}

// The per-user folders, end to end through MigrateDataDirs, and
// PendingMigration while the move has not happened.
func TestUserFolderMigratesAndPendingIsReported(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the per-user folders follow XDG_CONFIG_HOME on Linux only")
	}
	base := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", base)
	legacy := filepath.Join(base, "dataspace-dlp")
	dir := filepath.Join(base, "dssone")
	if LegacyUserDataDir() != legacy || UserDataDir() != dir {
		t.Fatalf("folders: %s %s", LegacyUserDataDir(), UserDataDir())
	}
	writeFile(t, IdentityPath(legacy), "{}", 0o600)
	if err := PendingMigration(dir); err == nil {
		t.Fatal("an identity left in the legacy folder is not reported")
	}
	var found bool
	for _, m := range MigrateDataDirs() {
		if m.From == legacy {
			found = true
			if m.To != dir || m.Err != nil || m.Method != "rename" {
				t.Fatalf("migration = %+v", m)
			}
		}
	}
	if !found {
		t.Fatal("the per-user folder was not migrated")
	}
	if !EnrolledIn(dir) || EnrolledIn(legacy) {
		t.Fatal("the identity did not move")
	}
	if err := PendingMigration(dir); err != nil {
		t.Fatalf("after the move: %v", err)
	}
	// Nothing reads the legacy folder any more: the default is the new one.
	if UserDataDir() != dir {
		t.Fatalf("UserDataDir = %s", UserDataDir())
	}
}

func TestTheSystemFolderIsDSSONEWithNoFallback(t *testing.T) {
	want := map[string]string{"linux": "/var/lib/dssone", "darwin": "/Library/Application Support/DSSONE"}[runtime.GOOS]
	if want != "" && SystemDataDir() != want {
		t.Fatalf("SystemDataDir = %s, want %s", SystemDataDir(), want)
	}
	if SystemDataDir() == LegacySystemDataDir() {
		t.Fatal("the system folder is the legacy one")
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
