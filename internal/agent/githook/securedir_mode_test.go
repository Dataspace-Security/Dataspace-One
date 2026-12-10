//go:build !windows

package githook

import (
	"os"
	"path/filepath"
	"testing"
)

// A hooks directory (and its parent) created under a 077 umask is opened up
// to 0755, or every other user's git skips the hooks without a word.
func TestAClosedHooksDirectoryIsOpenedForEveryUser(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "dssone")
	dir := filepath.Join(parent, "githooks")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := SecureHooksDir(dir); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{dir, parent} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm()&0o055 != 0o055 {
			t.Errorf("%s is %v; other users' git cannot read it", p, fi.Mode().Perm())
		}
	}
}
