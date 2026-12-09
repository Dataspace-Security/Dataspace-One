package fileowner

import (
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
)

func TestLookupNamesTheCurrentUser(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f.txt")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := Lookup(path)
	if got == "" {
		t.Fatal("no owner for a file this test just wrote")
	}
	me, err := user.Current()
	if err != nil {
		t.Skip("current user unknown:", err)
	}
	// The login on Unix, DOMAIN\name on Windows: the forms Lookup returns.
	want := me.Username
	if !strings.EqualFold(got, want) && got != me.Uid {
		t.Errorf("owner %q, current user %q", got, want)
	}
}

func TestLookupUnknown(t *testing.T) {
	if Lookup("") != "" || Lookup(filepath.Join(t.TempDir(), "missing")) != "" {
		t.Error("a missing file has no owner")
	}
}
