package usernote

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWriteCreatesNote(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.txt.quarantined.txt")
	got, err := Write(p, []byte("hello"), nil)
	if err != nil || got != p {
		t.Fatalf("Write = %q, %v", got, err)
	}
	b, _ := os.ReadFile(p)
	if string(b) != "hello" {
		t.Fatalf("note holds %q", b)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(p); fi.Mode().Perm() != Mode {
			t.Fatalf("mode %v, want %v", fi.Mode().Perm(), Mode)
		}
	}
}

func TestWriteNeverFollowsAPlantedSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privilege on Windows")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "shadow")
	if err := os.WriteFile(target, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "a.txt.quarantined.txt")
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
	got, err := Write(p, []byte("note"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got == p {
		t.Fatal("wrote through the planted symlink's name")
	}
	if b, _ := os.ReadFile(target); string(b) != "secret" {
		t.Fatalf("symlink target changed: %q", b)
	}
	if want := filepath.Join(dir, "a.txt.quarantined (2).txt"); got != want {
		t.Fatalf("sibling = %q, want %q", got, want)
	}
}

func TestWriteDanglingSymlinkCreatesNothingAtTarget(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privilege on Windows")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "would-be-created")
	p := filepath.Join(dir, "n.txt")
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
	if _, err := Write(p, []byte("note"), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		t.Fatalf("a dangling symlink's target was created: %v", err)
	}
}

func TestWriteNeverTruncatesAnExistingFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "n.txt")
	if err := os.WriteFile(p, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := Write(p, []byte("note"), nil)
	if err != nil || got == p {
		t.Fatalf("Write = %q, %v", got, err)
	}
	if b, _ := os.ReadFile(p); string(b) != "keep" {
		t.Fatalf("existing file changed: %q", b)
	}
}

func TestWriteGivesUpWhenEveryNameIsTaken(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "n.txt")
	for i := 1; i <= maxSiblings; i++ {
		if err := os.WriteFile(sibling(p, i), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Write(p, []byte("note"), nil); err != ErrTaken {
		t.Fatalf("err = %v, want ErrTaken", err)
	}
}

func TestWriteThroughASymlinkedFolderLandsInItsTarget(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privilege on Windows")
	}
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Write(filepath.Join(link, "n.txt"), []byte("note"), nil); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(real, "n.txt")); string(b) != "note" {
		t.Fatalf("note = %q", b)
	}
}
