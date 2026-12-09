package quarantine

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func vault(t *testing.T) *Vault {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	v, err := Open(filepath.Join(t.TempDir(), "q"), key)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestQuarantineReleaseAndDelete(t *testing.T) {
	v := vault(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "customers.csv")
	if err := os.WriteFile(path, []byte("aadhaar,1234 5678 9012\n"), 0o640); err != nil {
		t.Fatal(err)
	}

	e, err := v.Quarantine(path, "p1", "moved by DLP")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("the original is still there")
	}
	if b, _ := os.ReadFile(path + NoteSuffix); string(b) != "moved by DLP" {
		t.Fatal("no note left behind")
	}
	blob, _ := os.ReadFile(filepath.Join(v.dir, e.ID+".bin"))
	if strings.Contains(string(blob), "aadhaar") {
		t.Fatal("the vault copy is not encrypted")
	}

	// Release refuses to overwrite a new file at the original path.
	if err := os.WriteFile(path, []byte("new"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Release(e.ID); err == nil {
		t.Fatal("release overwrote a file")
	}
	os.Remove(path)
	if _, err := v.Release(e.ID); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "aadhaar,1234 5678 9012\n" {
		t.Fatalf("released %q", b)
	}
	if _, err := os.Stat(path + NoteSuffix); !os.IsNotExist(err) {
		t.Fatal("note left after release")
	}

	e2, err := v.Quarantine(path, "", "x")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Delete(e2.ID); err != nil {
		t.Fatal(err)
	}
	if _, n := v.Size(); n != 0 {
		t.Fatal("vault not empty after delete")
	}
	if _, err := v.Get("../../etc/passwd"); err == nil {
		t.Fatal("a path was accepted as a vault id")
	}
}

func TestTamperedEntryIsNotReleased(t *testing.T) {
	v := vault(t)
	path := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(path, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	e, err := v.Quarantine(path, "", "")
	if err != nil {
		t.Fatal(err)
	}
	blob := filepath.Join(v.dir, e.ID+".bin")
	b, _ := os.ReadFile(blob)
	b[len(b)-1] ^= 1
	if err := os.WriteFile(blob, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Release(e.ID); err == nil {
		t.Fatal("a tampered entry was released")
	}
}
