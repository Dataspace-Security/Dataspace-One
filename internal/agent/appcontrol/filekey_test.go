package appcontrol

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// rewriteKeepingSizeAndMtime replaces p's content with body (same length)
// and puts the old modification time back, as `touch -r` would.
func rewriteKeepingSizeAndMtime(t *testing.T, p string, body []byte) {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond) // a change time the filesystem can tell apart
	if err := os.WriteFile(p, body, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, fi.ModTime(), fi.ModTime()); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(p)
	if after.Size() != fi.Size() || !after.ModTime().Equal(fi.ModTime()) {
		t.Fatal("test setup: size or mtime differ")
	}
}

func hexSHA(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func TestHashCacheMissesAFileRewrittenWithItsOldSizeAndMtime(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tool")
	good, evil := []byte("good program"), []byte("evil program")
	if err := os.WriteFile(p, good, 0o755); err != nil {
		t.Fatal(err)
	}
	c := &HashCache{}
	if sum, _, ok := c.Sum(p, OpenFile(p)); !ok || sum != hexSHA(good) {
		t.Fatalf("first sum = %q %v", sum, ok)
	}
	if sum, _, _ := c.Sum(p, OpenFile(p)); sum != hexSHA(good) || len(c.m) != 1 {
		t.Fatalf("unchanged file: sum %q, %d entries", sum, len(c.m))
	}
	rewriteKeepingSizeAndMtime(t, p, evil)
	if sum, _, ok := c.Sum(p, OpenFile(p)); !ok || sum != hexSHA(evil) {
		t.Fatalf("rewritten file answered from the cache: %q", sum)
	}
}

func TestHashCacheMissesADifferentFileAtTheSamePath(t *testing.T) {
	dir := t.TempDir()
	p, other := filepath.Join(dir, "tool"), filepath.Join(dir, "other")
	if err := os.WriteFile(p, []byte("aaaa"), 0o755); err != nil {
		t.Fatal(err)
	}
	c := &HashCache{}
	c.Sum(p, OpenFile(p))
	fi, _ := os.Stat(p)
	if err := os.WriteFile(other, []byte("bbbb"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(other, fi.ModTime(), fi.ModTime())
	if err := os.Rename(other, p); err != nil {
		t.Fatal(err)
	}
	if sum, _, _ := c.Sum(p, OpenFile(p)); sum != hexSHA([]byte("bbbb")) {
		t.Fatalf("a different inode answered from the cache: %q", sum)
	}
}

func TestIdentityCacheMissesAFileRewrittenWithItsOldSizeAndMtime(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tool")
	if err := os.WriteFile(p, []byte("signed bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	lookups := 0
	c := &IdentityCache{lookup: func(string) Identity {
		lookups++
		if lookups == 1 {
			return Identity{Signed: true, Publisher: "Vendor"}
		}
		return Identity{}
	}}
	if id := c.Identify(p); !id.Signed {
		t.Fatal("first lookup not used")
	}
	c.Identify(p)
	if lookups != 1 {
		t.Fatalf("unchanged file looked up %d times", lookups)
	}
	rewriteKeepingSizeAndMtime(t, p, []byte("other bin!"))
	if id := c.Identify(p); id.Signed || lookups != 2 {
		t.Fatalf("rewritten file answered from the cache: %+v (lookups %d)", id, lookups)
	}
}

// A file swapped while its (slow) lookup ran is not remembered under the
// key it had before.
func TestIdentityCacheDoesNotRememberAcrossASwap(t *testing.T) {
	p := filepath.Join(t.TempDir(), "tool")
	if err := os.WriteFile(p, []byte("aaaa"), 0o755); err != nil {
		t.Fatal(err)
	}
	n := 0
	c := &IdentityCache{lookup: func(string) Identity {
		n++
		if n == 1 {
			rewriteKeepingSizeAndMtime(t, p, []byte("bbbb"))
		}
		return Identity{Signed: true}
	}}
	c.Identify(p)
	if len(c.m) != 0 {
		t.Fatal("cached an identity for a file that changed during the lookup")
	}
}
