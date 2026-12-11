package appcontrol

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/dataspace-security/dssone/internal/protocol"
)

func TestMatcher(t *testing.T) {
	body := []byte("#!/bin/sh\necho evil\n")
	sum := sha256.Sum256(body)
	exe := filepath.Join(t.TempDir(), "tool")
	if err := os.WriteFile(exe, body, 0o755); err != nil {
		t.Fatal(err)
	}
	m := Compile(&protocol.AppControlSettings{Mode: "enforce", Rules: []protocol.AppRule{
		{ID: "r1", Match: "name", Value: "AnyDesk"},
		{ID: "r2", Match: "path", Value: "/opt/games/*"},
		{ID: "r3", Match: "sha256", Value: hex.EncodeToString(sum[:])},
	}})
	opens := 0
	open := func() (io.ReadSeeker, int64, error) {
		return keyedReader{bytes.NewReader(body), &opens, FileKey{Dev: 1, Ino: 2, Ctime: 3, Size: int64(len(body))}}, int64(len(body)), nil
	}
	cache := &HashCache{}
	if h, ok := m.Match("/usr/bin/anydesk", nil, cache); !ok || h.RuleID != "r1" {
		t.Errorf("name: %+v %v", h, ok)
	}
	if h, ok := m.Match("/opt/games/doom", nil, cache); !ok || h.RuleID != "r2" {
		t.Errorf("path: %+v %v", h, ok)
	}
	if _, ok := m.Match("/opt/games/sub/doom", nil, cache); ok {
		t.Error("a glob crossed a directory")
	}
	if h, ok := m.Match(exe, open, cache); !ok || h.RuleID != "r3" || h.SHA256 == "" {
		t.Errorf("sha: %+v %v", h, ok)
	}
	m.Match(exe, open, cache)
	if opens != 1 {
		t.Errorf("read %d times; the cache should answer the second", opens)
	}
	other := func() (io.ReadSeeker, int64, error) { return bytes.NewReader([]byte("ls")), 2, nil }
	if _, ok := m.Match("/usr/bin/ls", other, cache); ok {
		t.Error("an unlisted program matched")
	}
	if Compile(nil) != nil || Compile(&protocol.AppControlSettings{}) != nil {
		t.Error("an empty list compiled to a matcher")
	}
	var none *Matcher
	if _, ok := none.Match("/x", nil, nil); ok {
		t.Error("nil matcher matched")
	}
	if a := Compile(&protocol.AppControlSettings{Mode: "bogus", Rules: []protocol.AppRule{{Match: "name", Value: "x"}}}); a.Mode != "audit" {
		t.Errorf("unknown mode = %q, want audit", a.Mode)
	}
}

// keyedReader is a file with a fixed identity that counts the hashes read
// from it (a hash reads from offset 0).
type keyedReader struct {
	*bytes.Reader
	reads *int
	key   FileKey
}

func (k keyedReader) Seek(off int64, whence int) (int64, error) {
	if off == 0 && whence == io.SeekStart {
		*k.reads++
	}
	return k.Reader.Seek(off, whence)
}

func (k keyedReader) FileKey() (FileKey, bool) { return k.key, true }
