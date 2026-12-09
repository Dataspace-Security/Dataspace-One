//go:build linux

package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/filecrypt"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// A file the encrypt verdict covers is replaced by an encrypted copy; a
// person on a managed device opens it through the agent's socket; a damaged
// copy is refused and nothing is kept.
func TestEncryptInPlaceThenOpenOnAManagedDevice(t *testing.T) {
	a, _, _ := opsAgent(t)
	st, err := openFileKeyStore(a.cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	a.fileKeys = st
	if _, err := a.encryptInPlace(filepath.Join(t.TempDir(), "x")); err == nil {
		t.Fatal("encrypted without a key")
	}
	k := make([]byte, 32)
	rand.Read(k)
	if err := st.set(protocol.FileKeys{Current: "k1", Keys: []protocol.FileKey{{ID: "k1", Key: k}}}); err != nil {
		t.Fatal(err)
	}
	// The keys survive a restart, sealed on disk.
	raw, _ := os.ReadFile(filepath.Join(a.cfg.DataDir, fileKeysFile))
	if bytes.Contains(raw, k) {
		t.Fatal("file keys stored in the clear")
	}
	if st2, _ := openFileKeyStore(a.cfg.DataDir); st2.current != "k1" {
		t.Fatal("keys not reloaded")
	}

	usb := t.TempDir()
	path := filepath.Join(usb, "payroll.xlsx")
	plain := bytes.Repeat([]byte("salary,1234567\n"), 10000)
	if err := os.WriteFile(path, plain, 0o640); err != nil {
		t.Fatal(err)
	}
	out, err := a.encryptInPlace(path)
	if err != nil || out != path+filecrypt.Extension {
		t.Fatalf("encrypt = %q %v", out, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("the clear file is still there")
	}
	enc, _ := os.ReadFile(out)
	if bytes.Contains(enc, []byte("salary")) {
		t.Fatal("the encrypted file shows the content")
	}

	OpenSocketPath = filepath.Join(t.TempDir(), "open.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.openSocketLoop(ctx)
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(OpenSocketPath); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	var got bytes.Buffer
	name, err := OpenEncrypted(OpenSocketPath, bytes.NewReader(enc), &got)
	if err != nil || name != "payroll.xlsx" || !bytes.Equal(got.Bytes(), plain) {
		t.Fatalf("open = %q %v (%d bytes)", name, err, got.Len())
	}
	bad := append([]byte{}, enc...)
	bad[len(bad)-5] ^= 1
	if _, err := OpenEncrypted(OpenSocketPath, bytes.NewReader(bad), &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Fatalf("damaged file = %v", err)
	}
	if _, err := OpenEncrypted(OpenSocketPath, strings.NewReader("PK\x03\x04 not ours"), &bytes.Buffer{}); err == nil {
		t.Fatal("a non-encrypted file was opened")
	}
}
