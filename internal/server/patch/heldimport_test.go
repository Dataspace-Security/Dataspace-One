package patch

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/objstore"
	"github.com/dataspace-security/dssone/internal/patch/held"
	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/patch/repo"
)

type concurrentHeldStore struct {
	objstore.Store
	arrived chan string
	release chan struct{}
}

func (s *concurrentHeldStore) Put(ctx context.Context, key string, r io.Reader, opts objstore.PutOptions) error {
	if strings.Contains(key, repo.QuarantinePrefix) {
		select {
		case s.arrived <- key:
		case <-ctx.Done():
			return ctx.Err()
		}
		select {
		case <-s.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return s.Store.Put(ctx, key, r, opts)
}

func TestConcurrentHeldImportPreservesWinningPayload(t *testing.T) {
	objects := &concurrentHeldStore{Store: newFS(t), arrived: make(chan string, 2), release: make(chan struct{})}
	f := newDLFixture(t, objects, "")
	f.s.quarantineDir = t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	const actor = "user:operator"
	pub, priv, err := manifest.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	key, err := f.s.RegisterTrustedKey(ctx, f.tenant, actor, string(manifest.EncodePublic(pub)), nil)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("signed held content")
	hash := sha256.Sum256(payload)
	digest := hex.EncodeToString(hash[:])
	sig := ed25519.Sign(priv, held.SigningBytes(payload))
	type result struct {
		id  string
		err error
	}
	results := make(chan result, 2)
	for range 2 {
		go func() {
			id, err := f.s.ImportHeld(ctx, f.tenant, actor, key.KeyID, "update.bin", digest, payload, sig)
			results <- result{id: id, err: err}
		}()
	}
	var objectKeys []string
	for range 2 {
		select {
		case k := <-objects.arrived:
			objectKeys = append(objectKeys, k)
		case r := <-results:
			t.Fatalf("import finished before both uploads started: %+v", r)
		case <-ctx.Done():
			t.Fatal("uploads never reached quarantine")
		}
	}
	close(objects.release)

	var winner string
	conflicts := 0
	for range 2 {
		select {
		case r := <-results:
			switch {
			case r.err == nil:
				winner = r.id
			case errors.Is(r.err, ErrConflict):
				conflicts++
			default:
				t.Fatalf("import = %+v; want success or conflict", r)
			}
		case <-ctx.Done():
			t.Fatal("concurrent imports did not finish")
		}
	}
	if winner == "" || conflicts != 1 || objectKeys[0] == objectKeys[1] {
		t.Fatalf("winner = %q, conflicts = %d, quarantine keys = %v", winner, conflicts, objectKeys)
	}
	pkg, err := f.s.GetPackage(ctx, f.tenant, winner)
	if err != nil {
		t.Fatal(err)
	}
	rc, _, err := f.s.repoFor(f.tenant).QuarantineOpen(ctx, pkg.QuarantinePath)
	if err != nil {
		t.Fatalf("winner lost its quarantine object: %v", err)
	}
	defer rc.Close()
	got, err := io.ReadAll(rc)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("wrong quarantined contents: %q, %v", got, err)
	}
	for _, k := range objectKeys {
		if !strings.HasSuffix(k, pkg.QuarantinePath) {
			if _, err := objects.Head(ctx, k); !errors.Is(err, objstore.ErrNotFound) {
				t.Fatalf("losing upload was not cleaned up: %v", err)
			}
		}
	}
}
