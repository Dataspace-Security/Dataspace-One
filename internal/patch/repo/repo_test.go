package repo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/objstore"
	"github.com/google/uuid"
)

// writeSrc writes a quarantine-style local file and returns its path, sha, size.
func writeSrc(t *testing.T, content string) (string, string, int64) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "pkg.bin")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(content))
	return p, hex.EncodeToString(sum[:]), int64(len(content))
}

func newFSStore(t *testing.T) objstore.Store {
	t.Helper()
	st, err := objstore.NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func readAll(t *testing.T, r *Repo, sha string) string {
	t.Helper()
	rc, _, err := r.Open(context.Background(), sha)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestPublishIsIdempotent(t *testing.T) {
	ctx := context.Background()
	r := NewWithStore(newFSStore(t))
	src, sha, size := writeSrc(t, "binary-content")

	if err := r.Publish(ctx, src, sha, size); err != nil {
		t.Fatalf("first publish: %v", err)
	}
	if err := r.Publish(ctx, src, sha, size); err != nil {
		t.Fatalf("identical re-publish must be a no-op: %v", err)
	}
	if got := readAll(t, r, sha); got != "binary-content" {
		t.Fatalf("content = %q", got)
	}
	info, err := r.Head(ctx, sha)
	if err != nil || info.Size != size {
		t.Fatalf("head: %+v %v", info, err)
	}
}

func TestPublishRejectsMismatch(t *testing.T) {
	ctx := context.Background()
	r := NewWithStore(newFSStore(t))
	src, sha, size := writeSrc(t, "real")

	// Wrong size.
	if err := r.Publish(ctx, src, sha, size+1); err == nil {
		t.Fatal("size mismatch was accepted")
	}
	// Source tampered after the manifest was signed.
	if err := os.WriteFile(src, []byte("evil"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.Publish(ctx, src, sha, size); err == nil {
		t.Fatal("tampered source was accepted")
	}
	if _, err := r.Head(ctx, sha); !errors.Is(err, objstore.ErrNotFound) {
		t.Fatalf("a rejected publish left an object behind: %v", err)
	}
}

func TestPublishRefusesDifferentContentUnderSameSha(t *testing.T) {
	ctx := context.Background()
	st := newFSStore(t)
	r := NewWithStore(st)
	src, sha, size := writeSrc(t, "genuine")
	if err := r.Publish(ctx, src, sha, size); err != nil {
		t.Fatal(err)
	}

	// Corrupt the stored object behind the repository's back.
	k := objstore.ClassPatch + "/" + sha[:2] + "/" + sha
	if err := st.Put(ctx, k, strings.NewReader("collision"), objstore.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := r.Publish(ctx, src, sha, size); err == nil {
		t.Fatal("publish overwrote or accepted different content under the same sha")
	}
	if got := readAll(t, r, sha); got != "collision" {
		t.Fatalf("publish must not overwrite existing content, got %q", got)
	}
}

func TestInvalidShaIsRejected(t *testing.T) {
	ctx := context.Background()
	r := NewWithStore(newFSStore(t))
	for _, bad := range []string{"", "abc", "../../etc/passwd", strings.Repeat("G", 64), strings.Repeat("A", 64)} {
		if _, _, err := r.Open(ctx, bad); err == nil {
			t.Errorf("Open(%q) accepted an invalid sha", bad)
		}
		if _, err := r.Presign(ctx, bad, time.Minute); err == nil {
			t.Errorf("Presign(%q) accepted an invalid sha", bad)
		}
	}
}

func TestTenantIsolation(t *testing.T) {
	ctx := context.Background()
	root := newFSStore(t)
	a := ForTenant(root, uuid.New())
	b := ForTenant(root, uuid.New())
	src, sha, size := writeSrc(t, "tenant-a-only")

	if err := a.Publish(ctx, src, sha, size); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.Open(ctx, sha); !errors.Is(err, objstore.ErrNotFound) {
		t.Fatalf("tenant B opened tenant A's object: %v", err)
	}
	if _, err := b.Head(ctx, sha); !errors.Is(err, objstore.ErrNotFound) {
		t.Fatalf("tenant B saw tenant A's object: %v", err)
	}
	if got := readAll(t, a, sha); got != "tenant-a-only" {
		t.Fatalf("tenant A lost its object: %q", got)
	}
}

func TestPresignUnsupportedOnFS(t *testing.T) {
	r := NewWithStore(newFSStore(t))
	_, sha, _ := writeSrc(t, "x")
	if _, err := r.Presign(context.Background(), sha, time.Minute); !errors.Is(err, objstore.ErrPresignUnsupported) {
		t.Fatalf("presign on fs = %v, want ErrPresignUnsupported", err)
	}
}

func TestNewKeepsDirSignature(t *testing.T) {
	r, err := New(filepath.Join(t.TempDir(), "repository"))
	if err != nil {
		t.Fatal(err)
	}
	src, sha, size := writeSrc(t, "legacy-new")
	if err := r.Publish(context.Background(), src, sha, size); err != nil {
		t.Fatal(err)
	}
}
