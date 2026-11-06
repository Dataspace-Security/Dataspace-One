package repo

import (
	"context"
	"errors"
	"testing"

	"github.com/dataspace-security/dssone/internal/objstore"
	"github.com/google/uuid"
)

// A quarantined payload is reachable only through the quarantine methods of
// the same tenant, never through the serving path (Open/Head/Presign), and
// publishing copies it to patch/<sha> after re-hashing.
func TestQuarantineIsConfinedAndNeverServed(t *testing.T) {
	ctx := context.Background()
	root := newFSStore(t)
	a, b := ForTenant(root, uuid.New()), ForTenant(root, uuid.New())
	src, sha, size := writeSrc(t, "quarantined installer")

	k, err := QuarantineKey("20261016T093000-abc-123", "setup.exe")
	if err != nil {
		t.Fatal(err)
	}
	if !IsQuarantineKey(k) {
		t.Fatalf("%s not recognised as a quarantine key", k)
	}
	if err := a.QuarantinePut(ctx, k, src); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.Open(ctx, sha); !errors.Is(err, objstore.ErrNotFound) {
		t.Fatalf("quarantined content served before approval: %v", err)
	}
	if _, _, err := b.QuarantineOpen(ctx, k); !errors.Is(err, objstore.ErrNotFound) {
		t.Fatalf("other tenant read the quarantine object: %v", err)
	}

	if err := a.PublishQuarantined(ctx, k, sha, size, t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, a, sha); got != "quarantined installer" {
		t.Fatalf("published %q", got)
	}
	if err := a.QuarantineDelete(ctx, k); err != nil {
		t.Fatal(err)
	}
	// Already published: a second publish needs no quarantine object.
	if err := a.PublishQuarantined(ctx, k, sha, size, t.TempDir()); err != nil {
		t.Fatalf("republish after the quarantine object was removed: %v", err)
	}
	// A wrong hash is refused and nothing is published under it.
	k2, _ := QuarantineKey("attempt-2", "other.exe")
	if err := a.QuarantinePut(ctx, k2, src); err != nil {
		t.Fatal(err)
	}
	wrong := "0000000000000000000000000000000000000000000000000000000000000000"
	if err := a.PublishQuarantined(ctx, k2, wrong, size, t.TempDir()); err == nil {
		t.Fatal("mismatched sha published")
	}
}

func TestQuarantineKeyValidation(t *testing.T) {
	for _, c := range [][2]string{{"", "a.exe"}, {"a/b", "a.exe"}, {"ok", ""}, {"ok", "../x"}, {"ok", ".."}, {"ok", "a/b"}} {
		if _, err := QuarantineKey(c[0], c[1]); err == nil {
			t.Errorf("QuarantineKey(%q, %q) accepted", c[0], c[1])
		}
	}
	r := NewWithStore(newFSStore(t))
	ctx := context.Background()
	for _, k := range []string{"patch/aa/" + "x", "quarantine/patch/ok", "quarantine/patch/ok/../../patch/x", "quarantine/other/ok/a.exe"} {
		if _, _, err := r.QuarantineOpen(ctx, k); err == nil || errors.Is(err, objstore.ErrNotFound) {
			t.Errorf("QuarantineOpen(%q) = %v, want a key error", k, err)
		}
	}
}
