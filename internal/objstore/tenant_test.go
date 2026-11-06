package objstore

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestTenantStoreIsolation(t *testing.T) {
	ctx := context.Background()
	shared := newTestFS(t) // two tenants, ONE backing store
	a := NewTenantStore(shared, uuid.New())
	b := NewTenantStore(shared, uuid.New())

	if err := a.Put(ctx, a.Key(ClassEvidence, "doc1"), strings.NewReader("A-secret"), PutOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := b.Put(ctx, b.Key(ClassEvidence, "doc1"), strings.NewReader("B-data"), PutOptions{}); err != nil {
		t.Fatal(err)
	}

	// The same relative key resolves to each tenant's own object.
	for _, c := range []struct {
		ts   *TenantStore
		want string
	}{{a, "A-secret"}, {b, "B-data"}} {
		rc, info, err := c.ts.Get(ctx, "evidence/doc1")
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 32)
		n, _ := rc.Read(buf)
		rc.Close()
		if string(buf[:n]) != c.want || info.Key != "evidence/doc1" {
			t.Fatalf("got %q key %q, want %q", buf[:n], info.Key, c.want)
		}
	}

	// Naming the other tenant's space, in any spelling, is refused.
	other := "tenants/" + b.Tenant().String() + "/evidence/doc1"
	attempts := []string{
		other,
		"../" + b.Tenant().String() + "/evidence/doc1",
		"evidence/../../" + b.Tenant().String() + "/evidence/doc1",
		"/" + other,
		"evidence//doc1",
		"./evidence/doc1",
	}
	for _, k := range attempts {
		if _, _, err := a.Get(ctx, k); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("get %q: %v, want ErrInvalidKey", k, err)
		}
		if err := a.Put(ctx, k, strings.NewReader("x"), PutOptions{}); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("put %q: %v, want ErrInvalidKey", k, err)
		}
		if err := a.Delete(ctx, k); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("delete %q: %v, want ErrInvalidKey", k, err)
		}
		if _, err := a.Head(ctx, k); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("head %q: %v, want ErrInvalidKey", k, err)
		}
		if _, err := a.List(ctx, k, ListOptions{}); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("list %q: %v, want ErrInvalidKey", k, err)
		}
	}

	// B's object survived all of that.
	if _, err := shared.Head(ctx, other); err != nil {
		t.Fatalf("tenant B object disturbed: %v", err)
	}

	// Listing returns only the caller's own keys, relative to its prefix.
	res, err := a.List(ctx, "", ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Objects) != 1 || res.Objects[0].Key != "evidence/doc1" {
		t.Fatalf("tenant A list: %+v", res.Objects)
	}
	for _, o := range res.Objects {
		if strings.Contains(o.Key, b.Tenant().String()) {
			t.Fatalf("list leaked tenant B key %q", o.Key)
		}
	}

	// Deleting A's key leaves B's alone.
	if err := a.Delete(ctx, "evidence/doc1"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Head(ctx, "evidence/doc1"); err != nil {
		t.Fatalf("tenant B lost its object: %v", err)
	}
}
