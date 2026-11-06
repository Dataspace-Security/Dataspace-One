package objstore

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newTestFS(t *testing.T) Store {
	t.Helper()
	s, err := NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func readAll(t *testing.T, s Store, key string) string {
	t.Helper()
	rc, _, err := s.Get(context.Background(), key)
	if err != nil {
		t.Fatalf("get %s: %v", key, err)
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestFSRoundTripAndOverwrite(t *testing.T) {
	ctx := context.Background()
	s := newTestFS(t)
	if err := s.Put(ctx, "a/b/c.txt", strings.NewReader("one"), PutOptions{}); err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, s, "a/b/c.txt"); got != "one" {
		t.Fatalf("got %q", got)
	}
	if err := s.Put(ctx, "a/b/c.txt", strings.NewReader("second"), PutOptions{}); err != nil {
		t.Fatal(err)
	}
	if got := readAll(t, s, "a/b/c.txt"); got != "second" {
		t.Fatalf("overwrite: got %q", got)
	}
	info, err := s.Head(ctx, "a/b/c.txt")
	if err != nil || info.Size != 6 {
		t.Fatalf("head: %+v %v", info, err)
	}
	// No temp files may remain visible after a successful write.
	res, err := s.List(ctx, "a/b/", ListOptions{})
	if err != nil || len(res.Objects) != 1 {
		t.Fatalf("list after overwrite: %+v %v", res, err)
	}
}

func TestFSNotFoundAndDelete(t *testing.T) {
	ctx := context.Background()
	s := newTestFS(t)
	if _, _, err := s.Get(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get missing: %v", err)
	}
	if _, err := s.Head(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("head missing: %v", err)
	}
	// Delete is documented as idempotent.
	if err := s.Delete(ctx, "nope"); err != nil {
		t.Fatalf("delete missing: %v", err)
	}
	if err := s.Put(ctx, "k", strings.NewReader("x"), PutOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, "k"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Head(ctx, "k"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after delete: %v", err)
	}
}

func TestFSDeletePrunesEmptyParents(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	s, err := NewFS(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ctx, "t/x/y/one", strings.NewReader("1"), PutOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ctx, "t/x/keep", strings.NewReader("2"), PutOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, "t/x/y/one"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "t", "x", "y")); !os.IsNotExist(err) {
		t.Fatalf("empty parent t/x/y was not pruned: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "t", "x")); err != nil {
		t.Fatalf("non-empty parent t/x must stay: %v", err)
	}
	if err := s.Delete(ctx, "t/x/keep"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "t")); !os.IsNotExist(err) {
		t.Fatalf("empty chain was not pruned: %v", err)
	}
	if _, err := os.Stat(root); err != nil {
		t.Fatalf("store root must never be removed: %v", err)
	}
}

func TestFSRejectsBadKeys(t *testing.T) {
	ctx := context.Background()
	s := newTestFS(t)
	bad := []string{"", "/abs", "../x", "a/../../x", "a/..", `a\b`, "a\x00b", strings.Repeat("k", 1025)}
	for _, k := range bad {
		if err := s.Put(ctx, k, strings.NewReader("x"), PutOptions{}); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("put %q: %v, want ErrInvalidKey", k, err)
		}
		if _, _, err := s.Get(ctx, k); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("get %q: %v, want ErrInvalidKey", k, err)
		}
		if err := s.Delete(ctx, k); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("delete %q: %v, want ErrInvalidKey", k, err)
		}
	}
}

func TestFSListDelimiterAndPaging(t *testing.T) {
	ctx := context.Background()
	s := newTestFS(t)
	for _, k := range []string{"d/a", "d/b", "d/sub/x", "d/sub/y", "d/z", "other/q"} {
		if err := s.Put(ctx, k, strings.NewReader("v"), PutOptions{}); err != nil {
			t.Fatal(err)
		}
	}

	res, err := s.List(ctx, "d/", ListOptions{Delimiter: "/"})
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, o := range res.Objects {
		keys = append(keys, o.Key)
	}
	if strings.Join(keys, ",") != "d/a,d/b,d/z" || strings.Join(res.Prefixes, ",") != "d/sub/" {
		t.Fatalf("delimiter list: keys=%v prefixes=%v", keys, res.Prefixes)
	}

	// Page through everything under d/ two at a time, no delimiter.
	var all []string
	token := ""
	for pages := 0; pages < 10; pages++ {
		page, err := s.List(ctx, "d/", ListOptions{Limit: 2, Token: token})
		if err != nil {
			t.Fatal(err)
		}
		if len(page.Objects) > 2 {
			t.Fatalf("page too large: %d", len(page.Objects))
		}
		for _, o := range page.Objects {
			all = append(all, o.Key)
		}
		if page.NextToken == "" {
			break
		}
		token = page.NextToken
	}
	if strings.Join(all, ",") != "d/a,d/b,d/sub/x,d/sub/y,d/z" {
		t.Fatalf("paged list: %v", all)
	}

	empty, err := s.List(ctx, "missing/", ListOptions{})
	if err != nil || len(empty.Objects) != 0 {
		t.Fatalf("missing prefix: %+v %v", empty, err)
	}
}

func TestFSPresignUnsupported(t *testing.T) {
	s := newTestFS(t)
	if _, err := s.Presign(context.Background(), "k", PresignGet, time.Minute); !errors.Is(err, ErrPresignUnsupported) {
		t.Fatalf("presign: %v", err)
	}
}
