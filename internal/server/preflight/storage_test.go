package preflight

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/dataspace-security/dssone/internal/objstore"
	"github.com/dataspace-security/dssone/internal/server/deploykey"
	"github.com/dataspace-security/dssone/internal/server/pki"
)

// The storage checks. These tests are written but have not been compiled or
// run by their author.

// failPut makes every Put fail.
type failPut struct{ objstore.Store }

func (failPut) Put(context.Context, string, io.Reader, objstore.PutOptions) error {
	return errors.New("simulated outage")
}

// wrongGet returns bytes that were never written.
type wrongGet struct{ objstore.Store }

func (wrongGet) Get(context.Context, string) (io.ReadCloser, objstore.ObjectInfo, error) {
	return io.NopCloser(strings.NewReader("not what was written")), objstore.ObjectInfo{}, nil
}

// recorder remembers every payload written, so a test can prove the rendered
// report does not contain it.
type recorder struct {
	objstore.Store
	mu   sync.Mutex
	puts [][]byte
}

func (r *recorder) Put(ctx context.Context, key string, rd io.Reader, o objstore.PutOptions) error {
	b, err := io.ReadAll(rd)
	if err != nil {
		return err
	}
	r.mu.Lock()
	r.puts = append(r.puts, b)
	r.mu.Unlock()
	return r.Store.Put(ctx, key, strings.NewReader(string(b)), o)
}

// noOpen seals normally but can never open.
type noOpen struct{ pki.Sealer }

func (noOpen) Open(context.Context, []byte) ([]byte, error) { return nil, errors.New("wrong key") }

func newFS(t *testing.T) objstore.Store {
	t.Helper()
	st, err := objstore.NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func namespaceEmpty(t *testing.T, st objstore.Store) {
	t.Helper()
	res, err := objstore.NewTenantStore(st, preflightTenant).List(context.Background(), "", objstore.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Objects) != 0 {
		t.Errorf("canary objects were left behind: %+v", res.Objects)
	}
}

func establish(t *testing.T, e *env, sealer pki.Sealer) {
	t.Helper()
	if _, err := deploykey.Verify(context.Background(), e.db, sealer, deploykey.Options{}); err != nil {
		t.Fatalf("establish: %v", err)
	}
}

func TestStorageChecksPassAndCleanUp(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	sealer := newKey(t)
	establish(t, e, sealer)
	st := newFS(t)

	r := RunWith(ctx, e.db, sealer, Extras{
		Objects: st, ObjectsName: "objectstore:fs", PatchStore: st, PatchStoreName: "fs:test"})
	if !r.OK() {
		t.Fatalf("healthy storage failed preflight:\n%s", r)
	}
	for _, name := range []string{"object store", "patch repository"} {
		if got := find(t, r, name); got.Skipped || !got.OK {
			t.Errorf("%s did not run: %+v", name, got)
		}
	}
	if d := find(t, r, "object store").Detail; !strings.Contains(d, "presign unsupported (filesystem)") {
		t.Errorf("object store detail does not say presign is unsupported: %q", d)
	}
	namespaceEmpty(t, st)
}

func TestNilStoresAreSkippedAndStillOK(t *testing.T) {
	e := newEnv(t)
	r := RunWith(context.Background(), e.db, newKey(t), Extras{})
	if !r.OK() {
		t.Fatalf("no stores configured failed preflight:\n%s", r)
	}
	for _, name := range []string{"object store", "patch repository"} {
		if got := find(t, r, name); !got.Skipped || !got.OK {
			t.Errorf("%s should be skipped: %+v", name, got)
		}
	}
	if got := find(t, r, "object store"); !strings.Contains(got.Detail, "no object store configured") {
		t.Errorf("skip reason: %q", got.Detail)
	}
	if got := find(t, r, "patch signing key"); !got.Skipped {
		t.Errorf("no key minted yet should be skipped: %+v", got)
	}
}

func TestAFailingPutNamesTheObjectStore(t *testing.T) {
	e := newEnv(t)
	sealer := newKey(t)
	establish(t, e, sealer)
	r := RunWith(context.Background(), e.db, sealer, Extras{
		Objects: failPut{newFS(t)}, ObjectsName: "objectstore:s3"})
	got := find(t, r, "object store")
	if got.OK || !strings.Contains(got.Detail, "objectstore:s3") || !strings.Contains(got.Detail, "put") {
		t.Fatalf("a failing Put was not reported by name: %+v", got)
	}
	if r.OK() {
		t.Error("the report as a whole passed")
	}
}

func TestDifferentBytesOnReadFail(t *testing.T) {
	e := newEnv(t)
	sealer := newKey(t)
	establish(t, e, sealer)
	r := RunWith(context.Background(), e.db, sealer, Extras{
		Objects: wrongGet{newFS(t)}, ObjectsName: "objectstore:fs"})
	if got := find(t, r, "object store"); got.OK {
		t.Fatalf("different bytes on read-back passed: %+v", got)
	}
}

func TestASealerThatCannotOpenFailsTheObjectStoreCheck(t *testing.T) {
	e := newEnv(t)
	sealer := newKey(t)
	establish(t, e, sealer)
	st := newFS(t)
	r := RunWith(context.Background(), e.db, noOpen{sealer}, Extras{Objects: st, ObjectsName: "objectstore:fs"})
	if got := find(t, r, "object store"); got.OK {
		t.Fatalf("a canary that will not open passed: %+v", got)
	}
	// Deleted on the failure path too.
	namespaceEmpty(t, st)
}

func TestWithoutASealerTheCanaryIsUnsealedAndSaysSo(t *testing.T) {
	e := newEnv(t)
	got := find(t, RunWith(context.Background(), e.db, nil, Extras{Objects: newFS(t)}), "object store")
	if !got.OK || !strings.Contains(got.Detail, "sealed canary skipped: DLP_CA_KEK not set") {
		t.Fatalf("unexpected result: %+v", got)
	}
}

func TestTheReportNeverContainsCanaryBytes(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	sealer := newKey(t)
	establish(t, e, sealer)

	for _, s := range []pki.Sealer{sealer, nil} {
		rec := &recorder{Store: newFS(t)}
		rendered := RunWith(ctx, e.db, s, Extras{Objects: rec, PatchStore: rec}).String()
		if len(rec.puts) == 0 {
			t.Fatal("nothing was written, so this test proves nothing")
		}
		for _, p := range rec.puts {
			if strings.Contains(rendered, hex.EncodeToString(p)) || strings.Contains(rendered, string(p)) {
				t.Fatal("the report contains canary payload bytes")
			}
		}
	}
}
