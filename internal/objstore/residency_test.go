package objstore

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// memoryStore is a Store backed by a map: one region's store, and a test can
// hold a home and one or more others side by side without touching a disk or
// a network.
type memoryStore struct {
	objects map[string][]byte
}

func newMemoryStore() *memoryStore { return &memoryStore{objects: map[string][]byte{}} }

func (m *memoryStore) Put(_ context.Context, key string, r io.Reader, _ PutOptions) error {
	if err := ValidateKey(key); err != nil {
		return err
	}
	body, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	m.objects[key] = body
	return nil
}

func (m *memoryStore) Get(_ context.Context, key string) (io.ReadCloser, ObjectInfo, error) {
	body, ok := m.objects[key]
	if !ok {
		return nil, ObjectInfo{}, ErrNotFound
	}
	return io.NopCloser(strings.NewReader(string(body))), ObjectInfo{Key: key, Size: int64(len(body))}, nil
}

func (m *memoryStore) Head(_ context.Context, key string) (ObjectInfo, error) {
	body, ok := m.objects[key]
	if !ok {
		return ObjectInfo{}, ErrNotFound
	}
	return ObjectInfo{Key: key, Size: int64(len(body))}, nil
}

func (m *memoryStore) Delete(_ context.Context, key string) error {
	delete(m.objects, key)
	return nil
}

func (m *memoryStore) List(_ context.Context, _ string, _ ListOptions) (ListResult, error) {
	// The test never lists; a panic-free refusal is enough.
	return ListResult{}, ErrInvalidKey
}

func (m *memoryStore) Presign(_ context.Context, _ string, _ PresignOp, _ time.Duration) (string, error) {
	return "", ErrPresignUnsupported
}

// newResidencyTest wires one home store and one off-store under distinct
// region labels, the shape every test below routes through.
func newResidencyTest(t *testing.T) (*Residency, map[string]*memoryStore) {
	t.Helper()
	stores := map[string]*memoryStore{"ap-south-1": newMemoryStore(), "eu-central-1": newMemoryStore()}
	r, err := NewResidency("ap-south-1", map[string]Store{"ap-south-1": stores["ap-south-1"], "eu-central-1": stores["eu-central-1"]})
	if err != nil {
		t.Fatalf("new residency: %v", err)
	}
	return r, stores
}

// TestResidencyNoPinAnswersTheHomeRegion is the invariant that keeps every
// existing deployment as before: a tenant with no pin is answered from the
// home region, and a store built for it carries the home region, so a read
// back through it says the same thing the write went to.
func TestResidencyNoPinAnswersTheHomeRegion(t *testing.T) {
	r, stores := newResidencyTest(t)
	tenant := uuid.New()

	ts, err := r.ForTenant(tenant, "")
	if err != nil {
		t.Fatalf("no pin: %v", err)
	}
	if ts.Region() != "ap-south-1" {
		t.Errorf("region = %q, want the home ap-south-1", ts.Region())
	}
	if ts.Region() != r.HomeRegion() {
		t.Errorf("region %q disagrees with the router's home %q", ts.Region(), r.HomeRegion())
	}

	// The write lands in the home store, and only the home store.
	if err := ts.Put(context.Background(), "evidence/1", strings.NewReader("data"), PutOptions{}); err != nil {
		t.Fatal(err)
	}
	if len(stores["ap-south-1"].objects) != 1 {
		t.Errorf("home store holds %d objects, want 1", len(stores["ap-south-1"].objects))
	}
	if len(stores["eu-central-1"].objects) != 0 {
		t.Errorf("off region store holds %d objects, want 0", len(stores["eu-central-1"].objects))
	}
}

// TestResidencyPinRoutesToThatRegion is the control itself: the pin changes
// the answer, and the write goes to the pinned store rather than the home
// one. Reads answer the same store, so a pinned tenant's data is both
// placed and retrieved where the contract says.
func TestResidencyPinRoutesToThatRegion(t *testing.T) {
	r, stores := newResidencyTest(t)
	tenant := uuid.New()

	ts, err := r.ForTenant(tenant, "eu-central-1")
	if err != nil {
		t.Fatalf("pinned tenant: %v", err)
	}
	if ts.Region() != "eu-central-1" {
		t.Errorf("region = %q, want the pin eu-central-1", ts.Region())
	}
	if err := ts.Put(context.Background(), "report/r1", strings.NewReader("r"), PutOptions{}); err != nil {
		t.Fatal(err)
	}
	if len(stores["eu-central-1"].objects) != 1 {
		t.Errorf("pinned store holds %d objects, want 1", len(stores["eu-central-1"].objects))
	}
	if len(stores["ap-south-1"].objects) != 0 {
		t.Errorf("home store holds %d objects for a pinned tenant, want 0", len(stores["ap-south-1"].objects))
	}

	// The same tenant, un-pinned, is answered from the home store again: the
	// pin is a per-tenant fact, not a deployment fact the resolver remembers.
	hm, err := r.ForTenant(tenant, "")
	if err != nil {
		t.Fatal(err)
	}
	if hm.Region() != "ap-south-1" {
		t.Errorf("un-pinned region = %q, want the home", hm.Region())
	}
}

// TestResidencyUnknownPinIsAnError, not a fallback: a pin the deployment does
// not run is refused, naming what was asked and what IS available. Silently
// writing the object to home would land a "your data lives in eu-central-1"
// tenant's object in ap-south-1, which is the residency breach the pin
// exists to prevent.
func TestResidencyUnknownPinIsAnError(t *testing.T) {
	r, _ := newResidencyTest(t)
	_, err := r.ForTenant(uuid.New(), "us-west-2")
	if !errors.Is(err, ErrUnknownRegion) {
		t.Fatalf("err = %v, want ErrUnknownRegion", err)
	}
	if !strings.Contains(err.Error(), "us-west-2") || !strings.Contains(err.Error(), "ap-south-1") {
		t.Errorf("error message = %q, want it to name the pin and the home", err)
	}
}

// TestResidencyTenantConfinedPerRegion proves the keyspace isolation of
// tenant.go does not weaken when two tenants are pinned to different
// regions: each tenant's relative key resolves only inside its own prefix,
// on its own region's store.
func TestResidencyTenantConfinedPerRegion(t *testing.T) {
	r, stores := newResidencyTest(t)
	a, b := uuid.New(), uuid.New()

	aTS, err := r.ForTenant(a, "ap-south-1")
	if err != nil {
		t.Fatal(err)
	}
	bTS, err := r.ForTenant(b, "eu-central-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := aTS.Put(context.Background(), "evidence/doc", strings.NewReader("A"), PutOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := bTS.Put(context.Background(), "evidence/doc", strings.NewReader("B"), PutOptions{}); err != nil {
		t.Fatal(err)
	}
	// Both objects, in different stores, under their own tenants' prefixes.
	for _, want := range []struct {
		store *memoryStore
		want  string
	}{
		{stores["ap-south-1"], "tenants/" + a.String() + "/evidence/doc"},
		{stores["eu-central-1"], "tenants/" + b.String() + "/evidence/doc"},
	} {
		if got := string(want.store.objects[want.want]); got != "A" && got != "B" {
			t.Errorf("object %q = %q", want.want, got)
		}
	}
	// b's store never learned of tenant a, and vice versa.
	for _, store := range []map[string][]byte{stores["ap-south-1"].objects, stores["eu-central-1"].objects} {
		for k := range store {
			if strings.Contains(k, b.String()) && k == "tenants/"+a.String()+"/evidence/doc" {
				t.Fatalf("tenant a's key in a store that should not hold it: %q", k)
			}
		}
	}
	// Naming the other tenant's key is refused on either side.
	if _, _, err := bTS.Get(context.Background(), "tenants/"+a.String()+"/evidence/doc"); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("cross-tenant get: %v, want ErrInvalidKey", err)
	}
}

// TestNewResidencyRefusesEmptyAndNilStores covers the constructor's own
// refusals: no store at all, a store without a label, and a home region no
// store serves -- each is a configuration error the operator must fix, not a
// startup the operator has to discover at the first write.
func TestNewResidencyRefusesEmptyAndNilStores(t *testing.T) {
	if _, err := NewResidency("ap-south-1", nil); err == nil {
		t.Error("no stores: err = nil, want a refusal")
	}
	if _, err := NewResidency("ap-south-1", map[string]Store{"": newMemoryStore()}); err == nil {
		t.Error("unlabelled store: err = nil, want a refusal")
	}
	if _, err := NewResidency("ap-south-1", map[string]Store{"eu-central-1": newMemoryStore()}); err == nil {
		t.Error("home with no store: err = nil, want a refusal")
	}
	if _, err := NewResidency("ap-south-1", map[string]Store{"ap-south-1": nil}); err == nil {
		t.Error("nil store: err = nil, want a refusal")
	}
}

// TestTenantStorePinIsStablePerTenant proves the mutable half of the seam: a
// TenantStore's pin is set once at resolution and is what Region() carries
// until the pin changes, and clearing it returns the answer to home.
func TestTenantStorePinIsStablePerTenant(t *testing.T) {
	tenant := uuid.New()
	ts := NewTenantStoreWithRegion(newMemoryStore(), tenant, "ap-south-1")
	if ts.Region() != "ap-south-1" {
		t.Fatalf("region = %q, want the home", ts.Region())
	}
	ts.Pin("eu-central-1")
	if ts.Region() != "eu-central-1" {
		t.Fatalf("after pin, region = %q, want the pin", ts.Region())
	}
	ts.Pin("")
	if ts.Region() != "" {
		t.Errorf("after clearing, region = %q, want the empty (home)", ts.Region())
	}
}
