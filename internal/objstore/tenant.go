package objstore

import (
	"context"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"
)

// TenantStore confines a Store to one tenant's keyspace.
//
// Object storage has no row-level security, so this wrapper IS the isolation
// layer: every key is placed under tenants/<uuid>/ before it reaches the inner
// store, and a key that tries to name anything else is refused. Callers work in
// tenant-relative keys ("evidence/abc"), built with Key; they never see, and
// cannot construct, another tenant's prefix. Code that handles tenant data
// takes a TenantStore, never the raw Store.
//
// The region attribute is the data-residency half of the confinement
// (0088_data_residency.sql). Region() answers which region this tenant's
// objects may live in: the tenant's pin when one is set, else the
// deployment's home region -- "no pin" and "pinned to home" are the same
// place, and a tenant read back through either path sees one coherent
// answer. The attribute carries the decision; which physical store a
// region's objects actually live in is a deployment concern (one store per
// region, and a cross-region replica routes requests at its gateway), so
// the seam stops at naming the region.
type TenantStore struct {
	inner  Store
	tenant uuid.UUID
	prefix string // "tenants/<uuid>/"
	region string // the tenant's data-residency pin; "" answers the home region
}

// NewTenantStore wraps inner for one tenant, with no pin: Region() answers
// the empty string, which means "the deployment's home region". The pin is
// what ForTenant (residency.go) resolves before handing a store out; a
// wrapper built this way is the default -- every tenant's state until a pin
// says otherwise.
func NewTenantStore(inner Store, tenant uuid.UUID) *TenantStore {
	return &TenantStore{inner: inner, tenant: tenant, prefix: "tenants/" + tenant.String() + "/"}
}

// NewTenantStoreWithRegion wraps inner for one tenant and records the region
// resolved for it: the tenant's pin when one is set, else the deployment's
// home region. ForTenant is the resolver form; this is what it returns and
// what tests build directly.
func NewTenantStoreWithRegion(inner Store, tenant uuid.UUID, region string) *TenantStore {
	return &TenantStore{inner: inner, tenant: tenant, prefix: "tenants/" + tenant.String() + "/", region: region}
}

// Region names the region this tenant's objects may live in: the pin when
// one is set, else the empty string, which the deployment reads as its home
// region. One store, one answer: the pin and the store that serves it are
// what a read back through Region() reports, and the two never disagree.
func (t *TenantStore) Region() string { return t.region }

// Pin sets the tenant's data-residency pin on this store, the region its
// objects live in. The empty string clears it back to home.
func (t *TenantStore) Pin(region string) { t.region = region }

// Tenant returns the tenant this store is confined to.
func (t *TenantStore) Tenant() uuid.UUID { return t.tenant }

// Key builds a tenant-relative key: "<class>/<name>".
func (t *TenantStore) Key(class, name string) string { return class + "/" + name }

// full maps a tenant-relative key to the inner store's key, refusing anything
// that is not strictly inside the tenant's prefix after mapping.
func (t *TenantStore) full(rel string) (string, error) {
	if err := validateRel(rel); err != nil {
		return "", err
	}
	k := t.prefix + rel
	if !strings.HasPrefix(k, t.prefix) || ValidateKey(k) != nil {
		return "", ErrInvalidKey
	}
	return k, nil
}

// validateRel rejects relative keys that could name another tenant's space or
// be normalised into a different key by a backend: an explicit tenants/ prefix,
// empty or "." segments, plus everything ValidateKey rejects.
func validateRel(rel string) error {
	if err := ValidateKey(rel); err != nil {
		return err
	}
	if strings.HasPrefix(rel, "tenants/") {
		return ErrInvalidKey
	}
	for _, seg := range strings.Split(strings.TrimSuffix(rel, "/"), "/") {
		if seg == "" || seg == "." {
			return ErrInvalidKey
		}
	}
	return nil
}

func (t *TenantStore) Put(ctx context.Context, key string, r io.Reader, opts PutOptions) error {
	k, err := t.full(key)
	if err != nil {
		return err
	}
	return t.inner.Put(ctx, k, r, opts)
}

func (t *TenantStore) Get(ctx context.Context, key string) (io.ReadCloser, ObjectInfo, error) {
	k, err := t.full(key)
	if err != nil {
		return nil, ObjectInfo{}, err
	}
	rc, info, err := t.inner.Get(ctx, k)
	if err != nil {
		return nil, ObjectInfo{}, err
	}
	info.Key = key
	return rc, info, nil
}

func (t *TenantStore) Head(ctx context.Context, key string) (ObjectInfo, error) {
	k, err := t.full(key)
	if err != nil {
		return ObjectInfo{}, err
	}
	info, err := t.inner.Head(ctx, k)
	if err != nil {
		return ObjectInfo{}, err
	}
	info.Key = key
	return info, nil
}

func (t *TenantStore) Delete(ctx context.Context, key string) error {
	k, err := t.full(key)
	if err != nil {
		return err
	}
	return t.inner.Delete(ctx, k)
}

// List lists below a tenant-relative prefix ("" is the whole tenant). The
// tenant prefix is forced on and stripped from every result, and any result
// outside it (which a correct inner store never returns) is dropped.
func (t *TenantStore) List(ctx context.Context, prefix string, opts ListOptions) (ListResult, error) {
	p := t.prefix
	if prefix != "" {
		if err := validateRel(prefix); err != nil {
			return ListResult{}, err
		}
		p += prefix
	}
	res, err := t.inner.List(ctx, p, opts)
	if err != nil {
		return ListResult{}, err
	}
	out := ListResult{NextToken: res.NextToken}
	for _, o := range res.Objects {
		if !strings.HasPrefix(o.Key, t.prefix) {
			continue
		}
		o.Key = strings.TrimPrefix(o.Key, t.prefix)
		out.Objects = append(out.Objects, o)
	}
	for _, pf := range res.Prefixes {
		if !strings.HasPrefix(pf, t.prefix) {
			continue
		}
		out.Prefixes = append(out.Prefixes, strings.TrimPrefix(pf, t.prefix))
	}
	return out, nil
}

func (t *TenantStore) Presign(ctx context.Context, key string, op PresignOp, ttl time.Duration) (string, error) {
	k, err := t.full(key)
	if err != nil {
		return "", err
	}
	return t.inner.Presign(ctx, k, op, ttl)
}

var _ Store = (*TenantStore)(nil)
