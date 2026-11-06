// Package objstore is the object-storage abstraction behind evidence, reports,
// exports, quarantine copies and the log lake.
//
// Postgres holds the index (who, what, when, where the bytes are); the bytes
// themselves belong in an object store. Two backends satisfy one interface so
// the rest of the server never learns which it is talking to: a local
// filesystem (the private edition's default, no extra service to run) and an
// S3-compatible endpoint (the hosted service, or MinIO on-premises).
//
// Object storage has no row-level security. Tenant isolation is therefore a
// property of the KEYS, enforced in one place: TenantStore (tenant.go). Code
// that handles tenant data must be handed a TenantStore, never the raw Store.
//
// The one documented exception is the log lake, whose layout
// lake/v1/tenant=<uuid>/... is partitioned for query engines and so cannot live
// under tenants/<uuid>/; internal/server/lake builds those keys itself
// (lake.Key) and confines them to the tenant partition.
package objstore

import (
	"context"
	"errors"
	"io"
	"strings"
	"time"
)

var (
	// ErrNotFound is returned when the key does not exist.
	ErrNotFound = errors.New("objstore: not found")
	// ErrInvalidKey is returned for a key that could escape its namespace or
	// that no backend can store faithfully.
	ErrInvalidKey = errors.New("objstore: invalid key")
	// ErrPresignUnsupported is returned by backends that cannot hand out a
	// direct URL (the filesystem). Callers stream through the API instead.
	ErrPresignUnsupported = errors.New("objstore: presign unsupported")
)

// Object classes. They are the second path segment under a tenant, so retention
// and lifecycle rules can be applied per class without reading object contents.
const (
	ClassEvidence   = "evidence"
	ClassReport     = "report"
	ClassExport     = "export"
	ClassQuarantine = "quarantine"
	ClassLake       = "lake"
	ClassPatch      = "patch"
)

// maxKeyLen is the S3 limit; the filesystem backend adopts it so a key that
// works on one backend works on the other.
const maxKeyLen = 1024

// PutOptions describes an upload.
type PutOptions struct {
	ContentType string
}

// ObjectInfo describes a stored object.
type ObjectInfo struct {
	Key         string
	Size        int64
	ModTime     time.Time
	ContentType string
}

// ListOptions controls a listing. Delimiter "/" groups keys below the prefix
// into Prefixes. Token is the NextToken of the previous page. Limit <= 0 means
// the backend default (1000).
type ListOptions struct {
	Delimiter string
	Token     string
	Limit     int
}

// ListResult is one page of a listing. NextToken is empty on the last page.
type ListResult struct {
	Objects   []ObjectInfo
	Prefixes  []string
	NextToken string
}

// PresignOp is the operation a presigned URL authorises.
type PresignOp string

const (
	PresignGet PresignOp = "GET"
	PresignPut PresignOp = "PUT"
)

// Store is the storage contract.
//
// Delete is idempotent: deleting a missing key returns nil, as S3 does, so a
// retried sweep never fails on its own earlier success.
type Store interface {
	Put(ctx context.Context, key string, r io.Reader, opts PutOptions) error
	Get(ctx context.Context, key string) (io.ReadCloser, ObjectInfo, error)
	Head(ctx context.Context, key string) (ObjectInfo, error)
	Delete(ctx context.Context, key string) error
	List(ctx context.Context, prefix string, opts ListOptions) (ListResult, error)
	Presign(ctx context.Context, key string, op PresignOp, ttl time.Duration) (string, error)
}

// ValidateKey rejects keys that are empty, absolute, contain a ".." segment, a
// backslash or a NUL, or exceed 1024 bytes. These are the shapes that escape a
// directory on the filesystem backend or are ambiguous on S3.
func ValidateKey(key string) error {
	if key == "" || len(key) > maxKeyLen {
		return ErrInvalidKey
	}
	if key[0] == '/' || strings.ContainsAny(key, "\\\x00") {
		return ErrInvalidKey
	}
	for _, seg := range strings.Split(key, "/") {
		if seg == ".." {
			return ErrInvalidKey
		}
	}
	return nil
}

// validatePrefix is ValidateKey for list prefixes: empty is allowed (list
// everything) and a trailing slash is normal.
func validatePrefix(prefix string) error {
	if prefix == "" {
		return nil
	}
	return ValidateKey(prefix)
}
