// Package repo is the internal content repository: approved package
// binaries stored immutably by SHA-256 on an objstore.Store. Quarantined
// payloads live under a separate quarantine/patch/ keyspace (quarantine.go)
// and are never served through Open, Head or Presign.
//
// Layout: patch/<sha[:2]>/<sha>, below tenants/<uuid>/ when the Repo is built
// with ForTenant. Content is addressed by its hash, so an object is written once
// and never changed; Repo deliberately has no Delete.
package repo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"time"

	"github.com/dataspace-security/dssone/internal/objstore"
	"github.com/google/uuid"
)

// Repo is the content repository for one namespace (the whole store, or one
// tenant when built with ForTenant).
type Repo struct{ st objstore.Store }

var shaRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// New opens a repository on the local-filesystem object store rooted at dir.
// It is the on-prem fallback and keeps the original constructor signature.
func New(dir string) (*Repo, error) {
	st, err := objstore.NewFS(dir)
	if err != nil {
		return nil, err
	}
	return &Repo{st: st}, nil
}

// NewWithStore builds a repository over an existing store.
func NewWithStore(st objstore.Store) *Repo { return &Repo{st: st} }

// ForTenant confines a repository to one tenant's keyspace
// (tenants/<uuid>/patch/...) on the shared store.
func ForTenant(root objstore.Store, tenant uuid.UUID) *Repo {
	return &Repo{st: objstore.NewTenantStore(root, tenant)}
}

// key maps a SHA-256 to its object key, rejecting anything that is not 64
// lowercase hex characters.
func key(sha string) (string, error) {
	if !shaRe.MatchString(sha) {
		return "", fmt.Errorf("invalid sha256")
	}
	return objstore.ClassPatch + "/" + sha[:2] + "/" + sha, nil
}

// hashObject streams a stored object through SHA-256.
func (r *Repo) hashObject(ctx context.Context, k string) (int64, string, error) {
	rc, _, err := r.st.Get(ctx, k)
	if err != nil {
		return 0, "", err
	}
	defer rc.Close()
	h := sha256.New()
	n, err := io.Copy(h, rc)
	if err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

// hashLocal returns the size and SHA-256 of a local file.
func hashLocal(path string) (int64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

// Publish copies a quarantined local file into the repository and re-verifies
// the hash of the STORED object. It is idempotent for identical content and
// refuses to overwrite different content under the same sha.
func (r *Repo) Publish(ctx context.Context, src, sha string, size int64) error {
	k, err := key(sha)
	if err != nil {
		return err
	}
	// Already present: identical content is a no-op, anything else is refused.
	switch _, herr := r.st.Head(ctx, k); {
	case herr == nil:
		n, h, err := r.hashObject(ctx, k)
		if err != nil {
			return fmt.Errorf("verify existing repository object %s: %w", sha, err)
		}
		if h == sha && n == size {
			return nil
		}
		return fmt.Errorf("repository object %s exists with different content", sha)
	case !errors.Is(herr, objstore.ErrNotFound):
		return herr
	}

	// Verify the source before it can become repository content.
	if n, h, err := hashLocal(src); err != nil {
		return err
	} else if h != sha || n != size {
		return fmt.Errorf("quarantined file no longer matches manifest (sha256 %s, size %d)", h, n)
	}

	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := r.st.Put(ctx, k, in, objstore.PutOptions{ContentType: "application/octet-stream"}); err != nil {
		return fmt.Errorf("store repository object: %w", err)
	}

	// Re-hash what the store actually holds; a bad copy is removed, never kept.
	n, h, err := r.hashObject(ctx, k)
	if err != nil {
		return fmt.Errorf("verify stored repository object: %w", err)
	}
	if h != sha || n != size {
		_ = r.st.Delete(ctx, k)
		return fmt.Errorf("stored object does not match manifest (sha256 %s, size %d); removed", h, n)
	}
	return nil
}

// Open streams a published object.
func (r *Repo) Open(ctx context.Context, sha string) (io.ReadCloser, objstore.ObjectInfo, error) {
	k, err := key(sha)
	if err != nil {
		return nil, objstore.ObjectInfo{}, err
	}
	return r.st.Get(ctx, k)
}

// Head describes a published object.
func (r *Repo) Head(ctx context.Context, sha string) (objstore.ObjectInfo, error) {
	k, err := key(sha)
	if err != nil {
		return objstore.ObjectInfo{}, err
	}
	return r.st.Head(ctx, k)
}

// Presign returns a time-limited GET URL for exactly one published object, or
// objstore.ErrPresignUnsupported on backends that cannot (the filesystem).
func (r *Repo) Presign(ctx context.Context, sha string, ttl time.Duration) (string, error) {
	k, err := key(sha)
	if err != nil {
		return "", err
	}
	return r.st.Presign(ctx, k, objstore.PresignGet, ttl)
}
