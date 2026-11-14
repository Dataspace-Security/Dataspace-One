package preflight

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/dataspace-security/dssone/internal/objstore"
	"github.com/dataspace-security/dssone/internal/patch/repo"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/jackc/pgx/v5"
)

// The storage checks. Each writes a canary under the reserved preflightTenant
// namespace, deletes it on every path, and reports only sizes, timings and the
// backend's name -- never the payload and never a presigned URL (a bearer
// credential).

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, err
	}
	return b, nil
}

// presignDetail turns a Presign result into report text without keeping the URL.
func presignDetail(err error) (string, error) {
	switch {
	case err == nil:
		return "presign ok", nil
	case errors.Is(err, objstore.ErrPresignUnsupported):
		return "presign unsupported (filesystem)", nil
	default:
		return "", err
	}
}

// objectStoreCheck round-trips a canary through the object store: Put, Head,
// Get, Open (when a sealer is set), Presign, Delete.
func objectStoreCheck(ctx context.Context, st objstore.Store, name string, sealer pki.Sealer) (c Check) {
	if st == nil {
		return Check{Name: "object store", OK: true, Skipped: true, Detail: "no object store configured"}
	}
	if name == "" {
		name = "object store"
	}
	started := time.Now()
	fail := func(step string, err error) Check {
		return Check{Name: "object store", Detail: fmt.Sprintf("%s: %s failed: %v", name, step, err)}
	}

	random, err := randomBytes(32)
	if err != nil {
		return fail("generate canary", err)
	}
	suffix, err := randomBytes(8)
	if err != nil {
		return fail("generate canary", err)
	}
	marker := append(random, []byte("dssone-preflight-canary")...)

	payload := marker
	if sealer != nil {
		if payload, err = sealer.Seal(ctx, marker); err != nil {
			return fail("seal canary", errors.New("the key could not seal"))
		}
	}

	ts := objstore.NewTenantStore(st, preflightTenant)
	key := ts.Key(objstore.ClassReport, "preflight-canary-"+hex.EncodeToString(suffix))
	// Runs on every path, including a failed Put that left a partial object. A
	// context that survives cancellation so an interrupted run still cleans up.
	defer func() {
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if derr := ts.Delete(dctx, key); derr != nil && c.OK {
			c = fail("delete canary", derr)
		}
	}()

	if err := ts.Put(ctx, key, bytes.NewReader(payload), objstore.PutOptions{ContentType: "application/octet-stream"}); err != nil {
		return fail("put", err)
	}
	info, err := ts.Head(ctx, key)
	if err != nil {
		return fail("head", err)
	}
	if info.Size != int64(len(payload)) {
		return fail("head", fmt.Errorf("size %d, wrote %d", info.Size, len(payload)))
	}
	rc, _, err := ts.Get(ctx, key)
	if err != nil {
		return fail("get", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		return fail("get", err)
	}
	if !bytes.Equal(got, payload) {
		return fail("get", errors.New("the bytes read back differ from the bytes written"))
	}
	if sealer != nil {
		// The reason is deliberately omitted; see sealedValuesCheck.
		opened, err := sealer.Open(ctx, got)
		if err != nil {
			return fail("open sealed canary", errors.New("it will not open under this key"))
		}
		if !bytes.Equal(opened, marker) {
			return fail("open sealed canary", errors.New("it opened to different bytes"))
		}
	}
	_, perr := ts.Presign(ctx, key, objstore.PresignGet, time.Minute)
	ps, err := presignDetail(perr)
	if err != nil {
		return fail("presign", err)
	}

	what := "sealed canary round-tripped"
	if sealer == nil {
		what = "canary round-tripped; sealed canary skipped: DLP_CA_KEK not set"
	}
	return Check{Name: "object store", OK: true, Detail: fmt.Sprintf("%s: %s (%d bytes); %s; %s",
		name, what, len(payload), ps, time.Since(started).Round(time.Millisecond))}
}

// patchRepoCheck publishes a canary through repo.Publish, reads it back through
// the repository and re-hashes it, then removes it through the underlying
// TenantStore (Repo deliberately has no Delete).
func patchRepoCheck(ctx context.Context, st objstore.Store, name string) (c Check) {
	if st == nil {
		return Check{Name: "patch repository", OK: true, Skipped: true, Detail: "no patch repository configured"}
	}
	if name == "" {
		name = "patch repository"
	}
	started := time.Now()
	fail := func(step string, err error) Check {
		return Check{Name: "patch repository", Detail: fmt.Sprintf("%s: %s failed: %v", name, step, err)}
	}

	random, err := randomBytes(32)
	if err != nil {
		return fail("generate canary", err)
	}
	payload := append(random, []byte("dssone-preflight-patch-canary")...)
	sum := sha256.Sum256(payload)
	sha := hex.EncodeToString(sum[:])

	dir, err := os.MkdirTemp("", "dssone-preflight-")
	if err != nil {
		return fail("create temp dir", err)
	}
	defer os.RemoveAll(dir)
	src := filepath.Join(dir, "canary.bin")
	if err := os.WriteFile(src, payload, 0o600); err != nil {
		return fail("write temp file", err)
	}

	ts := objstore.NewTenantStore(st, preflightTenant)
	// The layout repo.key() uses: patch/<sha[:2]>/<sha>.
	key := ts.Key(objstore.ClassPatch, sha[:2]+"/"+sha)
	defer func() {
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if derr := ts.Delete(dctx, key); derr != nil && c.OK {
			c = fail("delete canary", derr)
		}
	}()

	r := repo.ForTenant(st, preflightTenant)
	if err := r.Publish(ctx, src, sha, int64(len(payload))); err != nil {
		return fail("publish", err)
	}
	info, err := r.Head(ctx, sha)
	if err != nil {
		return fail("head", err)
	}
	if info.Size != int64(len(payload)) {
		return fail("head", fmt.Errorf("size %d, wrote %d", info.Size, len(payload)))
	}
	rc, _, err := r.Open(ctx, sha)
	if err != nil {
		return fail("open", err)
	}
	h := sha256.New()
	_, err = io.Copy(h, rc)
	_ = rc.Close()
	if err != nil {
		return fail("open", err)
	}
	if hex.EncodeToString(h.Sum(nil)) != sha {
		return fail("open", errors.New("the stored bytes do not hash to the published sha256"))
	}
	_, perr := r.Presign(ctx, sha, time.Minute)
	ps, err := presignDetail(perr)
	if err != nil {
		return fail("presign", err)
	}
	return Check{Name: "patch repository", OK: true, Detail: fmt.Sprintf("%s: canary published and re-hashed; %s; %s",
		name, ps, time.Since(started).Round(time.Millisecond))}
}

// patchSigningKeyCheck loads the active patch bundle signing key the way the
// patch service does at start-up (internal/server/patch/signing.go).
func patchSigningKeyCheck(ctx context.Context, db *store.DB, sealer pki.Sealer) Check {
	var public, sealedPrivate []byte
	found := true
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select public, private from patch_signing_key
			where retired_at is null
			order by created_at desc
			limit 1`).Scan(&public, &sealedPrivate)
		if errors.Is(err, pgx.ErrNoRows) {
			found = false
			return nil
		}
		return err
	})
	if err != nil {
		return Check{Name: "patch signing key", Detail: "could not read patch_signing_key: " + err.Error()}
	}
	if !found {
		return Check{Name: "patch signing key", OK: true, Skipped: true,
			Detail: "no key minted yet; the first start mints one"}
	}
	if sealer == nil {
		return Check{Name: "patch signing key", OK: true, Skipped: true,
			Detail: "a key exists but DLP_CA_KEK is not set, so it cannot be opened"}
	}
	if _, err := pki.LoadSigningKey(ctx, public, sealedPrivate, sealer); err != nil {
		// The reason is deliberately omitted; see sealedValuesCheck.
		return Check{Name: "patch signing key",
			Detail: "the active patch signing key will not load under this process's key"}
	}
	return Check{Name: "patch signing key", OK: true, Detail: "the active key loads"}
}
