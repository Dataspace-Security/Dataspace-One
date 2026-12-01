package repo

// Quarantined (not yet approved) package payloads on the object store.
//
// Intake runs on whichever replica received the upload, but approval may run
// on any other, so a payload waiting for review is put under the quarantine
// class (quarantine/patch/<attempt>/<base>) of the SAME tenant-confined store
// the repository uses. None of Open, Head or Presign can reach these keys:
// they only accept a SHA-256 and map it under patch/, so quarantined content
// is never served to a device. Publish copies a quarantine object into the
// repository after re-hashing it; the quarantine object is then deleted.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/dataspace-security/dssone/internal/objstore"
)

// QuarantinePrefix starts every quarantine object key this package writes.
const QuarantinePrefix = objstore.ClassQuarantine + "/patch/"

var (
	attemptRe = regexp.MustCompile(`^[A-Za-z0-9-]{1,80}$`)
	baseRe    = regexp.MustCompile(`^[A-Za-z0-9._-]{1,200}$`)
)

// IsQuarantineKey reports whether ref is a quarantine object key (as stored in
// patch_packages.quarantine_path) rather than a local file path.
func IsQuarantineKey(ref string) bool { return strings.HasPrefix(ref, QuarantinePrefix) }

// QuarantineKey builds the object key for one payload of one intake attempt.
func QuarantineKey(attempt, base string) (string, error) {
	if !attemptRe.MatchString(attempt) || !baseRe.MatchString(base) || base == "." || base == ".." {
		return "", errors.New("invalid quarantine key")
	}
	return QuarantinePrefix + attempt + "/" + base, nil
}

func checkQuarantineKey(k string) error {
	rest, ok := strings.CutPrefix(k, QuarantinePrefix)
	if !ok {
		return errors.New("not a quarantine key")
	}
	attempt, base, ok := strings.Cut(rest, "/")
	if !ok {
		return errors.New("not a quarantine key")
	}
	_, err := QuarantineKey(attempt, base)
	return err
}

// QuarantinePut stores a local payload file under key.
func (r *Repo) QuarantinePut(ctx context.Context, key, src string) error {
	if err := checkQuarantineKey(key); err != nil {
		return err
	}
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := r.st.Put(ctx, key, f, objstore.PutOptions{ContentType: "application/octet-stream"}); err != nil {
		return fmt.Errorf("store quarantined payload: %w", err)
	}
	return nil
}

// QuarantineOpen streams a quarantined payload (for publishing only).
func (r *Repo) QuarantineOpen(ctx context.Context, key string) (io.ReadCloser, objstore.ObjectInfo, error) {
	if err := checkQuarantineKey(key); err != nil {
		return nil, objstore.ObjectInfo{}, err
	}
	return r.st.Get(ctx, key)
}

// QuarantineDelete removes a quarantined payload. Deleting a missing key is
// not an error.
func (r *Repo) QuarantineDelete(ctx context.Context, key string) error {
	if err := checkQuarantineKey(key); err != nil {
		return err
	}
	return r.st.Delete(ctx, key)
}

// QuarantineMove copies a quarantined payload to a .purged/ key and deletes
// the original. The content is preserved under a new object-store key for
// evidence retention.
func (r *Repo) QuarantineMove(ctx context.Context, key, tmpDir string) error {
	rc, info, err := r.QuarantineOpen(ctx, key)
	if err != nil {
		return err
	}
	defer rc.Close()

	if err := os.MkdirAll(tmpDir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(tmpDir, "purge-quarantine-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := io.Copy(tmp, io.LimitReader(rc, info.Size+1)); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	rest, ok := strings.CutPrefix(key, QuarantinePrefix)
	if !ok {
		return errors.New("not a quarantine key")
	}
	purgedKey := QuarantinePrefix + ".purged/" + rest

	pf, err := os.Open(tmpPath)
	if err != nil {
		return err
	}
	defer pf.Close()
	if err := r.st.Put(ctx, purgedKey, pf, objstore.PutOptions{ContentType: "application/octet-stream"}); err != nil {
		return err
	}
	return r.st.Delete(ctx, key)
}

// PublishQuarantined copies a quarantine object into the repository: it is
// downloaded to a scratch file in tmpDir and published with Publish, which
// re-hashes both the source and the stored object. Already-published content
// (same sha) is a no-op that does not need the quarantine object.
func (r *Repo) PublishQuarantined(ctx context.Context, key, sha string, size int64, tmpDir string) error {
	if _, err := r.Head(ctx, sha); err == nil {
		return r.Publish(ctx, "", sha, size)
	} else if !errors.Is(err, objstore.ErrNotFound) {
		return err
	}
	rc, _, err := r.QuarantineOpen(ctx, key)
	if err != nil {
		return fmt.Errorf("open quarantined payload: %w", err)
	}
	defer rc.Close()
	if err := os.MkdirAll(tmpDir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(tmpDir, "publish-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, io.LimitReader(rc, size+1)); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return r.Publish(ctx, tmp.Name(), sha, size)
}
