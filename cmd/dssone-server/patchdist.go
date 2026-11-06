package main

import (
	"context"
	"fmt"
	"time"

	"github.com/dataspace-security/dssone/internal/objstore"
	patchsvc "github.com/dataspace-security/dssone/internal/server/patch"
)

// Bounds for -patch-presign-ttl. A presigned URL is a bearer credential for one
// package object, so it is short-lived by default and capped.
const (
	minPatchPresignTTL = time.Minute
	maxPatchPresignTTL = time.Hour
)

// patchDispatchInterval is how often the dispatcher turns pending patch targets
// into device commands. Fixed rather than a flag: a pass is cheap, replicas
// share one advisory lock, and a new flag would have to be documented.
const patchDispatchInterval = 30 * time.Second

// patchDelivery validates -patch-download-mode and -patch-presign-ttl at
// startup, so a typo is refused when the operator is looking rather than at the
// first device download. Empty values select the defaults (auto, 10m).
func patchDelivery(cfg config) (mode string, ttl time.Duration, err error) {
	mode = cfg.patchDownloadMode
	if mode == "" {
		mode = patchsvc.DownloadAuto
	}
	switch mode {
	case patchsvc.DownloadAuto, patchsvc.DownloadPresigned, patchsvc.DownloadStream:
	default:
		return "", 0, fmt.Errorf("-patch-download-mode %q is not valid (use auto, presigned or stream)", mode)
	}

	ttl = patchsvc.DefaultPresignTTL
	if cfg.patchPresignTTL != "" {
		ttl, err = time.ParseDuration(cfg.patchPresignTTL)
		if err != nil {
			return "", 0, fmt.Errorf("-patch-presign-ttl %q is not a duration (for example 10m): %w", cfg.patchPresignTTL, err)
		}
		if ttl < minPatchPresignTTL || ttl > maxPatchPresignTTL {
			return "", 0, fmt.Errorf("-patch-presign-ttl %s is outside %s..%s", ttl, minPatchPresignTTL, maxPatchPresignTTL)
		}
	}
	return mode, ttl, nil
}

// patchKeyAdapter lets the enrollment service pin the patch plane's signing
// public keys without importing it. A nil patch plane is simply not wired.
type patchKeyAdapter struct{ svc *patchsvc.Service }

func (a patchKeyAdapter) PatchPublicKeys(ctx context.Context) ([][]byte, error) {
	return a.svc.SigningPublicKeys(ctx)
}

// patchContentStore picks where approved package content lives: the configured
// object store (S3 for the hosted service, or the fs object store) when there
// is one, else a filesystem store rooted at -patch-repo-dir, which keeps an
// on-premises install working with only that flag. The name is for the log.
func patchContentStore(cfg config, objStore objstore.Store) (objstore.Store, string, error) {
	if objStore != nil {
		backend := cfg.objectStoreBackend
		if backend == "" {
			backend = objstore.BackendFS
		}
		return objStore, "objectstore:" + backend, nil
	}
	st, err := objstore.NewFS(cfg.patchRepoDir)
	if err != nil {
		return nil, "", err
	}
	return st, "fs:" + cfg.patchRepoDir, nil
}
