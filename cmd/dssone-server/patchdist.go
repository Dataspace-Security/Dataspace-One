package main

import (
	"context"
	"crypto/x509"
	"fmt"
	"strconv"
	"time"

	"github.com/dataspace-security/dssone/internal/objstore"
	"github.com/dataspace-security/dssone/internal/patch/acquire/authenticode"
	patchsvc "github.com/dataspace-security/dssone/internal/server/patch"
	"github.com/dataspace-security/dssone/internal/server/reportpack"
)

// Bounds for -patch-presign-ttl. A presigned URL is a bearer credential for one
// package object, so it is short-lived by default and capped.
const (
	minPatchPresignTTL = 30 * time.Second
	maxPatchPresignTTL = 15 * time.Minute
)

// patchDispatchInterval is how often the dispatcher turns pending patch targets
// into device commands. Fixed rather than a flag: a pass is cheap, replicas
// share one advisory lock, and a new flag would have to be documented.
const patchDispatchInterval = 30 * time.Second

// patchDelivery validates -patch-download-mode and -patch-presign-ttl at
// startup, so a typo is refused when the operator is looking rather than at the
// first device download. Empty values select the defaults (auto, 5m).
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
			return "", 0, fmt.Errorf("-patch-presign-ttl %q is not a duration (for example 5m): %w", cfg.patchPresignTTL, err)
		}
		if ttl < minPatchPresignTTL || ttl > maxPatchPresignTTL {
			return "", 0, fmt.Errorf("-patch-presign-ttl %s is outside %s..%s", ttl, minPatchPresignTTL, maxPatchPresignTTL)
		}
	}
	return mode, ttl, nil
}

// patchIntake validates -patch-max-bundle-bytes and loads
// -patch-vendor-roots-file at startup. An empty cap is the service default
// (2 GiB); an empty roots file leaves roots nil, i.e. the host's system roots.
// A roots file is added to the system roots, or used alone on a host that has
// no system store.
func patchIntake(cfg config) (maxBytes int64, roots *x509.CertPool, err error) {
	if cfg.patchMaxBundleBytes != "" {
		maxBytes, err = strconv.ParseInt(cfg.patchMaxBundleBytes, 10, 64)
		if err != nil || maxBytes <= 0 {
			return 0, nil, fmt.Errorf("-patch-max-bundle-bytes %q is not a positive number of bytes", cfg.patchMaxBundleBytes)
		}
	}
	if cfg.patchVendorRootsFile != "" {
		roots, err = authenticode.RootsWithPEM(cfg.patchVendorRootsFile)
		if err != nil {
			roots, err = authenticode.LoadRootsPEM(cfg.patchVendorRootsFile)
			if err != nil {
				return 0, nil, fmt.Errorf("-patch-vendor-roots-file: %w", err)
			}
		}
	}
	return maxBytes, roots, nil
}

// patchKeyAdapter lets the enrollment service pin the patch plane's signing
// public keys without importing it. A nil patch plane is simply not wired.
type patchKeyAdapter struct{ svc *patchsvc.Service }

func (a patchKeyAdapter) PatchPublicKeys(ctx context.Context) ([][]byte, error) {
	return a.svc.SigningPublicKeys(ctx)
}

// CurrentKeySeq lets enrollment tell a new device which patch-key rotation its
// delivered keys already reflect (enrollment.PatchKeySeqProvider).
func (a patchKeyAdapter) CurrentKeySeq(ctx context.Context) int64 {
	return a.svc.CurrentKeySeq(ctx)
}

// packSignerAdapter is the reportpack.PackSigner that signs generated
// compliance report packs with the patch plane's deployment Ed25519 key (G-83):
// one key, one thing to pin, and an auditor who already trusts the patch
// bundles can verify the packs without a second trust relationship. It is
// only constructed when the patch plane is up (main.go wires it there), so
// every call has a key to sign with.
type packSignerAdapter struct{ svc *patchsvc.Service }

var _ reportpack.PackSigner = packSignerAdapter{}

func (a packSignerAdapter) Sign(payload []byte) ([]byte, error) {
	sig, err := a.svc.SignManifest(payload)
	if err != nil {
		return nil, fmt.Errorf("sign report pack: %w", err)
	}
	return sig, nil
}

func (a packSignerAdapter) KeyID() string { return a.svc.SigningKeyID() }

func (a packSignerAdapter) PublicKey() []byte {
	return a.svc.SigningPublicKey()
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
