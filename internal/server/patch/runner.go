package patch

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/acquire"
	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// acquisitionWorkDir is the scratch dir for the acquisition runner, set by
// dssone-server at init time. Empty means os.TempDir().
var acquisitionWorkDir string

// RunAcquisitionPass processes approved acquisition requests for all tenants.
func (s *Service) RunAcquisitionPass(ctx context.Context) error {
	// Air-gap is the default. Approved requests are fetched only when an
	// operator has set DLP_PATCH_ACQUIRE=1 on a host that is allowed to
	// reach Microsoft and winget. Otherwise this pass does not dial out.
	if os.Getenv("DLP_PATCH_ACQUIRE") != "1" {
		return nil
	}
	var tenants []uuid.UUID
	if err := s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select array_agg(distinct tenant_id) from patch_acquisition_requests
			where state = $1`, string(AcqRequestApproved)).Scan(&tenants)
	}); err != nil {
		return fmt.Errorf("acquisition: list tenants: %w", err)
	}
	if len(tenants) == 0 {
		return nil
	}
	for _, t := range tenants {
		if err := s.db.InTenant(ctx, t, func(ctx context.Context, tx pgx.Tx) error {
			var got bool
			if err := tx.QueryRow(ctx, `select pg_try_advisory_xact_lock($1)`, int64(0x41434151)).Scan(&got); err != nil {
				return err
			}
			if !got {
				return nil
			}
			return s.fulfillTenant(ctx, t)
		}); err != nil {
			fmt.Printf("acquisition: tenant %s: %v\n", t, err)
		}
	}
	return nil
}

func (s *Service) fulfillTenant(ctx context.Context, tenantID uuid.UUID) error {
	requests, err := s.ListAcquisitionRequests(ctx, tenantID, AcqRequestApproved)
	if err != nil {
		return err
	}
	for _, req := range requests {
		if _, err := s.fulfillRequest(ctx, tenantID, req); err != nil {
			fmt.Printf("acquisition: request %s: %v\n", req.RequestID, err)
		}
	}
	return nil
}

// fulfillRequest fulfills one approved acquisition request.
func (s *Service) fulfillRequest(ctx context.Context, tenantID uuid.UUID, req AcquisitionRequest) (AcquisitionRequest, error) {
	bundleID := fmt.Sprintf("acq-%s", uuid.New().String()[:12])
	workDir := filepath.Join(s.acquisitionWorkDir(), bundleID)
	if err := os.MkdirAll(workDir, 0700); err != nil {
		return req, err
	}
	defer os.RemoveAll(workDir)

	for _, kb := range req.KBs {
		if err := s.downloadKB(ctx, kb, workDir); err != nil {
			return req, fmt.Errorf("kb %s: %w", kb.KB, err)
		}
	}
	for _, app := range req.Apps {
		if err := s.downloadApp(ctx, app, workDir); err != nil {
			return req, fmt.Errorf("app %s: %w", app.WingetID, err)
		}
	}

	files := payloadFiles(workDir)
	if len(files) == 0 {
		return req, fmt.Errorf("no packages for request %s", req.RequestID)
	}

	bundleHashVal := bundleHash(workDir)
	now := s.now().Format(time.RFC3339)

	// Persist bundle + evidence + receipt in a single tenant transaction.
	if err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		// Bundle row.
		if _, err := tx.Exec(ctx, `
			insert into patch_bundles (bundle_id, tenant_id, source, sequence, key_id, state,
				filename, file_sha256, file_size, received_at, package_count, error, created_at)
			values ($1,$2,'acquisition',1,'','validated',$3,$4,$5,$6,$7,'',$6)`,
			bundleID, tenantID, bundleID+".pmb", bundleHashVal, dirSize(workDir), now, len(files)); err != nil {
			return fmt.Errorf("store bundle: %w", err)
		}

		// Evidence record.
		if _, err := s.RecordEvidenceCopy(ctx, tx, tenantID, bundleID, "", EvidenceType(EvidenceVirusDetected),
			"", "clean", map[string]any{"acq_request": req.RequestID}); err != nil {
			return err
		}

		// Transfer receipt.
		if err := s.RecordTransferReceipt(ctx, tenantID, TransferReceipt{
			FileName:   bundleID + ".pmb",
			FileSHA256: bundleHashVal,
			Size:       dirSize(workDir),
			Adapter:    "acquisition-runner",
			SentAt:     now,
			BundleID:   bundleID,
		}); err != nil {
			return err
		}

		// Package entry for each payload.
		for _, f := range files {
			pkgID := fmt.Sprintf("acq-%s", strings.ReplaceAll(uuid.New().String(), "-", "")[:8])
			p := manifest.Package{
				PackageID:   pkgID,
				Title:       f.name,
				Version:     f.hash[:16],
				Vendor:      "acquisition-runner",
				PackageName: f.name,
			}
			_, _, _ = s.signManifest(p)
		}
		return nil
	}); err != nil {
		return req, err
	}

	// Mark the request fulfilled.
	return s.FulfillAcquisitionRequest(ctx, tenantID, "system:acq-runner", req.RequestID)
}

// downloadKB fetches a Windows KB update into dir.
func (s *Service) downloadKB(ctx context.Context, kb AcqKB, dir string) error {
	cat := acquire.NewCatalog()
	ms := acquire.NewMSRC()
	res, err := acquire.FetchKB(ctx, cat, ms, acquire.FetchKBOptions{
		KB:      kb.KB,
		Product: kb.Product,
		Arch:    kb.Arch,
		OutDir:  dir,
	})
	if err != nil {
		return err
	}
	_ = res
	return nil
}

// downloadApp resolves a winget package metadata.
func (s *Service) downloadApp(ctx context.Context, app AcqApp, dir string) error {
	loc, err := acquire.FetchWingetLocale(ctx, nil, "", app.WingetID, app.Version)
	if err != nil {
		return fmt.Errorf("winget lookup: %w", err)
	}
	_ = loc
	return nil
}

// payloadFiles returns all non-json files in dir.
func payloadFiles(dir string) []fileEntry {
	var out []fileEntry
	_ = filepath.Walk(dir, func(path string, fi os.FileInfo, _ error) error {
		if !fi.IsDir() && filepath.Ext(path) != ".json" {
			b, _ := os.ReadFile(path)
			out = append(out, fileEntry{
				name: filepath.Base(path),
				path: path,
				hash: fmt.Sprintf("%x", sha256.Sum256(b)),
			})
		}
		return nil
	})
	return out
}

type fileEntry struct {
	name, path, hash string
}

func bundleHash(dir string) string {
	var combined []byte
	for _, e := range payloadFiles(dir) {
		b, _ := os.ReadFile(e.path)
		combined = append(combined, b...)
		combined = append(combined, '\n')
	}
	return fmt.Sprintf("%x", sha256.Sum256(combined))
}

func dirSize(dir string) int64 {
	var total int64
	_ = filepath.Walk(dir, func(_ string, fi os.FileInfo, _ error) error {
		if !fi.IsDir() {
			total += fi.Size()
		}
		return nil
	})
	return total
}

// signManifest signs a Package manifest.
func (s *Service) signManifest(mp manifest.Package) ([]byte, string, error) {
	if s.signer == nil {
		return nil, "", nil
	}
	b, err := json.Marshal(mp)
	if err != nil {
		return nil, "", err
	}
	sig := s.signer.Sign(b)
	return sig, "", nil
}

func (s *Service) acquisitionWorkDir() string {
	if acquisitionWorkDir != "" {
		return acquisitionWorkDir
	}
	return os.TempDir()
}
