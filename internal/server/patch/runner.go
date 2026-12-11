package patch

import (
	"context"
	"fmt"
	"log/slog"
	"os"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// AcqRunnerNotImplemented is the cancel reason the server-side acquisition
// runner records on an approved request. The server has no path today that
// downloads, scans and signs packages into a bundle, so it must not claim it
// did: approved requests are carried to the acquisition zone and fulfilled
// there (FulfillAcquisitionRequest), not by this pass.
const AcqRunnerNotImplemented = "acquisition runner not implemented: no package was downloaded or scanned; fetch it in the acquisition zone (dssonectl acquire) and import the bundle"

// RunAcquisitionPass processes approved acquisition requests for all tenants.
func (s *Service) RunAcquisitionPass(ctx context.Context) error {
	// Air-gap is the default. The pass only runs when an operator has set
	// DLP_PATCH_ACQUIRE=1. Otherwise approved requests wait for the
	// acquisition zone.
	if os.Getenv("DLP_PATCH_ACQUIRE") != "1" {
		return nil
	}
	var tenants []uuid.UUID
	if err := s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select coalesce(array_agg(distinct tenant_id), '{}') from patch_acquisition_requests
			where state = $1`, string(AcqRequestApproved)).Scan(&tenants)
	}); err != nil {
		return fmt.Errorf("acquisition: list tenants: %w", err)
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
			slog.Warn("patch acquisition: tenant pass failed", "tenant", t, "err", err)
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
			slog.Warn("patch acquisition: request failed", "tenant", tenantID, "request", req.RequestID, "err", err)
		}
	}
	return nil
}

// fulfillRequest handles one approved acquisition request. The server cannot
// download, virus-scan and sign packages itself, so rather than record a
// bundle, "clean" evidence or a transfer receipt for work that never happened,
// it closes the request with a reason that says so. No bundle, evidence or
// receipt is written.
func (s *Service) fulfillRequest(ctx context.Context, tenantID uuid.UUID, req AcquisitionRequest) (AcquisitionRequest, error) {
	slog.Warn("patch acquisition: DLP_PATCH_ACQUIRE=1 but the server-side runner is not implemented; failing the request",
		"tenant", tenantID, "request", req.RequestID)
	return s.CancelAcquisitionRequest(ctx, tenantID, "system:acq-runner", req.RequestID, AcqRunnerNotImplemented)
}
