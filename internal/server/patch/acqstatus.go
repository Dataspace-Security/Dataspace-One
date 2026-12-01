package patch

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/acqstatus"
	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// StaleAcquisitionAfter is the threshold after which missing status reports
// raise a stale acquisition alert (G-37, G-70: 8 days).
const StaleAcquisitionAfter = 8 * 24 * time.Hour

// AcquisitionReportRecord is one stored acquisition run report.
type AcquisitionReportRecord struct {
	ID           uuid.UUID        `json:"id"`
	Source       string           `json:"source"`
	Host         string           `json:"host"`
	StartedAt    string           `json:"started_at"`
	FinishedAt   string           `json:"finished_at"`
	Outcome      string           `json:"outcome"`
	Error        string           `json:"error,omitempty"`
	NewCount     int              `json:"new_count"`
	SkippedCount int              `json:"skipped_count"`
	BundleID     string           `json:"bundle_id,omitempty"`
	Report       acqstatus.Report `json:"report"`
	Verified     bool             `json:"verified"`
	KeyID        string           `json:"key_id,omitempty"`
	ReceivedAt   time.Time        `json:"received_at"`
}

// IngestAcquisitionStatus validates and records a signed (or unsigned) .status.json report.
func (s *Service) IngestAcquisitionStatus(ctx context.Context, tenantID uuid.UUID, actor string, raw []byte) (AcquisitionReportRecord, error) {
	var signed acqstatus.Signed
	var rep acqstatus.Report
	var verified bool
	var keyID string

	if err := json.Unmarshal(raw, &signed); err == nil && signed.Document != "" && signed.KeyID != "" {
		keys, kErr := s.trustedManifestKeys(ctx, tenantID)
		if kErr != nil {
			return AcquisitionReportRecord{}, kErr
		}
		r, vErr := acqstatus.Verify(signed, keys)
		if vErr != nil {
			s.emitAlert(ctx, tenantID, "patch.rejected_bundle",
				"Acquisition status report signature rejected", vErr.Error(), "/patches/imports")
			return AcquisitionReportRecord{}, errf(ErrForbidden, "%v", vErr)
		}
		rep = r
		verified = true
		keyID = signed.KeyID
	} else {
		if err := json.Unmarshal(raw, &rep); err != nil {
			return AcquisitionReportRecord{}, errf(ErrInvalid, "parse acquisition report: %v", err)
		}
		if rep.Source == "" {
			return AcquisitionReportRecord{}, errf(ErrInvalid, "acquisition report source is required")
		}
	}

	if rep.Outcome == "" {
		rep.Outcome = "ok"
	}
	repJSON, _ := json.Marshal(rep)
	id := store.NewID()
	now := s.now().UTC()
	rec := AcquisitionReportRecord{
		ID:           id,
		Source:       rep.Source,
		Host:         rep.Host,
		StartedAt:    rep.StartedAt,
		FinishedAt:   rep.FinishedAt,
		Outcome:      rep.Outcome,
		Error:        rep.Error,
		NewCount:     len(rep.New),
		SkippedCount: rep.Skipped,
		BundleID:     rep.BundleID,
		Report:       rep,
		Verified:     verified,
		KeyID:        keyID,
		ReceivedAt:   now,
	}

	if err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			insert into patch_acquisition_reports
				(id, tenant_id, source, host, started_at, finished_at, outcome, error,
				 new_count, skipped_count, bundle_id, report, verified, key_id, received_at)
			values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`,
			rec.ID, tenantID, rec.Source, rec.Host, rec.StartedAt, rec.FinishedAt, rec.Outcome, rec.Error,
			rec.NewCount, rec.SkippedCount, rec.BundleID, repJSON, rec.Verified, rec.KeyID, rec.ReceivedAt); err != nil {
			return err
		}
		return s.audit(ctx, tx, tenantID, ev{
			Actor: actor, Action: "patch.acquisition_report.ingest",
			ObjectType: "patch_acquisition_report", ObjectID: rec.ID.String(),
			Details: map[string]any{"source": rec.Source, "outcome": rec.Outcome, "verified": rec.Verified},
		})
	}); err != nil {
		return AcquisitionReportRecord{}, err
	}
	return rec, nil
}

func (s *Service) trustedManifestKeys(ctx context.Context, tenantID uuid.UUID) (map[string]ed25519.PublicKey, error) {
	keys, err := s.ListTrustedKeys(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	out := map[string]ed25519.PublicKey{}
	for _, k := range keys {
		if k.Status != "active" && k.Status != "" {
			continue
		}
		pub, pErr := manifest.ParsePublic(k.PublicKey)
		if pErr == nil {
			out[k.KeyID] = pub
		}
	}
	return out, nil
}

// ListAcquisitionReports returns recent acquisition reports and flags stale reporting (>8d).
func (s *Service) ListAcquisitionReports(ctx context.Context, tenantID uuid.UUID, limit int) ([]AcquisitionReportRecord, bool, error) {
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	var out []AcquisitionReportRecord
	err := s.db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, source, host, started_at, finished_at, outcome, error,
				new_count, skipped_count, bundle_id, report, verified, key_id, received_at
			from patch_acquisition_reports
			where tenant_id = $1
			order by received_at desc
			limit $2`, tenantID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var rec AcquisitionReportRecord
			var raw []byte
			if err := rows.Scan(&rec.ID, &rec.Source, &rec.Host, &rec.StartedAt, &rec.FinishedAt,
				&rec.Outcome, &rec.Error, &rec.NewCount, &rec.SkippedCount, &rec.BundleID,
				&raw, &rec.Verified, &rec.KeyID, &rec.ReceivedAt); err != nil {
				return err
			}
			_ = json.Unmarshal(raw, &rec.Report)
			out = append(out, rec)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, false, err
	}
	stale := len(out) > 0 && s.now().UTC().Sub(out[0].ReceivedAt) > StaleAcquisitionAfter
	return out, stale, nil
}

// SweepStaleAcquisition checks every tenant with acquisition reports and raises
// an alert when the most recent report is older than StaleAcquisitionAfter (8 days).
func (s *Service) SweepStaleAcquisition(ctx context.Context) error {
	var staleTenants []uuid.UUID
	cutoff := s.now().UTC().Add(-StaleAcquisitionAfter)
	err := s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select tenant_id from patch_acquisition_reports
			group by tenant_id
			having max(received_at) < $1`, cutoff)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var tid uuid.UUID
			if err := rows.Scan(&tid); err != nil {
				return err
			}
			staleTenants = append(staleTenants, tid)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	for _, tid := range staleTenants {
		s.emitAlert(ctx, tid, "patch.stale_acquisition",
			"Patch acquisition reports are stale (> 8 days)",
			fmt.Sprintf("No patch acquisition status report received in the last 8 days."),
			"/patches/imports")
	}
	return nil
}
