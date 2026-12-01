package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// G-86: the per-tenant HMAC key behind redacted report packs (0356).
//
// A tenant's redacted packs pseudonymise identities under one long-lived
// key, so a host keeps the same pseudonym across every pack the tenant
// generates. The key is 32 bytes, sealed under the deployment KEK exactly
// like a fingerprint salt, and minted on demand the first time the tenant
// asks for a redacted pack.

// ReportPackRedaction is the tenant's key record.
type ReportPackRedaction struct {
	TenantID uuid.UUID    `json:"-"`
	// KeySealed is the 32-byte key, sealed under the deployment key
	// (pki.Sealer). Never the plaintext.
	KeySealed []byte `json:"-"`
	CreatedAt time.Time
}

// GetReportPackRedaction returns the tenant's redaction key record, or
// ErrNoRows when the tenant has never redacted a pack.
func (db *DB) GetReportPackRedaction(ctx context.Context, tenantID uuid.UUID) (ReportPackRedaction, error) {
	var out ReportPackRedaction
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select key_sealed, created_at from report_pack_redaction where tenant_id = $1`,
			tenantID).Scan(&out.KeySealed, &out.CreatedAt)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ReportPackRedaction{}, ErrReportPackRedactionNotFound
	}
	if err != nil {
		return ReportPackRedaction{}, fmt.Errorf("store: report pack redaction key: %w", err)
	}
	out.TenantID = tenantID
	return out, nil
}

// ErrReportPackRedactionNotFound is a tenant with no redaction key yet.
var ErrReportPackRedactionNotFound = errors.New("store: no report pack redaction key")

// CreateReportPackRedaction mints the tenant's 32-byte redaction key, seals
// it, and stores it. The caller supplies the already-sealed bytes: the
// reportpack service owns the sealer, and sealing happens where the key is
// generated. The first writer wins: a concurrent request for the same
// tenant sees the existing key instead of minting a second.
func (db *DB) CreateReportPackRedaction(ctx context.Context, tenantID uuid.UUID, keySealed []byte) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into report_pack_redaction (tenant_id, key_sealed)
			values ($1, $2)
			on conflict (tenant_id) do nothing`, tenantID, keySealed)
		return err
	})
	if err != nil {
		return fmt.Errorf("store: create report pack redaction key: %w", err)
	}
	return nil
}
