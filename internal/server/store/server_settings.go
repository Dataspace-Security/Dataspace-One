package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ServerSettings is the server-wide configuration stored per tenant.
type ServerSettings struct {
	TenantID           uuid.UUID `json:"tenant_id"`
	InstanceName       string    `json:"instance_name"`
	ConsoleName        string    `json:"console_name"`
	SigningKeyLabel    string    `json:"signing_key_label"`
	CAKeyLabel         string    `json:"ca_key_label"`
	ObjectStoreBackend string    `json:"object_store_backend"`
	ObjectStoreBucket  string    `json:"object_store_bucket"`
	IntakeMode         string    `json:"intake_mode"`
	IntakeBatchMax     int       `json:"intake_batch_max"`
	HSTSEnabled        bool      `json:"hsts_enabled"`
	HSTSMaxAge         int       `json:"hsts_max_age"`
	MFARequired        string    `json:"mfa_required"`
	EgressLockEnabled  bool      `json:"egress_lock_enabled"`
	// FailClosedBlocking makes a blocking policy deny when the agent's
	// decision budget runs out. The kernel timeout still allows. A workspace
	// with no saved row stays off (ADR-0004).
	FailClosedBlocking bool      `json:"fail_closed_blocking"`
	BackupRetention    int       `json:"backup_retention"`
	UpdatedAt          time.Time `json:"updated_at"`
}

// ServerSettings returns the server settings for a tenant, or a zero-value
// struct with defaults when none have been stored yet.
func (db *DB) ServerSettings(ctx context.Context, tenantID uuid.UUID) (ServerSettings, error) {
	var s ServerSettings
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select tenant_id, instance_name, console_name,
			       signing_key_label, ca_key_label,
			       object_store_backend, object_store_bucket,
			       intake_mode, intake_batch_max,
			       hsts_enabled, hsts_max_age, mfa_required,
			       egress_lock_enabled, fail_closed_blocking, backup_retention,
			       updated_at
			from server_settings
			where tenant_id = $1`,
			tenantID,
		).Scan(
			&s.TenantID, &s.InstanceName, &s.ConsoleName,
			&s.SigningKeyLabel, &s.CAKeyLabel,
			&s.ObjectStoreBackend, &s.ObjectStoreBucket,
			&s.IntakeMode, &s.IntakeBatchMax,
			&s.HSTSEnabled, &s.HSTSMaxAge, &s.MFARequired,
			&s.EgressLockEnabled, &s.FailClosedBlocking, &s.BackupRetention,
			&s.UpdatedAt,
		)
		if errors.Is(err, pgx.ErrNoRows) {
			s.FailClosedBlocking = false
			return nil
		}
		return err
	})
	if err != nil {
		return ServerSettings{}, fmt.Errorf("store: server settings: %w", err)
	}
	return s, nil
}

// PutServerSettings upserts the server settings for a tenant.
func (db *DB) PutServerSettings(ctx context.Context, tenantID uuid.UUID, s ServerSettings, by *uuid.UUID, now time.Time) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into server_settings
			    (tenant_id, instance_name, console_name,
			     signing_key_label, ca_key_label,
			     object_store_backend, object_store_bucket,
			     intake_mode, intake_batch_max,
			     hsts_enabled, hsts_max_age, mfa_required,
			     egress_lock_enabled, fail_closed_blocking, backup_retention,
			     updated_by, updated_at)
			values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
			on conflict (tenant_id) do update
			set instance_name       = excluded.instance_name,
			    console_name        = excluded.console_name,
			    signing_key_label   = excluded.signing_key_label,
			    ca_key_label        = excluded.ca_key_label,
			    object_store_backend = excluded.object_store_backend,
			    object_store_bucket  = excluded.object_store_bucket,
			    intake_mode         = excluded.intake_mode,
			    intake_batch_max    = excluded.intake_batch_max,
			    hsts_enabled        = excluded.hsts_enabled,
			    hsts_max_age        = excluded.hsts_max_age,
			    mfa_required        = excluded.mfa_required,
			    egress_lock_enabled = excluded.egress_lock_enabled,
			    fail_closed_blocking = excluded.fail_closed_blocking,
			    backup_retention    = excluded.backup_retention,
			    updated_by          = excluded.updated_by,
			    updated_at          = excluded.updated_at`,
			tenantID, s.InstanceName, s.ConsoleName,
			s.SigningKeyLabel, s.CAKeyLabel,
			s.ObjectStoreBackend, s.ObjectStoreBucket,
			s.IntakeMode, s.IntakeBatchMax,
			s.HSTSEnabled, s.HSTSMaxAge, s.MFARequired,
			s.EgressLockEnabled, s.FailClosedBlocking, s.BackupRetention,
			by, now,
		)
		return err
	})
	if err != nil {
		return fmt.Errorf("store: put server settings: %w", err)
	}
	return nil
}

// KeyInfo describes a key the deployment holds.
type KeyInfo struct {
	Label string `json:"label"`
	Kind  string `json:"kind"` // "signing" or "ca"
}

// KeyLabels returns the labels of the signing and CA keys a tenant holds.
func KeyLabels(ctx context.Context, sealer pki.Sealer, bundleSvc interface {
	EnsureSigningKey(context.Context, uuid.UUID) (SigningKeyRecord, error)
}, tenantID uuid.UUID) ([]KeyInfo, error) {
	var keys []KeyInfo
	if sealer != nil {
		if sn, ok := sealer.(interface{ KeyName() string }); ok {
			keys = append(keys, KeyInfo{Label: sn.KeyName(), Kind: "ca"})
		}
	}
	if bundleSvc != nil {
		if record, err := bundleSvc.EnsureSigningKey(ctx, tenantID); err == nil && record.ID != uuid.Nil {
			_ = record
			keys = append(keys, KeyInfo{Label: fmt.Sprintf("signing:%s", tenantID[:8]), Kind: "signing"})
		}
	}
	return keys, nil
}
