package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// MonitoringExclusions returns what the tenant's agents must not watch
// (PRD 38, 0442). No row, or an empty document, is an empty scope.
func (db *DB) MonitoringExclusions(ctx context.Context, tenantID uuid.UUID) (policy.MonitoringScope, error) {
	var (
		scope policy.MonitoringScope
		raw   []byte
	)
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select monitoring_exclusions from tenant_privacy_settings where tenant_id = $1`, tenantID,
		).Scan(&raw)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	if err != nil {
		return scope, fmt.Errorf("store: monitoring exclusions: %w", err)
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &scope); err != nil {
			return policy.MonitoringScope{}, fmt.Errorf("store: monitoring exclusions: %w", err)
		}
	}
	return scope, nil
}

// SetMonitoringExclusions replaces the tenant's scope. The caller has
// normalised it (policy.MonitoringScope.Normalise).
func (db *DB) SetMonitoringExclusions(ctx context.Context, tenantID uuid.UUID, scope policy.MonitoringScope, by *uuid.UUID, now time.Time) error {
	raw, err := json.Marshal(scope)
	if err != nil {
		return fmt.Errorf("store: set monitoring exclusions: %w", err)
	}
	err = db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into tenant_privacy_settings (tenant_id, monitoring_exclusions, updated_by, updated_at)
			values ($1, $2, $3, $4)
			on conflict (tenant_id) do update
			set monitoring_exclusions = excluded.monitoring_exclusions,
			    updated_by = excluded.updated_by,
			    updated_at = excluded.updated_at`,
			tenantID, raw, by, now)
		return err
	})
	if err != nil {
		return fmt.Errorf("store: set monitoring exclusions: %w", err)
	}
	return nil
}
