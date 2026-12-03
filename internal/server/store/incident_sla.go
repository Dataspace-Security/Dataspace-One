package store

import (
	"context"
	"errors"

	"github.com/dataspace-security/dssone/internal/server/slahours"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func slaHoursIn(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID) (slahours.Hours, error) {
	var h slahours.Hours
	err := tx.QueryRow(ctx, `
		select high_hours, medium_hours, low_hours from incident_sla where tenant_id = $1`, tenantID).
		Scan(&h.High, &h.Medium, &h.Low)
	if errors.Is(err, pgx.ErrNoRows) {
		return slahours.Default(), nil
	}
	return h, err
}

// IncidentSLA returns the windows and whether the workspace set them.
// A workspace with no row gets the defaults, and custom is false.
func (db *DB) IncidentSLA(ctx context.Context, tenantID uuid.UUID) (slahours.Hours, bool, error) {
	var h slahours.Hours
	custom := true
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		h, err = slaHoursIn(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `select exists (select 1 from incident_sla where tenant_id = $1)`, tenantID).Scan(&custom)
		return err
	})
	return h, custom, err
}

// SetIncidentSLA stores the windows. An incident already open keeps the time it was given.
func (db *DB) SetIncidentSLA(ctx context.Context, tenantID uuid.UUID, h slahours.Hours) error {
	h, err := slahours.Clean(h)
	if err != nil {
		return err
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into incident_sla (tenant_id, high_hours, medium_hours, low_hours)
			values ($1, $2, $3, $4)
			on conflict (tenant_id) do update set
				high_hours = excluded.high_hours,
				medium_hours = excluded.medium_hours,
				low_hours = excluded.low_hours`,
			tenantID, h.High, h.Medium, h.Low)
		return err
	})
}
