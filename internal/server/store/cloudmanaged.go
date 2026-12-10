package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Provider-managed updates (0612).

// ManagedServiceRow is one stored managed service; Data is the
// cloud.ManagedService document.
type ManagedServiceRow struct {
	Provider   string          `json:"provider"`
	ResourceID string          `json:"resource_id"`
	Kind       string          `json:"kind"`
	Name       string          `json:"name"`
	Region     string          `json:"region"`
	Data       json.RawMessage `json:"data"`
	ReadAt     time.Time       `json:"read_at"`
}

// ReplaceManagedServices replaces one provider's managed services.
func (db *DB) ReplaceManagedServices(ctx context.Context, tenantID uuid.UUID, provider string, rows []ManagedServiceRow, at time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `delete from cloud_managed_services where provider = $1`, provider); err != nil {
			return err
		}
		for _, r := range rows {
			if _, err := tx.Exec(ctx, `
				insert into cloud_managed_services (tenant_id, provider, resource_id, kind, name, region, data, read_at)
				values ($1, $2, $3, $4, $5, $6, $7, $8) on conflict do nothing`,
				tenantID, provider, r.ResourceID, r.Kind, r.Name, r.Region, r.Data, at); err != nil {
				return err
			}
		}
		return nil
	})
}

// ListManagedServices lists every provider's managed services.
func (db *DB) ListManagedServices(ctx context.Context, tenantID uuid.UUID) ([]ManagedServiceRow, error) {
	out := []ManagedServiceRow{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select provider, resource_id, kind, name, region, data, read_at from cloud_managed_services
			order by provider, kind, name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r ManagedServiceRow
			if err := rows.Scan(&r.Provider, &r.ResourceID, &r.Kind, &r.Name, &r.Region, &r.Data, &r.ReadAt); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// ManagedService reads one stored managed service.
func (db *DB) ManagedService(ctx context.Context, tenantID uuid.UUID, provider, resourceID string) (ManagedServiceRow, error) {
	var r ManagedServiceRow
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `select provider, resource_id, kind, name, region, data, read_at from cloud_managed_services
			where provider = $1 and resource_id = $2`, provider, resourceID).
			Scan(&r.Provider, &r.ResourceID, &r.Kind, &r.Name, &r.Region, &r.Data, &r.ReadAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrContainerNotFound
		}
		return err
	})
	return r, err
}

// MaintenanceRequest is an "apply now" waiting for, or decided by, a
// second person.
type MaintenanceRequest struct {
	ID             uuid.UUID       `json:"id"`
	Provider       string          `json:"provider"`
	ResourceID     string          `json:"resource_id"`
	Action         string          `json:"action"`
	Service        json.RawMessage `json:"service"`
	Reason         string          `json:"reason"`
	State          string          `json:"state"`
	RequestedBy    uuid.UUID       `json:"requested_by"`
	RequestedEmail string          `json:"requested_email"`
	DecidedBy      *uuid.UUID      `json:"decided_by,omitempty"`
	DecidedEmail   string          `json:"decided_email,omitempty"`
	Result         string          `json:"result,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
	DecidedAt      *time.Time      `json:"decided_at,omitempty"`
}

// ErrMaintenancePending is a second pending request for the same action.
var ErrMaintenancePending = errors.New("store: that maintenance is already waiting for approval")

// CreateMaintenanceRequest files a pending request.
func (db *DB) CreateMaintenanceRequest(ctx context.Context, tenantID uuid.UUID, m MaintenanceRequest) error {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into cloud_maintenance_requests (tenant_id, id, provider, resource_id, action, service, reason, state, requested_by, requested_email)
			values ($1, $2, $3, $4, $5, $6, $7, 'pending', $8, $9)`,
			tenantID, m.ID, m.Provider, m.ResourceID, m.Action, m.Service, m.Reason, m.RequestedBy, m.RequestedEmail)
		return err
	})
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" && strings.Contains(pe.ConstraintName, "pending") {
		return ErrMaintenancePending
	}
	return err
}

const mreqCols = `id, provider, resource_id, action, service, reason, state, requested_by, requested_email, decided_by, decided_email, result, created_at, decided_at`

func scanMReq(row pgx.Row, m *MaintenanceRequest) error {
	return row.Scan(&m.ID, &m.Provider, &m.ResourceID, &m.Action, &m.Service, &m.Reason, &m.State, &m.RequestedBy, &m.RequestedEmail,
		&m.DecidedBy, &m.DecidedEmail, &m.Result, &m.CreatedAt, &m.DecidedAt)
}

// ListMaintenanceRequests lists requests, pending first.
func (db *DB) ListMaintenanceRequests(ctx context.Context, tenantID uuid.UUID) ([]MaintenanceRequest, error) {
	out := []MaintenanceRequest{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+mreqCols+` from cloud_maintenance_requests order by (state = 'pending') desc, created_at desc limit 500`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var m MaintenanceRequest
			if err := scanMReq(rows, &m); err != nil {
				return err
			}
			out = append(out, m)
		}
		return rows.Err()
	})
	return out, err
}

// ErrNotPending is a decision on a request that is no longer pending.
var ErrNotPending = errors.New("store: the request is no longer pending")

// ClaimMaintenanceRequest moves a pending request to its decided state in
// one locked update, so two approvers cannot both apply it. state is
// applied (the caller then calls the provider and records the result with
// FinishMaintenanceRequest), or rejected.
func (db *DB) ClaimMaintenanceRequest(ctx context.Context, tenantID, id, by uuid.UUID, email, state string, at time.Time) (MaintenanceRequest, error) {
	var m MaintenanceRequest
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := scanMReq(tx.QueryRow(ctx, `
			update cloud_maintenance_requests set state = $2, decided_by = $3, decided_email = $4, decided_at = $5
			where id = $1 and state = 'pending' returning `+mreqCols, id, state, by, email, at), &m)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotPending
		}
		return err
	})
	return m, err
}

// FinishMaintenanceRequest records what the provider answered.
func (db *DB) FinishMaintenanceRequest(ctx context.Context, tenantID, id uuid.UUID, state, result string) error {
	if len(result) > 500 {
		result = result[:500]
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update cloud_maintenance_requests set state = $2, result = $3 where id = $1`, id, state, result)
		return err
	})
}

// MaintenanceRequestByID reads one request.
func (db *DB) MaintenanceRequestByID(ctx context.Context, tenantID, id uuid.UUID) (MaintenanceRequest, error) {
	var m MaintenanceRequest
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := scanMReq(tx.QueryRow(ctx, `select `+mreqCols+` from cloud_maintenance_requests where id = $1`, id), &m)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrContainerNotFound
		}
		return err
	})
	return m, err
}
