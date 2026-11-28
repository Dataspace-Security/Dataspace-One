package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// What the platform operator sees of a workspace: its commercial and lifecycle
// facts, never its security data. Every read here is system-scoped for the
// reason TenantIDBySlug gives (the operator is no tenant's principal), and
// every column is a billing, lifecycle or size fact -- there is no incident,
// event, evidence or user detail in this file, only counts.

// SupportUserEmail is the one identity the platform's "enter workspace" act
// signs in as. The address cannot receive mail, so nobody can request a code
// for it: the only way into this user is the audited operator act.
const SupportUserEmail = "platform-support@dataspace.invalid"

// SupportSessionLifetime is how long an entered workspace session lasts. An
// hour: long enough to fix the thing, short enough that a forgotten tab is
// not standing access to a customer's workspace.
const SupportSessionLifetime = time.Hour

// OperatorTenant is one workspace as the operator's tenant list shows it.
type OperatorTenant struct {
	ID              uuid.UUID
	Slug            string
	Name            string
	Edition         string
	Region          string
	CreatedAt       time.Time
	Plan            string
	Cycle           string
	SeatLimit       int
	TrialEndsAt     *time.Time
	PeriodEndsAt    *time.Time
	SuspendedAt     *time.Time
	SuspendedReason string
	DunningState    string
	DataResidency   string
	CustomPrices    json.RawMessage
	Users           int
	Devices         int
}

const operatorTenantColumns = `
	t.id, t.slug, t.name, t.edition, t.region, t.created_at, t.plan,
	t.billing_cycle, t.seat_limit, t.trial_ends_at, t.period_ends_at,
	t.suspended_at, coalesce(t.suspended_reason, ''),
	coalesce(t.dunning_state, 'current'), coalesce(t.data_residency, ''),
	t.custom_prices,
	(select count(*) from users u
	   where u.tenant_id = t.id and not u.is_service_account and not u.disabled
	     and u.email <> '` + SupportUserEmail + `'),
	(select count(*) from devices d where d.tenant_id = t.id and d.retired_at is null)`

func scanOperatorTenant(row pgx.Row) (OperatorTenant, error) {
	var t OperatorTenant
	err := row.Scan(&t.ID, &t.Slug, &t.Name, &t.Edition, &t.Region, &t.CreatedAt, &t.Plan,
		&t.Cycle, &t.SeatLimit, &t.TrialEndsAt, &t.PeriodEndsAt,
		&t.SuspendedAt, &t.SuspendedReason, &t.DunningState, &t.DataResidency,
		&t.CustomPrices, &t.Users, &t.Devices)
	return t, err
}

// ListOperatorTenants lists every live workspace, newest first.
func (db *DB) ListOperatorTenants(ctx context.Context) ([]OperatorTenant, error) {
	var out []OperatorTenant
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select `+operatorTenantColumns+`
			from tenants t
			where t.deleted_at is null
			order by t.created_at desc, t.slug`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			t, err := scanOperatorTenant(rows)
			if err != nil {
				return err
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list operator tenants: %w", err)
	}
	return out, nil
}

// OperatorTenantBySlug reads one workspace. pgx.ErrNoRows when there is none.
func (db *DB) OperatorTenantBySlug(ctx context.Context, slug string) (OperatorTenant, error) {
	var t OperatorTenant
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		t, err = scanOperatorTenant(tx.QueryRow(ctx, `
			select `+operatorTenantColumns+`
			from tenants t where t.slug = $1 and t.deleted_at is null`, slug))
		return err
	})
	if err != nil {
		return OperatorTenant{}, err
	}
	return t, nil
}

// TenantCustomPrices reads a workspace's negotiated price sheet, "{}" when it
// has none. System-scoped: the billing sweep and the invoice paths read it
// under whatever scope they hold, and a price is not a secret from the
// workspace it prices.
func (db *DB) TenantCustomPrices(ctx context.Context, tenantID uuid.UUID) (json.RawMessage, error) {
	var raw json.RawMessage
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`select custom_prices from tenants where id = $1`, tenantID).Scan(&raw)
	})
	if err != nil {
		return nil, fmt.Errorf("store: tenant custom prices: %w", err)
	}
	return raw, nil
}

// SetTenantCustomPrices replaces a workspace's negotiated price sheet. "{}"
// returns it to list prices. Only the system role writes the column: a tenant
// owner's own session cannot change what it is charged.
func (db *DB) SetTenantCustomPrices(ctx context.Context, tenantID uuid.UUID, sheet json.RawMessage) error {
	return db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx,
			`update tenants set custom_prices = $2 where id = $1`, tenantID, sheet)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
}

// EnsureSupportUser returns the workspace's platform-support user, creating it
// on first use. It is an administrator without evidence access: enough to
// reconfigure the workspace the operator was asked to help with, never to read
// the data it protects. The caller checks the workspace's support access
// grant first (GetSupportAccess), so the user is created only once an owner
// has let support in. A user the workspace's owner disabled stays disabled,
// and the caller refuses the entry -- an owner who turned support off has the
// last word.
func (db *DB) EnsureSupportUser(ctx context.Context, tenantID uuid.UUID) (User, error) {
	var u User
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select id, tenant_id, email, coalesce(display_name, ''), role, may_view_evidence, disabled
			from users where email = $1`, SupportUserEmail,
		).Scan(&u.ID, &u.TenantID, &u.Email, &u.DisplayName, &u.Role, &u.MayViewEvidence, &u.Disabled)
		if err == nil {
			return nil
		}
		if err != pgx.ErrNoRows {
			return err
		}
		u = User{
			ID: NewID(), TenantID: tenantID, Email: SupportUserEmail,
			DisplayName: "Dataspace support", Role: "admin",
		}
		_, err = tx.Exec(ctx, `
			insert into users (id, tenant_id, email, display_name, role, may_view_evidence)
			values ($1, $2, $3, $4, $5, false)`,
			u.ID, u.TenantID, u.Email, u.DisplayName, u.Role)
		return err
	})
	if err != nil {
		return User{}, fmt.Errorf("store: support user: %w", err)
	}
	return u, nil
}

// CreateSupportSession is CreateSession with the shorter support lifetime,
// cut short to end no later than grantEnds, when the workspace's support
// access grant runs out.
func (db *DB) CreateSupportSession(ctx context.Context, tenantID, userID uuid.UUID, userAgent, ip string, now, grantEnds time.Time) (Session, string, error) {
	lifetime := SupportSessionLifetime
	if left := grantEnds.Sub(now); left < lifetime {
		lifetime = left
	}
	if lifetime <= 0 {
		return Session{}, "", fmt.Errorf("store: create support session: the support access grant has ended")
	}
	return db.createSession(ctx, tenantID, userID, userAgent, ip, now, lifetime, SessionOptions{})
}
