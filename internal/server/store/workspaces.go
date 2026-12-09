package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// A person's workspaces are the tenants in which a user row carries their
// email. Identity is per tenant (0001_core.sql: email is unique per tenant,
// not globally), so "the same person in two tenants" is two unrelated
// principals that happen to share an address -- and the only way to list
// them together is to look across tenants by that address. That read is
// system-scoped by necessity, like FindUser on the login path, and like
// FindUser it returns only what the address itself proves: which tenants,
// and which role in each. Every number shown beside a workspace is then
// computed inside that tenant, under RLS, by WorkspaceCounts.

// Membership is one tenant a person belongs to.
type Membership struct {
	TenantID uuid.UUID
	Slug     string
	Name     string
	Region   string
	Plan     string
	UserID   uuid.UUID
	Role     string
	// MayViewEvidence is the grant the person holds there, carried so a
	// switch can answer the console the way sign-in does.
	MayViewEvidence bool
	// TestData is the workspace's test-data label (0223); LastOpenedAt is the
	// most recent activity of this person's own sessions there, null when
	// none are left (GC12).
	TestData     bool
	LastOpenedAt *time.Time
}

// MarkEmailVerified records that the person behind this user typed a code
// sent to their address: the one proof of mailbox ownership this platform
// can give (migration 0059). Idempotent; the first time stands.
func (db *DB) MarkEmailVerified(ctx context.Context, tenantID, userID uuid.UUID, now time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update users set email_verified_at = coalesce(email_verified_at, $2)
			where id = $1 and not is_service_account`, userID, now)
		return err
	})
}

// EmailVerified reports whether this user's address has been verified here.
// It is the gate on resolving a person's other workspaces by email: a row
// an administrator or a tenant's own identity provider created does not
// prove the person can read the mailbox it names.
func (db *DB) EmailVerified(ctx context.Context, tenantID, userID uuid.UUID) (bool, error) {
	var verified bool
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select email_verified_at is not null from users
			where id = $1 and not is_service_account`, userID).Scan(&verified)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return verified, err
}

// ListMemberships returns every tenant in which an enabled, human user with
// this email exists, in name order.
//
// Disabled users and service accounts are excluded. A disabled account is
// not a workspace the person can open, and a service account is a machine
// identity whose email is a label, not a person who could switch into it.
// Deleted tenants are excluded the same way LookupSession excludes them.
func (db *DB) ListMemberships(ctx context.Context, email string) ([]Membership, error) {
	var out []Membership
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select t.id, t.slug, t.name, t.region, t.plan, u.id, u.role, u.may_view_evidence,
			       t.test_data,
			       (select max(s.last_seen_at) from sessions s where s.tenant_id = u.tenant_id and s.user_id = u.id)
			from users u
			join tenants t on t.id = u.tenant_id
			where lower(u.email) = lower($1)
			  and not u.disabled
			  and not u.is_service_account
			  and t.deleted_at is null
			order by t.name, t.slug`, strings.TrimSpace(email))
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var m Membership
			if err := rows.Scan(&m.TenantID, &m.Slug, &m.Name, &m.Region, &m.Plan,
				&m.UserID, &m.Role, &m.MayViewEvidence, &m.TestData, &m.LastOpenedAt); err != nil {
				return err
			}
			out = append(out, m)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list memberships: %w", err)
	}
	return out, nil
}

// FindMembership resolves one tenant slug for one email, under the same
// exclusions as ListMemberships. pgx.ErrNoRows when the person is not a
// member -- which the API turns into a 404 that reads the same whether the
// tenant does not exist or merely does not include them.
func (db *DB) FindMembership(ctx context.Context, slug, email string) (Membership, error) {
	var m Membership
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select t.id, t.slug, t.name, t.region, t.plan, u.id, u.role, u.may_view_evidence
			from users u
			join tenants t on t.id = u.tenant_id
			where t.slug = $1
			  and lower(u.email) = lower($2)
			  and not u.disabled
			  and not u.is_service_account
			  and t.deleted_at is null`,
			strings.TrimSpace(slug), strings.TrimSpace(email),
		).Scan(&m.TenantID, &m.Slug, &m.Name, &m.Region, &m.Plan, &m.UserID, &m.Role, &m.MayViewEvidence)
	})
	if err != nil {
		return Membership{}, err
	}
	return m, nil
}

// WorkspaceCounts is what a workspace row shows beside its name.
type WorkspaceCounts struct {
	// Devices is the fleet, retired machines excluded -- the same rule
	// GetSummary applies, and the number a licence seat is counted against.
	Devices int
	// Reporting is how many of those checked in within ReportingWindow.
	Reporting int
	// OpenIncidents is everything not resolved: new and investigating both.
	OpenIncidents int
	// OverdueIncidents is open incidents past their SLA, the same predicate
	// as Summary.IncidentsOverdue.
	OverdueIncidents int
}

// ReportingWindow is how recently a device must have checked in to count as
// reporting on the workspaces list. Fifteen minutes is three heartbeat
// intervals: one missed beat is a laptop lid closing, three is a device
// somebody should look at.
const ReportingWindow = 15 * time.Minute

// WorkspaceCounts computes one tenant's row. Tenant-scoped, so the row for a
// workspace the caller belongs to is counted under that tenant's RLS and
// nothing else's; the caller's own current tenant gets no special path.
func (db *DB) WorkspaceCounts(ctx context.Context, tenantID uuid.UUID, now time.Time) (WorkspaceCounts, error) {
	var c WorkspaceCounts
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select
			  (select count(*) from devices where retired_at is null),
			  (select count(*) from devices where retired_at is null and last_seen_at > $1),
			  (select count(*) from incidents where status not in ('resolved', 'closed')),
			  (select count(*) from incidents where status not in ('resolved', 'closed') and sla_due_at < $2)`,
			now.Add(-ReportingWindow), now,
		).Scan(&c.Devices, &c.Reporting, &c.OpenIncidents, &c.OverdueIncidents)
	})
	if err != nil {
		return WorkspaceCounts{}, fmt.Errorf("store: workspace counts: %w", err)
	}
	return c, nil
}
