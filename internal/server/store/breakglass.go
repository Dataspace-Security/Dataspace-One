package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Break-glass grant storage (0084). The rules (who may ask, how long, what a
// grant adds) live in internal/server/breakglass; this file is rows. Every
// "is it live" question is answered here in SQL against a time the caller
// passes, so expiry never depends on a sweeper having run.
//
// Not the SSO recovery session (CreateBreakGlassSession): that is a sign-in
// path, this is extra permission for an already signed-in user.

// Errors the service maps to HTTP statuses.
var (
	// ErrBreakGlassActive means the user already holds a live grant.
	ErrBreakGlassActive = errors.New("store: user already holds a live break-glass grant")
	// ErrBreakGlassNotFound means no such grant exists in the tenant.
	ErrBreakGlassNotFound = errors.New("store: break-glass grant not found")
	// ErrBreakGlassNotLive means the grant already ended (revoked or expired).
	ErrBreakGlassNotLive = errors.New("store: break-glass grant is not live")
)

// BreakGlassGrant is one elevation grant.
type BreakGlassGrant struct {
	TenantID    uuid.UUID  `json:"-"`
	ID          uuid.UUID  `json:"id"`
	UserID      uuid.UUID  `json:"user_id"`
	UserEmail   string     `json:"user_email"`
	Reason      string     `json:"reason"`
	RequestedAt time.Time  `json:"requested_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
	RevokedBy   *uuid.UUID `json:"revoked_by,omitempty"`
	EndReason   string     `json:"end_reason,omitempty"`
	ClientIP    string     `json:"client_ip,omitempty"`
}

const breakGlassCols = `g.tenant_id, g.id, g.user_id, coalesce(u.email, ''), g.reason, g.requested_at,
	g.expires_at, g.revoked_at, g.revoked_by, coalesce(g.end_reason, ''), g.client_ip`

const breakGlassFrom = `from break_glass_grants g
	left join users u on u.tenant_id = g.tenant_id and u.id = g.user_id`

func scanBreakGlass(row pgx.Row) (BreakGlassGrant, error) {
	var g BreakGlassGrant
	err := row.Scan(&g.TenantID, &g.ID, &g.UserID, &g.UserEmail, &g.Reason, &g.RequestedAt,
		&g.ExpiresAt, &g.RevokedAt, &g.RevokedBy, &g.EndReason, &g.ClientIP)
	return g, err
}

// ActivateBreakGlassTx is the same activation run on a tenant transaction
// the caller holds: the user-row lock, the live-grant check, the insert and
// the audit row all commit or roll back with it. The change-approval
// executor uses it inside the deciding transaction (a grant and the approval
// that authorised it are one commit); ErrBreakGlassActive surfaces to the
// caller so the decision stays pending.
func (db *DB) ActivateBreakGlassTx(ctx context.Context, tx pgx.Tx, g BreakGlassGrant, audit AuditEntry) error {
	var one int
	if err := tx.QueryRow(ctx, `select 1 from users where id = $1 for update`, g.UserID).Scan(&one); err != nil {
		return err
	}
	var live bool
	if err := tx.QueryRow(ctx, `
		select exists (
			select 1 from break_glass_grants
			where user_id = $1 and revoked_at is null and expires_at > $2)`,
		g.UserID, g.RequestedAt).Scan(&live); err != nil {
		return err
	}
	if live {
		return ErrBreakGlassActive
	}
	if _, err := tx.Exec(ctx, `
		insert into break_glass_grants
			(tenant_id, id, user_id, reason, requested_at, expires_at, client_ip)
		values ($1, $2, $3, $4, $5, $6, $7)`,
		g.TenantID, g.ID, g.UserID, g.Reason, g.RequestedAt, g.ExpiresAt, g.ClientIP); err != nil {
		return err
	}
	audit.TenantID = g.TenantID
	_, err := db.AppendAuditTx(ctx, tx, audit)
	return err
}

// ActivateBreakGlass inserts a grant and its audit row in ONE transaction.
//
// "One live grant per user" is enforced here, not by an index: the user row is
// locked, then a live grant (not revoked, expires_at after g.RequestedAt) is
// looked for. Two concurrent requests serialise on the lock, so the second
// sees the first and gets ErrBreakGlassActive.
func (db *DB) ActivateBreakGlass(ctx context.Context, g BreakGlassGrant, audit AuditEntry) error {
	err := db.InTenant(ctx, g.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		return db.ActivateBreakGlassTx(ctx, tx, g, audit)
	})
	if errors.Is(err, ErrBreakGlassActive) {
		return err
	}
	if err != nil {
		return fmt.Errorf("store: activate break-glass: %w", err)
	}
	return nil
}

// ActiveBreakGlass returns the user's live grant as of at: not revoked and
// not yet expired, both decided in SQL. pgx.ErrNoRows when there is none.
func (db *DB) ActiveBreakGlass(ctx context.Context, tenantID, userID uuid.UUID, at time.Time) (BreakGlassGrant, error) {
	var g BreakGlassGrant
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		g, err = scanBreakGlass(tx.QueryRow(ctx, `
			select `+breakGlassCols+` `+breakGlassFrom+`
			where g.user_id = $1 and g.revoked_at is null and g.expires_at > $2
			order by g.expires_at desc limit 1`, userID, at))
		return err
	})
	return g, err
}

// GetBreakGlass reads one grant.
func (db *DB) GetBreakGlass(ctx context.Context, tenantID, id uuid.UUID) (BreakGlassGrant, error) {
	var g BreakGlassGrant
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		g, err = scanBreakGlass(tx.QueryRow(ctx,
			`select `+breakGlassCols+` `+breakGlassFrom+` where g.id = $1`, id))
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return BreakGlassGrant{}, ErrBreakGlassNotFound
	}
	return g, err
}

// ListBreakGlass lists grants newest first; userID narrows it to one person.
func (db *DB) ListBreakGlass(ctx context.Context, tenantID uuid.UUID, userID *uuid.UUID, limit int) ([]BreakGlassGrant, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	out := []BreakGlassGrant{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select `+breakGlassCols+` `+breakGlassFrom+`
			where ($1::uuid is null or g.user_id = $1)
			order by g.requested_at desc limit $2`, userID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			g, err := scanBreakGlass(rows)
			if err != nil {
				return err
			}
			out = append(out, g)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list break-glass: %w", err)
	}
	return out, nil
}

// RevokeBreakGlass ends a live grant and writes the audit row in the same
// transaction. ended_audited is set here, so the expiry sweep skips the grant.
// ErrBreakGlassNotLive when it was already revoked or has expired.
func (db *DB) RevokeBreakGlass(ctx context.Context, tenantID, id, revokedBy uuid.UUID, why string, now time.Time, audit AuditEntry) (BreakGlassGrant, error) {
	var g BreakGlassGrant
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var revoked *time.Time
		var expires time.Time
		if err := tx.QueryRow(ctx,
			`select revoked_at, expires_at from break_glass_grants where id = $1 for update`, id,
		).Scan(&revoked, &expires); err != nil {
			return err
		}
		if revoked != nil || !expires.After(now) {
			return ErrBreakGlassNotLive
		}
		if _, err := tx.Exec(ctx, `
			update break_glass_grants
			set revoked_at = $2, revoked_by = $3, end_reason = nullif($4, ''), ended_audited = true
			where id = $1`, id, now, revokedBy, why); err != nil {
			return err
		}
		var err error
		g, err = scanBreakGlass(tx.QueryRow(ctx,
			`select `+breakGlassCols+` `+breakGlassFrom+` where g.id = $1`, id))
		if err != nil {
			return err
		}
		audit.TenantID = tenantID
		_, err = db.AppendAuditTx(ctx, tx, audit)
		return err
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return BreakGlassGrant{}, ErrBreakGlassNotFound
	case errors.Is(err, ErrBreakGlassNotLive):
		return BreakGlassGrant{}, err
	case err != nil:
		return BreakGlassGrant{}, fmt.Errorf("store: revoke break-glass: %w", err)
	}
	return g, nil
}

// ExpiredBreakGlassIDs lists grants, across tenants, that ran out before now
// and have not had their end audited. System-scoped: the sweeper is a
// background worker over every tenant, like the other sweeps; it only reads
// ids here and does each write inside the owning tenant's transaction.
func (db *DB) ExpiredBreakGlassIDs(ctx context.Context, now time.Time, limit int) ([]BreakGlassGrant, error) {
	if limit <= 0 {
		limit = 100
	}
	var out []BreakGlassGrant
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select tenant_id, id from break_glass_grants
			where not ended_audited and revoked_at is null and expires_at <= $1
			order by expires_at limit $2`, now, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var g BreakGlassGrant
			if err := rows.Scan(&g.TenantID, &g.ID); err != nil {
				return err
			}
			out = append(out, g)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: expired break-glass: %w", err)
	}
	return out, nil
}

// AuditExpiredBreakGlass writes the break_glass.expire audit row for one
// grant and marks it ended_audited, in the owning tenant's transaction. The
// row is locked and re-checked, so two replicas sweeping at once write exactly
// one audit row: the loser gets (zero, false, nil).
func (db *DB) AuditExpiredBreakGlass(ctx context.Context, tenantID, id uuid.UUID, now time.Time, audit AuditEntry) (BreakGlassGrant, bool, error) {
	var (
		g    BreakGlassGrant
		done bool
	)
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var audited bool
		var revoked *time.Time
		var expires time.Time
		if err := tx.QueryRow(ctx, `
			select ended_audited, revoked_at, expires_at from break_glass_grants
			where id = $1 for update`, id).Scan(&audited, &revoked, &expires); err != nil {
			return err
		}
		if audited || revoked != nil || expires.After(now) {
			return nil
		}
		if _, err := tx.Exec(ctx,
			`update break_glass_grants set ended_audited = true, end_reason = coalesce(end_reason, 'expired') where id = $1`, id); err != nil {
			return err
		}
		var err error
		g, err = scanBreakGlass(tx.QueryRow(ctx,
			`select `+breakGlassCols+` `+breakGlassFrom+` where g.id = $1`, id))
		if err != nil {
			return err
		}
		audit.TenantID = tenantID
		if _, err := db.AppendAuditTx(ctx, tx, audit); err != nil {
			return err
		}
		done = true
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return BreakGlassGrant{}, false, nil
	}
	if err != nil {
		return BreakGlassGrant{}, false, fmt.Errorf("store: audit expired break-glass: %w", err)
	}
	return g, done, nil
}

// PrivilegedUserIDs lists the active human owners and admins of a tenant.
// The break-glass alerts go to every one of them: an owner runs the
// workspace, an admin is the level an elevation acts as, and either is the
// person who answers the pager at 3am.
func (db *DB) PrivilegedUserIDs(ctx context.Context, tenantID uuid.UUID) ([]uuid.UUID, error) {
	var out []uuid.UUID
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id from users
			where role in ('owner', 'admin')
			  and not disabled and removed_at is null and not is_service_account`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				return err
			}
			out = append(out, id)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: owner and admin ids: %w", err)
	}
	return out, nil
}
