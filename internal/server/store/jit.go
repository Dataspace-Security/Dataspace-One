package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Just-in-time access grants (0532). The rules are in internal/server/api's
// jit.go and internal/server/rbac; this file is rows. Expiry is decided in
// SQL on every read, like break-glass.

// ChangeActionJITAccess is the change-approval action a JIT request is
// filed as. It is not a change-approval setting: a JIT grant always needs a
// second person, so no per-action mode applies to it.
const ChangeActionJITAccess = "access.jit"

// JIT grant kinds.
const (
	JITKindRole       = "role"
	JITKindPermission = "permission"
)

// ErrJITNotFound is returned when no such live grant exists in the tenant.
var ErrJITNotFound = errors.New("store: just-in-time grant not found or already ended")

// JITGrant is one grant.
type JITGrant struct {
	TenantID   uuid.UUID  `json:"-"`
	ID         uuid.UUID  `json:"id"`
	UserID     uuid.UUID  `json:"user_id"`
	UserEmail  string     `json:"user_email"`
	Kind       string     `json:"kind"`
	Target     string     `json:"target"`
	Reason     string     `json:"reason"`
	ApprovalID *uuid.UUID `json:"approval_id,omitempty"`
	ApprovedBy *uuid.UUID `json:"approved_by,omitempty"`
	StartsAt   time.Time  `json:"starts_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	EndReason  string     `json:"end_reason,omitempty"`
}

const jitCols = `g.tenant_id, g.id, g.user_id, coalesce(u.email, ''), g.kind, g.target, g.reason,
	g.approval_id, g.approved_by, g.starts_at, g.expires_at, g.revoked_at, g.end_reason`

const jitFrom = ` from jit_grants g left join users u on u.tenant_id = g.tenant_id and u.id = g.user_id`

func scanJIT(row pgx.Row) (JITGrant, error) {
	var g JITGrant
	err := row.Scan(&g.TenantID, &g.ID, &g.UserID, &g.UserEmail, &g.Kind, &g.Target, &g.Reason,
		&g.ApprovalID, &g.ApprovedBy, &g.StartsAt, &g.ExpiresAt, &g.RevokedAt, &g.EndReason)
	return g, err
}

// InsertJITGrantTx writes a grant in the deciding transaction.
func (db *DB) InsertJITGrantTx(ctx context.Context, tx pgx.Tx, g JITGrant) error {
	_, err := tx.Exec(ctx, `
		insert into jit_grants (tenant_id, id, user_id, kind, target, reason, approval_id,
		                        approved_by, starts_at, expires_at)
		values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		g.TenantID, g.ID, g.UserID, g.Kind, g.Target, g.Reason, g.ApprovalID, g.ApprovedBy,
		g.StartsAt, g.ExpiresAt)
	if err != nil {
		return fmt.Errorf("store: insert jit grant: %w", err)
	}
	return nil
}

// ActiveJITGrants is a user's live grants at now, decided in SQL.
func (db *DB) ActiveJITGrants(ctx context.Context, tenantID, userID uuid.UUID, now time.Time) ([]JITGrant, error) {
	var out []JITGrant
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+jitCols+jitFrom+`
			where g.user_id = $1 and g.revoked_at is null
			  and g.starts_at <= $2 and g.expires_at > $2
			order by g.expires_at`, userID, now)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			g, err := scanJIT(rows)
			if err != nil {
				return err
			}
			out = append(out, g)
		}
		return rows.Err()
	})
	return out, err
}

// ListJITGrants is the workspace's grants, newest first; userID narrows to
// one person. live keeps only grants still in force at now.
func (db *DB) ListJITGrants(ctx context.Context, tenantID uuid.UUID, userID *uuid.UUID, live bool, now time.Time, limit int) ([]JITGrant, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	out := []JITGrant{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+jitCols+jitFrom+`
			where ($1::uuid is null or g.user_id = $1)
			  and (not $2 or (g.revoked_at is null and g.expires_at > $3))
			order by g.starts_at desc, g.id
			limit $4`, userID, live, now, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			g, err := scanJIT(rows)
			if err != nil {
				return err
			}
			out = append(out, g)
		}
		return rows.Err()
	})
	return out, err
}

// RevokeJITGrantTx ends a live grant now. ErrJITNotFound when it is not live.
func (db *DB) RevokeJITGrantTx(ctx context.Context, tx pgx.Tx, id, by uuid.UUID, reason string, now time.Time) (JITGrant, error) {
	g, err := scanJIT(tx.QueryRow(ctx, `
		update jit_grants g set revoked_at = $2, revoked_by = $3, end_reason = left($4, 500), ended_audited = true
		where g.id = $1 and g.revoked_at is null and g.expires_at > $2
		returning g.tenant_id, g.id, g.user_id, '', g.kind, g.target, g.reason,
		          g.approval_id, g.approved_by, g.starts_at, g.expires_at, g.revoked_at, g.end_reason`,
		id, now, by, reason))
	if errors.Is(err, pgx.ErrNoRows) {
		return JITGrant{}, ErrJITNotFound
	}
	return g, err
}

// PendingJITRequests is the open access.jit change requests, newest first;
// userID narrows to one requester.
func (db *DB) PendingJITRequests(ctx context.Context, tenantID uuid.UUID, userID *uuid.UUID, now time.Time) ([]ChangeApproval, error) {
	out := []ChangeApproval{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+changeApprovalCols+` `+changeApprovalFrom+`
			where a.action = $1 and a.status = 'pending' and a.expires_at > $3
			  and ($2::uuid is null or a.requested_by = $2)
			order by a.requested_at desc limit 100`, ChangeActionJITAccess, userID, now)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			a, err := scanChangeApproval(rows)
			if err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}

// ExpiredJITGrants claims up to limit grants that ran out unrevoked and
// have not had their end audited, marking them audited. System-wide (the
// sweep serves every workspace); the caller writes each one's audit row.
// Rows are locked with skip locked, so replicas share the work.
func (db *DB) ExpiredJITGrants(ctx context.Context, now time.Time, limit int) ([]JITGrant, error) {
	var out []JITGrant
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			with due as (
				select tenant_id, id from jit_grants
				where not ended_audited and revoked_at is null and expires_at <= $1
				order by expires_at
				limit $2
				for update skip locked
			)
			update jit_grants g set ended_audited = true, end_reason = 'expired'
			from due where g.tenant_id = due.tenant_id and g.id = due.id
			returning g.tenant_id, g.id, g.user_id, '', g.kind, g.target, g.reason,
			          g.approval_id, g.approved_by, g.starts_at, g.expires_at, g.revoked_at, g.end_reason`,
			now, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			g, err := scanJIT(rows)
			if err != nil {
				return err
			}
			out = append(out, g)
		}
		return rows.Err()
	})
	return out, err
}
