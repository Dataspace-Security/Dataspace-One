package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Break-glass review sign-off and per-grant change counts (0220, GC7).
//
// "Changes" are the audit rows written while acting under a grant: auditOn
// stamps every row a principal writes under an elevation with
// detail.elevation_grant = <grant id>, so the count is exactly what the
// Audit log would show for that grant, not an estimate from a time window.
// The step-up confirmations and refusals stamped the same way are not
// changes and are left out.

// ErrBreakGlassReviewed means the grant already has its review.
var ErrBreakGlassReviewed = errors.New("store: break-glass grant already reviewed")

// ErrBreakGlassStillLive means the grant has not ended, so there is nothing
// to review yet.
var ErrBreakGlassStillLive = errors.New("store: break-glass grant is still live")

// BreakGlassReview is one grant's sign-off.
type BreakGlassReview struct {
	GrantID       uuid.UUID  `json:"grant_id"`
	ReviewedBy    *uuid.UUID `json:"reviewed_by,omitempty"`
	ReviewerEmail string     `json:"reviewer_email"`
	ReviewedAt    time.Time  `json:"reviewed_at"`
	Note          string     `json:"note"`
}

// BreakGlassActivity is what the console shows beside each grant: how many
// audited changes were made under it and, once it ended, its review.
type BreakGlassActivity struct {
	GrantID uuid.UUID         `json:"grant_id"`
	Changes int               `json:"changes"`
	Review  *BreakGlassReview `json:"review,omitempty"`
}

// ReviewBreakGlass records the review of one grant and its audit row in ONE
// transaction. The caller has already checked who may review; this checks
// the facts only the row knows: the grant exists, has ended as of now, and
// has no review yet.
func (db *DB) ReviewBreakGlass(ctx context.Context, tenantID uuid.UUID, rv BreakGlassReview, now time.Time, audit AuditEntry) (BreakGlassReview, error) {
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var revoked *time.Time
		var expires time.Time
		if err := tx.QueryRow(ctx,
			`select revoked_at, expires_at from break_glass_grants where id = $1 for update`, rv.GrantID,
		).Scan(&revoked, &expires); err != nil {
			return err
		}
		if revoked == nil && expires.After(now) {
			return ErrBreakGlassStillLive
		}
		var exists bool
		if err := tx.QueryRow(ctx,
			`select exists (select 1 from break_glass_reviews where grant_id = $1)`, rv.GrantID,
		).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return ErrBreakGlassReviewed
		}
		if err := tx.QueryRow(ctx, `
			insert into break_glass_reviews (tenant_id, grant_id, reviewed_by, reviewer_email, reviewed_at, note)
			values ($1, $2, $3, $4, $5, $6)
			returning reviewed_at`,
			tenantID, rv.GrantID, rv.ReviewedBy, rv.ReviewerEmail, now, rv.Note,
		).Scan(&rv.ReviewedAt); err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return ErrBreakGlassReviewed
			}
			return err
		}
		audit.TenantID = tenantID
		_, err := db.AppendAuditTx(ctx, tx, audit)
		return err
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return BreakGlassReview{}, ErrBreakGlassNotFound
	case errors.Is(err, ErrBreakGlassStillLive), errors.Is(err, ErrBreakGlassReviewed):
		return BreakGlassReview{}, err
	case err != nil:
		return BreakGlassReview{}, fmt.Errorf("store: review break-glass: %w", err)
	}
	return rv, nil
}

// BreakGlassActivityFor returns the change count and review of each grant
// in ids (grants not in this tenant are simply absent: RLS). Changes are
// counted from the audit rows stamped with the grant, looking only from
// the earliest grant's start so the scan stays on the time index.
func (db *DB) BreakGlassActivityFor(ctx context.Context, tenantID uuid.UUID, ids []uuid.UUID) (map[uuid.UUID]BreakGlassActivity, error) {
	out := make(map[uuid.UUID]BreakGlassActivity, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			with g as (
				select id, requested_at from break_glass_grants where id = any($1::uuid[])
			), c as (
				select a.detail::jsonb ->> 'elevation_grant' as grant_id, count(*) as n
				from audit_log a
				where a.occurred_at >= (select min(requested_at) from g)
				  and a.detail like '%elevation_grant%'
				  and a.action not like 'stepup.%' and a.action <> 'authz.denied'
				  and (a.detail::jsonb ->> 'elevation_grant') = any(array(select id::text from g))
				group by 1
			)
			select g.id, coalesce(c.n, 0), r.reviewed_by, coalesce(r.reviewer_email, ''), r.reviewed_at, coalesce(r.note, '')
			from g
			left join c on c.grant_id = g.id::text
			left join break_glass_reviews r on r.grant_id = g.id`, ids)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				a          BreakGlassActivity
				reviewedBy *uuid.UUID
				email      string
				reviewedAt *time.Time
				note       string
			)
			if err := rows.Scan(&a.GrantID, &a.Changes, &reviewedBy, &email, &reviewedAt, &note); err != nil {
				return err
			}
			if reviewedAt != nil {
				a.Review = &BreakGlassReview{GrantID: a.GrantID, ReviewedBy: reviewedBy,
					ReviewerEmail: email, ReviewedAt: *reviewedAt, Note: note}
			}
			out[a.GrantID] = a
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: break-glass activity: %w", err)
	}
	return out, nil
}
