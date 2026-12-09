package store

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Sign-in history (0531): one row per sign-in attempt that reached a
// decision, with the session a success minted and, stamped later, the second
// factor that session proved.

// Sign-in results.
const (
	SignInSuccess = "success"
	SignInFailure = "failure"
	SignInLocked  = "locked"
	SignInRefused = "refused"
)

// SignInEvent is one attempt.
type SignInEvent struct {
	ID         uuid.UUID  `json:"id"`
	UserID     *uuid.UUID `json:"user_id,omitempty"`
	Email      string     `json:"email"`
	Method     string     `json:"method"`
	Result     string     `json:"result"`
	Reason     string     `json:"reason,omitempty"`
	IP         string     `json:"ip"`
	UserAgent  string     `json:"user_agent"`
	SessionID  *uuid.UUID `json:"-"`
	MFAMethod  string     `json:"mfa_method,omitempty"`
	MFAAt      *time.Time `json:"mfa_at,omitempty"`
	OccurredAt time.Time  `json:"occurred_at"`
}

func truncateRunes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

// RecordSignIn appends one attempt. Best effort for the caller: a sign-in
// that happened is not undone because its history row failed, so callers
// log the error and carry on.
func (db *DB) RecordSignIn(ctx context.Context, tenantID uuid.UUID, e SignInEvent) error {
	if e.ID == uuid.Nil {
		e.ID = NewID()
	}
	if e.OccurredAt.IsZero() {
		e.OccurredAt = time.Now()
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var mfa *string
		if e.MFAMethod != "" {
			mfa = &e.MFAMethod
		}
		_, err := tx.Exec(ctx, `
			insert into signin_events (tenant_id, id, user_id, email, method, result, reason,
			                           ip, user_agent, session_id, mfa_method, mfa_at, occurred_at)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
			tenantID, e.ID, e.UserID, truncateRunes(strings.ToLower(strings.TrimSpace(e.Email)), 320),
			truncateRunes(e.Method, 32), e.Result, truncateRunes(e.Reason, 200),
			truncateRunes(e.IP, 64), truncateRunes(e.UserAgent, 512), e.SessionID, mfa, e.MFAAt, e.OccurredAt)
		return err
	})
	if err != nil {
		return fmt.Errorf("store: record sign-in: %w", err)
	}
	return nil
}

// MarkSignInMFA stamps the second factor a session proved onto the sign-in
// that minted it. The first proof is the one kept: a later step-up does not
// rewrite how the sign-in itself was completed.
func (db *DB) MarkSignInMFA(ctx context.Context, tenantID, sessionID uuid.UUID, method string, at time.Time) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			update signin_events set mfa_method = $2, mfa_at = $3
			where session_id = $1 and mfa_method is null`, sessionID, method, at)
		return err
	})
}

// SignInQuery filters the history.
type SignInQuery struct {
	UserID *uuid.UUID
	Result string
	Method string
	Before *time.Time
	Limit  int
}

// ListSignIns is the newest attempts first.
func (db *DB) ListSignIns(ctx context.Context, tenantID uuid.UUID, q SignInQuery) ([]SignInEvent, error) {
	if q.Limit <= 0 || q.Limit > 500 {
		q.Limit = 100
	}
	out := []SignInEvent{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, user_id, email, method, result, reason, ip, user_agent, session_id,
			       coalesce(mfa_method, ''), mfa_at, occurred_at
			from signin_events
			where ($1::uuid is null or user_id = $1)
			  and ($2 = '' or result = $2)
			  and ($3 = '' or method = $3)
			  and ($4::timestamptz is null or occurred_at < $4)
			order by occurred_at desc, id
			limit $5`, q.UserID, q.Result, q.Method, q.Before, q.Limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e SignInEvent
			if err := rows.Scan(&e.ID, &e.UserID, &e.Email, &e.Method, &e.Result, &e.Reason,
				&e.IP, &e.UserAgent, &e.SessionID, &e.MFAMethod, &e.MFAAt, &e.OccurredAt); err != nil {
				return err
			}
			out = append(out, e)
		}
		return rows.Err()
	})
	return out, err
}
