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

// Four-eyes identity reveal (PRD 38, 0441). The rules -- who may ask, who
// may approve, how long a reveal lasts -- are enforced here and in the
// schema; the API decides who the caller is and audits.

// Reveal request statuses.
const (
	RevealPending   = "pending"
	RevealApproved  = "approved"
	RevealDenied    = "denied"
	RevealCancelled = "cancelled"
	RevealExpired   = "expired"
)

// RevealRequestTTL is how long a request waits for a second person before
// it lapses. A request nobody looked at for a day is not a decision anyone
// should make later without asking again.
const RevealRequestTTL = 24 * time.Hour

// Errors the API maps to statuses.
var (
	ErrRevealRequestNotFound = errors.New("store: no such reveal request")
	ErrRevealPending         = errors.New("store: a reveal of this case is already waiting for approval")
	ErrRevealNotPending      = errors.New("store: the reveal request has already been decided")
	ErrRevealExpired         = errors.New("store: the reveal request has expired")
	ErrRevealSelfApproval    = errors.New("store: the person who asked cannot approve their own reveal")
	ErrRevealNotRequester    = errors.New("store: only the person who asked can cancel the request")
)

// RevealRequest is one request to see who a case is about.
type RevealRequest struct {
	ID               uuid.UUID  `json:"id"`
	IncidentID       uuid.UUID  `json:"incident_id"`
	RequestedBy      uuid.UUID  `json:"requested_by"`
	RequestedByEmail string     `json:"requested_by_email,omitempty"`
	Reason           string     `json:"reason"`
	RequestedAt      time.Time  `json:"requested_at"`
	ExpiresAt        time.Time  `json:"expires_at"`
	Status           string     `json:"status"`
	DecidedBy        *uuid.UUID `json:"decided_by,omitempty"`
	DecidedByEmail   string     `json:"decided_by_email,omitempty"`
	DecidedAt        *time.Time `json:"decided_at,omitempty"`
	DecisionNote     string     `json:"decision_note,omitempty"`
	RevealUntil      *time.Time `json:"reveal_until,omitempty"`
}

const revealColumns = `r.id, r.incident_id, r.requested_by, coalesce(u1.email, ''), r.reason,
	r.requested_at, r.expires_at, r.status, r.decided_by, coalesce(u2.email, ''), r.decided_at,
	coalesce(r.decision_note, ''), r.reveal_until`

const revealFrom = `identity_reveal_requests r
	left join users u1 on u1.id = r.requested_by
	left join users u2 on u2.id = r.decided_by`

func scanReveal(row pgx.Row) (RevealRequest, error) {
	var r RevealRequest
	err := row.Scan(&r.ID, &r.IncidentID, &r.RequestedBy, &r.RequestedByEmail, &r.Reason,
		&r.RequestedAt, &r.ExpiresAt, &r.Status, &r.DecidedBy, &r.DecidedByEmail, &r.DecidedAt,
		&r.DecisionNote, &r.RevealUntil)
	return r, err
}

// CreateRevealRequest files a request to see who incidentID is about.
// ErrIncidentNotFound for a case not in the tenant; ErrRevealPending when
// one is already waiting (the caller shows that one instead).
func (db *DB) CreateRevealRequest(ctx context.Context, tenantID, incidentID, by uuid.UUID, reason string, now time.Time) (RevealRequest, error) {
	var out RevealRequest
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `select exists (select 1 from incidents where id = $1)`, incidentID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrIncidentNotFound
		}
		// A lapsed pending request must not block a new one.
		if _, err := tx.Exec(ctx, `
			update identity_reveal_requests set status = 'expired'
			where incident_id = $1 and status = 'pending' and expires_at <= $2`, incidentID, now); err != nil {
			return err
		}
		id := NewID()
		_, err := tx.Exec(ctx, `
			insert into identity_reveal_requests
				(id, tenant_id, incident_id, requested_by, reason, requested_at, expires_at)
			values ($1, $2, $3, $4, $5, $6, $7)`,
			id, tenantID, incidentID, by, reason, now, now.Add(RevealRequestTTL))
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return ErrRevealPending
		}
		if err != nil {
			return err
		}
		out, err = scanReveal(tx.QueryRow(ctx, `select `+revealColumns+` from `+revealFrom+` where r.id = $1`, id))
		return err
	})
	if err != nil {
		if errors.Is(err, ErrIncidentNotFound) || errors.Is(err, ErrRevealPending) {
			return RevealRequest{}, err
		}
		return RevealRequest{}, fmt.Errorf("store: create reveal request: %w", err)
	}
	return out, nil
}

// RevealRequests lists a case's requests, newest first.
func (db *DB) RevealRequests(ctx context.Context, tenantID, incidentID uuid.UUID) ([]RevealRequest, error) {
	return db.listReveals(ctx, tenantID, `where r.incident_id = $1 order by r.requested_at desc limit 50`, incidentID)
}

// PendingRevealRequests lists the tenant's requests waiting for a second
// person, oldest first.
func (db *DB) PendingRevealRequests(ctx context.Context, tenantID uuid.UUID, now time.Time) ([]RevealRequest, error) {
	return db.listReveals(ctx, tenantID, `where r.status = 'pending' and r.expires_at > $1 order by r.requested_at limit 200`, now)
}

func (db *DB) listReveals(ctx context.Context, tenantID uuid.UUID, where string, arg any) ([]RevealRequest, error) {
	out := []RevealRequest{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select `+revealColumns+` from `+revealFrom+` `+where, arg)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r, err := scanReveal(rows)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: reveal requests: %w", err)
	}
	return out, nil
}

// DecideRevealRequest approves or denies a pending request as decider. An
// approval shows the case's user until now+window. The decider is never the
// requester (ErrRevealSelfApproval; the 0441 CHECK says the same). A
// request past its expiry is marked expired -- that commits -- and
// ErrRevealExpired is returned.
func (db *DB) DecideRevealRequest(ctx context.Context, tenantID, id, decider uuid.UUID, approve bool, note string, now time.Time, window time.Duration) (RevealRequest, error) {
	var (
		out     RevealRequest
		expired bool
	)
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		r, err := scanReveal(tx.QueryRow(ctx, `select `+revealColumns+` from `+revealFrom+`
			where r.id = $1 for update of r`, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrRevealRequestNotFound
		}
		if err != nil {
			return err
		}
		if r.Status != RevealPending {
			return ErrRevealNotPending
		}
		if r.RequestedBy == decider {
			return ErrRevealSelfApproval
		}
		if !now.Before(r.ExpiresAt) {
			expired = true
			_, err := tx.Exec(ctx, `update identity_reveal_requests set status = 'expired' where id = $1`, id)
			return err
		}
		status := RevealDenied
		var until *time.Time
		if approve {
			status = RevealApproved
			u := now.Add(window)
			until = &u
		}
		if _, err := tx.Exec(ctx, `
			update identity_reveal_requests
			set status = $2, decided_by = $3, decided_at = $4, decision_note = nullif($5, ''), reveal_until = $6
			where id = $1`, id, status, decider, now, note, until); err != nil {
			return err
		}
		out, err = scanReveal(tx.QueryRow(ctx, `select `+revealColumns+` from `+revealFrom+` where r.id = $1`, id))
		return err
	})
	if expired {
		return RevealRequest{}, ErrRevealExpired
	}
	if err != nil {
		switch {
		case errors.Is(err, ErrRevealRequestNotFound), errors.Is(err, ErrRevealNotPending),
			errors.Is(err, ErrRevealSelfApproval):
			return RevealRequest{}, err
		}
		return RevealRequest{}, fmt.Errorf("store: decide reveal request: %w", err)
	}
	return out, nil
}

// CancelRevealRequest withdraws a pending request; only its requester may.
func (db *DB) CancelRevealRequest(ctx context.Context, tenantID, id, by uuid.UUID, now time.Time) (RevealRequest, error) {
	var out RevealRequest
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		r, err := scanReveal(tx.QueryRow(ctx, `select `+revealColumns+` from `+revealFrom+`
			where r.id = $1 for update of r`, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrRevealRequestNotFound
		}
		if err != nil {
			return err
		}
		if r.Status != RevealPending {
			return ErrRevealNotPending
		}
		if r.RequestedBy != by {
			return ErrRevealNotRequester
		}
		if _, err := tx.Exec(ctx, `
			update identity_reveal_requests set status = 'cancelled', decided_at = $2 where id = $1`, id, now); err != nil {
			return err
		}
		out, err = scanReveal(tx.QueryRow(ctx, `select `+revealColumns+` from `+revealFrom+` where r.id = $1`, id))
		return err
	})
	if err != nil {
		switch {
		case errors.Is(err, ErrRevealRequestNotFound), errors.Is(err, ErrRevealNotPending),
			errors.Is(err, ErrRevealNotRequester):
			return RevealRequest{}, err
		}
		return RevealRequest{}, fmt.Errorf("store: cancel reveal request: %w", err)
	}
	return out, nil
}

// IncidentUserRef is the recorded user of a case, for showing to the
// people a reveal was approved for.
func (db *DB) IncidentUserRef(ctx context.Context, tenantID, incidentID uuid.UUID) (string, error) {
	var ref string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select coalesce(user_ref, '') from incidents where id = $1`, incidentID).Scan(&ref)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrIncidentNotFound
	}
	return ref, err
}
