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

// ErrIncidentNotFound is returned when a write names an incident the tenant
// does not have: one that never existed, or one that is another tenant's,
// which is the same answer from where the caller stands.
var ErrIncidentNotFound = errors.New("store: incident not found")

// IncidentNote is one entry in an incident's written record.
type IncidentNote struct {
	ID          uuid.UUID  `json:"id"`
	IncidentID  uuid.UUID  `json:"incident_id"`
	AuthorID    *uuid.UUID `json:"author_id,omitempty"`
	AuthorEmail string     `json:"author_email"`
	Body        string     `json:"body"`
	CreatedAt   time.Time  `json:"created_at"`
}

// AddIncidentNote appends to an incident's record.
//
// Append only. The table grants insert and select and nothing else, so a note
// cannot be edited or deleted even by the account that wrote it -- an
// investigation note that can be rewritten after the fact is worth nothing in
// the review it exists for.
func (db *DB) AddIncidentNote(ctx context.Context, tenantID, incidentID, authorID uuid.UUID, authorEmail, body string) (IncidentNote, error) {
	note := IncidentNote{
		ID: NewID(), IncidentID: incidentID, AuthorID: &authorID,
		AuthorEmail: authorEmail, Body: body,
	}

	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			insert into incident_notes (id, tenant_id, incident_id, author_id, author_email, body)
			values ($1, $2, $3, $4, $5, $6)
			returning created_at`,
			note.ID, tenantID, incidentID, authorID, authorEmail, body,
		).Scan(&note.CreatedAt)
	})
	// The foreign key is on (tenant_id, incident_id), so a violation is
	// exactly "this tenant has no such incident".
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23503" {
		return IncidentNote{}, ErrIncidentNotFound
	}
	if err != nil {
		return IncidentNote{}, fmt.Errorf("store: add incident note: %w", err)
	}
	return note, nil
}

func (db *DB) ListIncidentNotes(ctx context.Context, tenantID, incidentID uuid.UUID) ([]IncidentNote, error) {
	var out []IncidentNote
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, incident_id, author_id, author_email, body, created_at
			from incident_notes
			where incident_id = $1
			order by created_at`, incidentID)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var n IncidentNote
			if err := rows.Scan(&n.ID, &n.IncidentID, &n.AuthorID,
				&n.AuthorEmail, &n.Body, &n.CreatedAt); err != nil {
				return err
			}
			out = append(out, n)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if len(out) > 0 {
			return nil
		}
		// No notes: say whether that is because there are none or because there
		// is no such incident (or it is another tenant's, which RLS hides).
		// Answering 200 with an empty list for both made this the one incident
		// route that did not tell the two apart.
		var exists bool
		if err := tx.QueryRow(ctx,
			`select exists (select 1 from incidents where id = $1)`, incidentID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrIncidentNotFound
		}
		return nil
	})
	return out, err
}

// ErrIncidentChanged is returned when a write carried a precondition -- the
// status the caller last saw, or the owner it last saw -- and the incident no
// longer matches it: someone else, or the same person in another tab, changed
// it first. The caller must re-read before acting, because the action was
// chosen against a state that no longer exists.
type ErrIncidentChanged struct {
	// Status and AssignedTo are what the incident holds now.
	Status     string
	AssignedTo *uuid.UUID
}

func (e *ErrIncidentChanged) Error() string {
	return "store: incident changed since it was read (now " + e.Status + ")"
}

// IncidentPrecondition is what a caller believes about an incident before
// writing to it. Each part is checked only when set; the zero value checks
// nothing, which is what callers without a read to compare against (the
// integrations, the bulk paths) pass.
type IncidentPrecondition struct {
	// Status, when non-empty, is the status the caller last saw.
	Status string
	// CheckOwner says to compare the owner; Owner is the one the caller last
	// saw, nil meaning unassigned.
	CheckOwner bool
	Owner      *uuid.UUID
}

// where is the extra SQL condition, with its arguments numbered from next.
func (pc IncidentPrecondition) where(next int) (string, []any) {
	var (
		sql  string
		args []any
	)
	if pc.Status != "" {
		sql += fmt.Sprintf(" and status = $%d", next)
		args = append(args, pc.Status)
		next++
	}
	if pc.CheckOwner {
		sql += fmt.Sprintf(" and assigned_to is not distinct from $%d::uuid", next)
		args = append(args, pc.Owner)
	}
	return sql, args
}

// incidentMissOrChanged tells "no such incident" from "it moved under you"
// after an update touched no row.
func incidentMissOrChanged(ctx context.Context, tx pgx.Tx, incidentID uuid.UUID, pc IncidentPrecondition) error {
	if pc.Status == "" && !pc.CheckOwner {
		return pgx.ErrNoRows
	}
	var changed ErrIncidentChanged
	err := tx.QueryRow(ctx, `select status, assigned_to from incidents where id = $1`, incidentID).
		Scan(&changed.Status, &changed.AssignedTo)
	if errors.Is(err, pgx.ErrNoRows) {
		return pgx.ErrNoRows
	}
	if err != nil {
		return err
	}
	return &changed
}

// AssignIncident gives an incident an owner, or clears it when to is nil.
//
// Assigning also moves a new incident to investigating. An incident with an
// owner that still reads "new" is a queue that lies to the next analyst who
// looks at it.
func (db *DB) AssignIncident(ctx context.Context, tenantID, incidentID uuid.UUID, to *uuid.UUID) error {
	return db.AssignIncidentIf(ctx, tenantID, incidentID, to, IncidentPrecondition{})
}

// AssignIncidentIf is AssignIncident, refused with *ErrIncidentChanged when
// the incident no longer matches what the caller last saw.
func (db *DB) AssignIncidentIf(ctx context.Context, tenantID, incidentID uuid.UUID, to *uuid.UUID, pc IncidentPrecondition) error {
	cond, extra := pc.where(3)
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update incidents
			set assigned_to = $2::uuid,
			    status = case
			        when $2::uuid is not null and status = 'new' then 'investigating'
			        else status
			    end,
			    updated_at = now()
			where id = $1`+cond, append([]any{incidentID, to}, extra...)...)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return incidentMissOrChanged(ctx, tx, incidentID, pc)
		}
		return nil
	})
}

// SetIncidentStatus moves an incident between new, investigating and
// waiting (on someone outside the security team).
//
// Resolution is deliberately not reachable here: closing a case requires a
// resolution, and ResolveIncident is the only way to set one. A status field
// that can reach 'resolved' with resolution left null would make every
// false-positive-rate number in the compliance reporting wrong.
func (db *DB) SetIncidentStatus(ctx context.Context, tenantID, incidentID uuid.UUID, status string) error {
	return db.SetIncidentStatusIf(ctx, tenantID, incidentID, status, IncidentPrecondition{})
}

// SetIncidentStatusIf is SetIncidentStatus with a precondition. Setting a
// status clears a resolution, so a tab that last saw the incident open and
// sends "waiting" after someone else resolved it would silently reopen the
// case and erase its verdict; with pc.Status set, that write is refused with
// *ErrIncidentChanged instead.
func (db *DB) SetIncidentStatusIf(ctx context.Context, tenantID, incidentID uuid.UUID, status string, pc IncidentPrecondition) error {
	if status != "new" && status != "investigating" && status != "waiting" {
		return fmt.Errorf("store: %q is not a status this call may set", status)
	}
	cond, extra := pc.where(3)
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update incidents
			set status = $2, resolution = null, resolved_by = null, resolved_at = null,
			    fp_detector = null, fp_cause = null,
			    updated_at = now()
			where id = $1`+cond, append([]any{incidentID, status}, extra...)...)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return incidentMissOrChanged(ctx, tx, incidentID, pc)
		}
		return nil
	})
}

// --- Evidence -------------------------------------------------------------

// ErrNoEvidence means the event exists and carries no evidence, which is the
// ordinary case: capture is off unless a policy asked for it.
var ErrNoEvidence = fmt.Errorf("store: no evidence was captured for that event")

// EventEvidence returns the redacted match evidence for one event.
//
// Its own query rather than a column on the event list, because this is the
// only data in the product that is gated on a grant beyond tenancy, and every
// read of it is audited. Loading it alongside ordinary event fields would mean
// it travelled to callers who never asked for it and were never checked.
func (db *DB) EventEvidence(ctx context.Context, tenantID, eventID uuid.UUID) ([]byte, error) {
	var evidence []byte

	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`select evidence from events where id = $1`, eventID).Scan(&evidence)
	})
	if err != nil {
		return nil, err
	}
	if len(evidence) == 0 {
		return nil, ErrNoEvidence
	}
	return evidence, nil
}
