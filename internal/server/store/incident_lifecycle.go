package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The incident lifecycle (PRD 51, 0451): new, triaged, investigating (with
// waiting beside it), escalated, resolved, closed; a resolved or closed case
// that returns to an open status is reopened.
//
// Assigned is not a status: it is the assigned_to field, and assigning a new
// or triaged incident moves it to investigating (AssignIncident). See 0451's
// header for why.
const (
	IncidentNew           = "new"
	IncidentTriaged       = "triaged"
	IncidentInvestigating = "investigating"
	IncidentWaiting       = "waiting"
	IncidentEscalated     = "escalated"
	IncidentResolved      = "resolved"
	IncidentClosed        = "closed"
)

// IncidentStatuses is every status, in lifecycle order.
var IncidentStatuses = []string{
	IncidentNew, IncidentTriaged, IncidentInvestigating, IncidentWaiting,
	IncidentEscalated, IncidentResolved, IncidentClosed,
}

// OpenIncidentStatuses are the statuses a case is still being worked in:
// everything but resolved and closed. The SQL in this package writes the
// same set as "status not in ('resolved', 'closed')"; a test holds the two
// together.
var OpenIncidentStatuses = []string{
	IncidentNew, IncidentTriaged, IncidentInvestigating, IncidentWaiting, IncidentEscalated,
}

// incidentTransitions is the one table of which status may follow which.
// Every writer that changes a status by request checks it -- the console,
// the bulk actions, the SIEM inbound path -- and the console reads it back
// (IncidentTransitionsFrom, through the API) to offer only moves that will
// be accepted.
//
// Choices worth stating:
//   - Any open status may be resolved. Triage is a step the PRD names, not a
//     gate: a case that is obviously a false positive is closed from new.
//   - An open case may go back to new ("put it back in the queue") from new,
//     triaged, investigating and waiting. Not from escalated: handing a case
//     up and then dropping it into the unowned queue loses who it was handed
//     to; it comes back down to investigating.
//   - Resolved may be closed, or reopened. Reopening goes to investigating,
//     as the PRD says; "new" is still accepted because the API has always
//     taken it as a reopen, and a client written against that must keep
//     working.
//   - Closed may only be reopened. Nothing changes a closed verdict in place.
//   - Resolving is not reachable through SetIncidentStatus: it needs a
//     resolution, and ResolveIncident is the only way to give one.
var incidentTransitions = map[string][]string{
	IncidentNew:           {IncidentTriaged, IncidentInvestigating, IncidentWaiting, IncidentEscalated, IncidentResolved},
	IncidentTriaged:       {IncidentNew, IncidentInvestigating, IncidentWaiting, IncidentEscalated, IncidentResolved},
	IncidentInvestigating: {IncidentNew, IncidentTriaged, IncidentWaiting, IncidentEscalated, IncidentResolved},
	IncidentWaiting:       {IncidentNew, IncidentInvestigating, IncidentEscalated, IncidentResolved},
	IncidentEscalated:     {IncidentInvestigating, IncidentWaiting, IncidentResolved},
	IncidentResolved:      {IncidentClosed, IncidentInvestigating, IncidentNew},
	IncidentClosed:        {IncidentInvestigating, IncidentNew},
}

// IsIncidentStatus reports whether s is a status.
func IsIncidentStatus(s string) bool { return slices.Contains(IncidentStatuses, s) }

// IncidentOpen reports whether a case in status s is still being worked.
func IncidentOpen(s string) bool { return slices.Contains(OpenIncidentStatuses, s) }

// CanTransitionIncident reports whether an incident in from may move to to.
// Staying where it is is not a transition and is not allowed here; callers
// that treat a repeat as a no-op check for it first.
func CanTransitionIncident(from, to string) bool {
	return slices.Contains(incidentTransitions[from], to)
}

// IncidentTransitionsFrom is the statuses an incident in from may move to,
// in lifecycle order. A copy: callers may keep or change it.
func IncidentTransitionsFrom(from string) []string {
	return slices.Clone(incidentTransitions[from])
}

// IncidentTransitionTable is the whole table, for the API to hand the
// console. A copy.
func IncidentTransitionTable() map[string][]string {
	out := make(map[string][]string, len(incidentTransitions))
	for k, v := range incidentTransitions {
		out[k] = slices.Clone(v)
	}
	return out
}

// incidentSourcesOf is every status that may move to to, for the bulk
// writes, which check the table in their WHERE clause rather than row by row.
func incidentSourcesOf(to string) []string {
	var out []string
	for _, from := range IncidentStatuses {
		if CanTransitionIncident(from, to) {
			out = append(out, from)
		}
	}
	return out
}

// ErrIncidentTransition is a status change the lifecycle does not allow from
// where the incident is now. Allowed is where it could go instead.
type ErrIncidentTransition struct {
	From, To string
	Allowed  []string
}

func (e *ErrIncidentTransition) Error() string {
	return fmt.Sprintf("store: an incident that is %s cannot move to %s", e.From, e.To)
}

// IncidentChange is why a status changed, and who changed it when that was
// not a signed-in person, for the status history (0451). Both optional: the
// signed-in person is bound by InTenant already, and a change with neither
// is recorded as the product's own.
type IncidentChange struct {
	// Reason is the analyst's or integration's own words, at most 2000
	// characters.
	Reason string
	// Actor names a system actor -- "SIEM (splunk)" -- when no person made
	// the change. When set it is the name on the history row even though a
	// principal is bound (the SIEM path runs as an API key's account, which
	// is not who decided); the account's id is still kept as actor_id.
	// Console handlers leave it empty, so the person is recorded.
	Actor string
}

// bindIncidentChange hands the reason and system actor to the history
// trigger for the rest of the transaction.
func bindIncidentChange(ctx context.Context, tx pgx.Tx, ch IncidentChange) error {
	if ch.Reason == "" && ch.Actor == "" {
		return nil
	}
	_, err := tx.Exec(ctx,
		`select set_config('app.incident_reason', $1, true), set_config('app.incident_actor', $2, true)`,
		clip(strings.TrimSpace(ch.Reason), 2000), clip(strings.TrimSpace(ch.Actor), 320))
	if err != nil {
		return fmt.Errorf("store: bind incident change: %w", err)
	}
	return nil
}

// lockIncidentFor reads an incident's status under a row lock, so the
// transition check and the write that follows it see the same row, and
// checks the caller's precondition. pgx.ErrNoRows for an incident the tenant
// does not have.
func lockIncidentFor(ctx context.Context, tx pgx.Tx, incidentID uuid.UUID, pc IncidentPrecondition) (string, error) {
	var (
		status string
		owner  *uuid.UUID
	)
	if err := tx.QueryRow(ctx,
		`select status, assigned_to from incidents where id = $1 for update`, incidentID).
		Scan(&status, &owner); err != nil {
		return "", err
	}
	stale := (pc.Status != "" && pc.Status != status) ||
		(pc.CheckOwner && !sameOwner(pc.Owner, owner))
	if stale {
		return "", &ErrIncidentChanged{Status: status, AssignedTo: owner}
	}
	return status, nil
}

func sameOwner(a, b *uuid.UUID) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// SetIncidentStatusAs moves an incident to status to along the lifecycle,
// recording ch on the history row. A move to where it already is changes
// nothing and is not an error, so a retried request (a SIEM retrying on a
// timeout) is harmless.
//
// Moving to an open status clears any resolution (it is a reopen when the
// incident was resolved or closed; the trigger counts it). Moving to closed
// keeps the resolution and its false-positive detail and stamps the close.
func (db *DB) SetIncidentStatusAs(ctx context.Context, tenantID, incidentID uuid.UUID, to string, ch IncidentChange, pc IncidentPrecondition) error {
	if !IsIncidentStatus(to) || to == IncidentResolved {
		return fmt.Errorf("store: %q is not a status this call may set", to)
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		from, err := lockIncidentFor(ctx, tx, incidentID, pc)
		if err != nil {
			return err
		}
		if from == to {
			return nil
		}
		if !CanTransitionIncident(from, to) {
			return &ErrIncidentTransition{From: from, To: to, Allowed: IncidentTransitionsFrom(from)}
		}
		if err := bindIncidentChange(ctx, tx, ch); err != nil {
			return err
		}
		if to == IncidentClosed {
			_, err = tx.Exec(ctx, `
				update incidents
				set status = 'closed', closed_at = now(),
				    closed_by = nullif(current_setting('app.actor_id', true), '')::uuid,
				    updated_at = now()
				where id = $1`, incidentID)
			return err
		}
		_, err = tx.Exec(ctx, `
			update incidents
			set status = $2, resolution = null, resolved_by = null, resolved_at = null,
			    fp_detector = null, fp_cause = null,
			    updated_at = now()
			where id = $1`, incidentID, to)
		return err
	})
}

// IncidentStatusChange is one row of an incident's status history.
type IncidentStatusChange struct {
	ID         uuid.UUID  `json:"id"`
	FromStatus string     `json:"from_status"`
	ToStatus   string     `json:"to_status"`
	ActorID    *uuid.UUID `json:"actor_id,omitempty"`
	Actor      string     `json:"actor"`
	Reason     string     `json:"reason,omitempty"`
	Reopened   bool       `json:"reopened,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// IncidentStatusHistory returns every status change of an incident, oldest
// first. ErrIncidentNotFound for an incident the tenant does not have.
func (db *DB) IncidentStatusHistory(ctx context.Context, tenantID, incidentID uuid.UUID) ([]IncidentStatusChange, error) {
	out := []IncidentStatusChange{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx,
			`select exists (select 1 from incidents where id = $1)`, incidentID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrIncidentNotFound
		}
		rows, err := tx.Query(ctx, `
			select id, from_status, to_status, actor_id, actor, reason, reopened, created_at
			from incident_status_history
			where incident_id = $1
			order by created_at, id`, incidentID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (IncidentStatusChange, error) {
			var c IncidentStatusChange
			err := row.Scan(&c.ID, &c.FromStatus, &c.ToStatus, &c.ActorID, &c.Actor,
				&c.Reason, &c.Reopened, &c.CreatedAt)
			return c, err
		})
		return err
	})
	if errors.Is(err, ErrIncidentNotFound) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("store: incident status history: %w", err)
	}
	return out, nil
}
