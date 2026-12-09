package store

import (
	"context"
	"fmt"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/risk"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// RaiseSeverityForRisk returns the higher of a severity and the risk band of
// a score, in the shared severity vocabulary (protocol.Severities). A
// severity it does not recognise is treated as absent.
//
// Raise, never lower: the verdict and label say what kind of thing happened,
// and a low score -- a first offence on a quiet afternoon -- does not make a
// block less of a block.
func RaiseSeverityForRisk(severity string, score int) string {
	band := string(risk.BandOf(score))
	if protocol.SeverityRank(band) > protocol.SeverityRank(severity) {
		return band
	}
	return severity
}

// CorrelatedEvent is one event of a user action, as the console lists the
// rest of an action beside the event an analyst is looking at.
type CorrelatedEvent struct {
	ID         uuid.UUID  `json:"id"`
	IncidentID *uuid.UUID `json:"incident_id,omitempty"`
	OccurredAt time.Time  `json:"occurred_at"`
	Channel    string     `json:"channel"`
	Operation  string     `json:"operation"`
	ObjectPath string     `json:"object_path,omitempty"`
	Verdict    string     `json:"verdict"`
	Severity   string     `json:"severity,omitempty"`
}

// MaxCorrelatedEvents bounds one action's listing. A copy of ten thousand
// files is one action, and the console shows the first of them and the count.
const MaxCorrelatedEvents = 200

// EventsByCorrelation returns the events sharing a correlation id, oldest
// first, at most MaxCorrelatedEvents, and how many there are in all.
//
// The id is the agent's and opaque: it is matched exactly, under the tenant's
// RLS, so an id another tenant's agent happened to use finds nothing here.
func (db *DB) EventsByCorrelation(ctx context.Context, tenantID uuid.UUID, correlationID string) ([]CorrelatedEvent, int, error) {
	out := []CorrelatedEvent{}
	total := 0
	if correlationID == "" {
		return out, 0, nil
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx,
			`select count(*) from events where correlation_id = $1`, correlationID).Scan(&total); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			select id, incident_id, occurred_at,
			       channel, operation, coalesce(object_path, ''), verdict, coalesce(severity, '')
			from events
			where correlation_id = $1
			order by occurred_at, id
			limit $2`, correlationID, MaxCorrelatedEvents)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (CorrelatedEvent, error) {
			var e CorrelatedEvent
			err := row.Scan(&e.ID, &e.IncidentID, &e.OccurredAt, &e.Channel, &e.Operation,
				&e.ObjectPath, &e.Verdict, &e.Severity)
			return e, err
		})
		return err
	})
	if err != nil {
		return nil, 0, fmt.Errorf("store: events by correlation: %w", err)
	}
	return out, total, nil
}
