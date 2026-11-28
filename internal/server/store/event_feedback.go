package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// An analyst's "Not sensitive?" on one event (GA14, migration 0151).

// ErrEventNotFound is returned when an event id names no event in the
// caller's tenant -- including one that exists in another tenant, which RLS
// makes indistinguishable from one that never existed.
var ErrEventNotFound = errors.New("store: event not found")

// EventFeedback is one analyst's report that an event's match was not the
// sensitive data the detector took it for.
type EventFeedback struct {
	ID         uuid.UUID  `json:"id"`
	EventID    uuid.UUID  `json:"event_id"`
	Detector   string     `json:"detector"`
	Note       string     `json:"note,omitempty"`
	ReportedBy *uuid.UUID `json:"reported_by,omitempty"`
	ReportedAt time.Time  `json:"reported_at"`
}

// EventForFeedback reads the two facts a report needs about its event: when
// it happened (the partition key the row records) and which detectors it
// matched, so the handler can refuse a detector the event never named.
func (db *DB) EventForFeedback(ctx context.Context, tenantID, eventID uuid.UUID) (time.Time, []string, error) {
	var at time.Time
	var detectors []string
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select occurred_at,
			       coalesce(array(select jsonb_object_keys(case when jsonb_typeof(matches) = 'object'
			                                                    then matches else '{}'::jsonb end)), '{}')
			from events where id = $1`, eventID).Scan(&at, &detectors)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrEventNotFound
		}
		return err
	})
	return at, detectors, err
}

// ReportEventNotSensitive records (or updates) the caller's report on an
// event. One report per analyst per event: a second report replaces the
// detector and note of the first rather than counting twice.
func (db *DB) ReportEventNotSensitive(ctx context.Context, tenantID, eventID uuid.UUID,
	occurredAt time.Time, detector, note string, by uuid.UUID) (EventFeedback, error) {
	fb := EventFeedback{ID: NewID(), EventID: eventID, Detector: detector, Note: note, ReportedBy: &by}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			insert into event_feedback (id, tenant_id, event_id, occurred_at, detector, note, reported_by)
			values ($1, $2, $3, $4, $5, $6, $7)
			on conflict (tenant_id, event_id, reported_by) do update
			set detector = excluded.detector, note = excluded.note, reported_at = now()
			returning id, reported_at`,
			fb.ID, tenantID, eventID, occurredAt, detector, note, by,
		).Scan(&fb.ID, &fb.ReportedAt)
	})
	if err != nil {
		return EventFeedback{}, fmt.Errorf("store: report event not sensitive: %w", err)
	}
	return fb, nil
}

// WithdrawEventReport removes the caller's own report on an event. Reports
// false when there was none.
func (db *DB) WithdrawEventReport(ctx context.Context, tenantID, eventID, by uuid.UUID) (bool, error) {
	var n int64
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx,
			`delete from event_feedback where event_id = $1 and reported_by = $2`, eventID, by)
		n = tag.RowsAffected()
		return err
	})
	return n > 0, err
}

// EventReportState is what the console shows on an event row: how many
// analysts reported it as not sensitive, and whether the caller is one.
type EventReportState struct {
	Count int  `json:"count"`
	Mine  bool `json:"mine"`
	// MyDetector is the detector the caller's own report names, "" when it
	// names none or there is no report of theirs: so the console says
	// "Reported: PAN not sensitive" after a reload as it did on the click.
	MyDetector string `json:"my_detector,omitempty"`
}

// EventReportsFor returns the report state of each event that has any.
func (db *DB) EventReportsFor(ctx context.Context, tenantID, me uuid.UUID, eventIDs []uuid.UUID) (map[uuid.UUID]EventReportState, error) {
	out := map[uuid.UUID]EventReportState{}
	if len(eventIDs) == 0 {
		return out, nil
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select event_id, count(*), bool_or(reported_by = $2),
			       coalesce(max(detector) filter (where reported_by = $2), '')
			from event_feedback where event_id = any($1)
			group by event_id`, eventIDs, me)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			var st EventReportState
			var mine *bool
			if err := rows.Scan(&id, &st.Count, &mine, &st.MyDetector); err != nil {
				return err
			}
			st.Mine = mine != nil && *mine
			out[id] = st
		}
		return rows.Err()
	})
	return out, err
}

// DetectorFeedback is the Tuning view's count of analyst reports per
// detector over a window.
type DetectorFeedback struct {
	Detector string    `json:"detector"`
	Reports  int       `json:"reports"`
	Events   int       `json:"events"`
	LastAt   time.Time `json:"last_at"`
}

// EventFeedbackByDetector counts reports since a time, per detector, most
// reported first. Counts about detectors, not about people.
func (db *DB) EventFeedbackByDetector(ctx context.Context, tenantID uuid.UUID, since time.Time) ([]DetectorFeedback, error) {
	out := []DetectorFeedback{}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select detector, count(*), count(distinct event_id), max(reported_at)
			from event_feedback where reported_at >= $1
			group by detector
			order by count(*) desc, detector`, since)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d DetectorFeedback
			if err := rows.Scan(&d.Detector, &d.Reports, &d.Events, &d.LastAt); err != nil {
				return err
			}
			out = append(out, d)
		}
		return rows.Err()
	})
	return out, err
}
