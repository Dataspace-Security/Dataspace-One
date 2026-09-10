package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/dataspace-security/dlp/internal/policy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ReplayEvent is a stored event reconstituted into evaluator input.
//
// Replay is possible because the decision loop's inputs -- label, detector
// counts and confidences, channel, destination, actor -- are exactly what an
// event records. That was not an accident: docs/POLICY_MODEL.md §3 requires
// simulation, and an evaluator that could not be replayed would have had to be
// rebuilt to get it.
type ReplayEvent struct {
	EventID    string
	OccurredAt time.Time
	DeviceID   uuid.UUID
	ObjectPath string
	// Actual is the verdict that was recorded at the time, so a simulation can
	// report what would change rather than only what would match.
	Actual string
	Input  policy.Input
}

// detectorMatch mirrors the shape ingest writes into events.matches.
type detectorMatch struct {
	Count      int     `json:"count"`
	Confidence float64 `json:"confidence"`
}

// ReplayWindow bounds a simulation. Bigger is a better estimate and a slower
// page; two weeks of a real fleet is plenty to see whether a rule is noisy.
const ReplayWindow = 14 * 24 * time.Hour

// MaxReplayEvents caps one simulation.
//
// A tenant with millions of events must not be able to turn a console click
// into a table scan. When the cap bites, the simulation says so rather than
// quietly reporting a partial answer as if it were complete.
const MaxReplayEvents = 20_000

// ReplayEvents loads recent events as evaluator inputs.
func (db *DB) ReplayEvents(ctx context.Context, tenantID uuid.UUID, since time.Time, limit int) ([]ReplayEvent, error) {
	if limit <= 0 || limit > MaxReplayEvents {
		limit = MaxReplayEvents
	}

	var out []ReplayEvent
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select event_id, occurred_at, device_id, coalesce(object_path, ''),
			       coalesce(actor_user, ''), channel, coalesce(label, ''),
			       matches, coalesce(destination_kind, ''),
			       coalesce(destination_detail, ''), verdict,
			       coalesce(actor_process, '')
			from events
			where occurred_at >= $1
			order by occurred_at desc
			limit $2`, since, limit)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var (
				ev         ReplayEvent
				user       string
				channel    string
				label      string
				rawMatches json.RawMessage
				destKind   string
				destDetail string
				process    string
			)
			if err := rows.Scan(&ev.EventID, &ev.OccurredAt, &ev.DeviceID, &ev.ObjectPath,
				&user, &channel, &label, &rawMatches, &destKind, &destDetail,
				&ev.Actual, &process); err != nil {
				return err
			}

			counts := map[string]int{}
			confidence := map[string]float64{}
			if len(rawMatches) > 0 {
				var decoded map[string]detectorMatch
				if err := json.Unmarshal(rawMatches, &decoded); err == nil {
					for name, m := range decoded {
						counts[name] = m.Count
						confidence[name] = m.Confidence
					}
				}
			}

			ev.Input = policy.Input{
				At:         ev.OccurredAt,
				Channel:    policy.Channel(channel),
				Label:      label,
				Counts:     counts,
				Confidence: confidence,
				User:       user,
				DeviceID:   ev.DeviceID.String(),
				Process:    process,
				Destination: policy.Destination{
					Kind:   destKind,
					Domain: destDetail,
					Serial: destDetail,
				},
			}
			out = append(out, ev)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: replay events: %w", err)
	}
	return out, nil
}

// CountEventsSince reports how many events exist in a window, so a simulation
// can tell the operator when it only looked at part of the history.
func (db *DB) CountEventsSince(ctx context.Context, tenantID uuid.UUID, since time.Time) (int, error) {
	var n int
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx,
			`select count(*) from events where occurred_at >= $1`, since).Scan(&n)
	})
	return n, err
}
