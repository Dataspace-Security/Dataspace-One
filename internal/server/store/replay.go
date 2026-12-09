package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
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
		// Joined to devices for the operating system. A simulation that cannot
		// see it disagrees with the fleet about every `device.os` rule, and the
		// whole point of simulation is that it does not.
		rows, err := tx.Query(ctx, `
			select e.event_id, e.occurred_at, e.device_id, coalesce(e.object_path, ''),
			       coalesce(e.actor_user, ''), e.channel, e.operation, coalesce(e.label, ''),
			       e.matches, coalesce(e.destination_kind, ''),
			       coalesce(e.destination_detail, ''), e.verdict,
			       coalesce(e.actor_process, ''),
			       coalesce(e.destination_vid, ''), coalesce(e.destination_pid, ''),
			       coalesce(d.os, ''), coalesce(e.true_type, ''), e.disguised, e.policy_context
			from events e
			join devices d on d.tenant_id = e.tenant_id and d.id = e.device_id
			where e.occurred_at >= $1
			order by e.occurred_at desc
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
				operation  string
				label      string
				rawMatches json.RawMessage
				destKind   string
				destDetail string
				process    string
				destVID    string
				destPID    string
				deviceOS   string
				trueType   string
				disguised  bool
				pctx       []byte
			)
			if err := rows.Scan(&ev.EventID, &ev.OccurredAt, &ev.DeviceID, &ev.ObjectPath,
				&user, &channel, &operation, &label, &rawMatches, &destKind, &destDetail,
				&ev.Actual, &process, &destVID, &destPID, &deviceOS, &trueType, &disguised, &pctx); err != nil {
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
				Operation:  operation,
				Label:      label,
				Counts:     counts,
				Confidence: confidence,
				User:       user,
				DeviceID:   ev.DeviceID.String(),
				OS:         deviceOS,
				Process:    process,
				// The detail column holds one string whose meaning depends on
				// the kind beside it. This used to put that one string into
				// *both* Domain and Serial, so a simulation of a rule naming a
				// device serial matched browser uploads to a host of the same
				// name, and vice versa. A simulator that invents matches is
				// worse than none: it is the tool an administrator uses to
				// decide whether a blocking rule is safe to turn on.
				Destination: destinationFor(destKind, destDetail, destVID, destPID),
				TrueType:    trueType,
				Disguised:   replayDisguised(trueType, disguised),
			}
			// The context the agent decided in (PRD 3.2): an event from an
			// older agent has none, and its context conditions are unknown.
			applyEventContext(&ev.Input, pctx)
			out = append(out, ev)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: replay events: %w", err)
	}
	return out, nil
}

// replayDisguised is the stored disguised flag as evaluator input. The agent
// decides it only once it has named a type, so a row with no type was never
// decided -- nil, as on the endpoint -- and a row with one says yes or no.
func replayDisguised(trueType string, disguised bool) *bool {
	if trueType == "" {
		return nil
	}
	return &disguised
}

// destinationFor reconstitutes a stored destination into evaluator input.
//
// The kind decides what the detail column holds. Feeding it to every field
// "just in case" is how a simulation reports matches the fleet would never
// produce, and an administrator reads a simulation before enabling a rule that
// blocks people's work.
func destinationFor(kind, detail, vid, pid string) policy.Destination {
	d := policy.Destination{Kind: kind, USBVID: vid, USBPID: pid}
	if policy.KindCarriesHost(kind) {
		d.Domain = detail
		return d
	}
	// Everything else identifies a device rather than a host. A path or a
	// printer queue lands in Serial and simply matches no serial anybody has
	// written down, which is the honest outcome: the event records no serial
	// for those kinds in the first place.
	d.Serial = detail
	return d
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
