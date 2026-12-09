package ingest

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

type replayKey struct{}

func isReplay(ctx context.Context) bool { return ctx.Value(replayKey{}) != nil }

// ReplayOutcome is what replaying a dead letter did.
type ReplayOutcome struct {
	// Outcome is "accepted", "duplicate" or "rejected".
	Outcome string `json:"outcome"`
	// Reason is the rejection message, when refused again.
	Reason string `json:"reason,omitempty"`
}

// ErrNotReplayable is a dead letter whose payload was too large to keep.
var ErrNotReplayable = errors.New("ingest: this event was too large to keep and cannot be replayed")

// ReplayDeadLetter sends one refused event through ingest again, as the
// device that sent it: the same validation, scoring and incident rules as
// any event. Accepted or a duplicate, the dead letter is removed; refused
// again, it stays with the new reason.
func (s *Service) ReplayDeadLetter(ctx context.Context, tenantID, id uuid.UUID) (ReplayOutcome, error) {
	d, err := s.db.GetDeadLetter(ctx, tenantID, id)
	if err != nil {
		return ReplayOutcome{}, err
	}
	var ev protocol.Event
	if err := json.Unmarshal(d.Raw, &ev); err != nil || string(d.Raw) == `{"truncated":true}` {
		return ReplayOutcome{}, ErrNotReplayable
	}
	ack, err := s.Ingest(context.WithValue(ctx, replayKey{}, true),
		tenancy.Device{TenantID: tenantID, DeviceID: d.DeviceID}, protocol.EventBatch{Events: []protocol.Event{ev}})
	if err != nil {
		return ReplayOutcome{}, err
	}
	now := s.now()
	switch {
	case len(ack.Accepted) > 0:
		return ReplayOutcome{Outcome: "accepted"}, s.db.DeleteDeadLetter(ctx, tenantID, id)
	case len(ack.Duplicate) > 0:
		return ReplayOutcome{Outcome: "duplicate"}, s.db.DeleteDeadLetter(ctx, tenantID, id)
	}
	var reason string
	for _, r := range ack.Rejected {
		reason = r
	}
	code := ReasonUnknown
	if _, err := s.validate(tenancy.Device{TenantID: tenantID, DeviceID: d.DeviceID}, ev, now); err != nil {
		code = reasonOf(err)
	}
	if err := s.db.NoteDeadLetterReplay(ctx, tenantID, id, code, reason, now); err != nil {
		return ReplayOutcome{}, err
	}
	return ReplayOutcome{Outcome: "rejected", Reason: reason}, nil
}
