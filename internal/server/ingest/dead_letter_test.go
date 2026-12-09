package ingest_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// A refused event is kept with its reason instead of vanishing; replaying it
// once the cause is gone stores it and clears the dead letter, and replaying
// one still refused keeps it with the new reason, without a second copy.
func TestRefusedEventsAreKeptAndReplayable(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()

	ahead := h.event(newEventID()) // a device clock two days fast
	ahead.OccurredAt = h.now.Add(48 * time.Hour)
	bad := h.event(newEventID())
	bad.Channel = "carrier-pigeon"
	good := h.event(newEventID())
	ack := h.ingest(t, ahead, bad, good)
	if len(ack.Accepted) != 1 || len(ack.Rejected) != 2 {
		t.Fatalf("ack = %+v", ack)
	}

	rows, counts, err := h.env.DB.ListDeadLetters(ctx, h.tenant.ID, "", 0)
	if err != nil || len(rows) != 2 || counts["future_timestamp"] != 1 || counts["unknown_channel"] != 1 {
		t.Fatalf("dead letters = %+v %v %v", rows, counts, err)
	}
	ids := map[string]string{}
	for _, r := range rows {
		ids[r.ReasonCode] = r.ID.String()
		if r.DeviceID != h.device.DeviceID {
			t.Fatalf("dead letter for the wrong device: %+v", r)
		}
	}

	// Still refused: kept, with a replay counted, and not copied.
	unknownID := rows[0].ID
	for _, r := range rows {
		if r.ReasonCode == "unknown_channel" {
			unknownID = r.ID
		}
	}
	out, err := h.svc.ReplayDeadLetter(ctx, h.tenant.ID, unknownID)
	if err != nil || out.Outcome != "rejected" {
		t.Fatalf("replay unknown channel: %+v %v", out, err)
	}
	rows, _, _ = h.env.DB.ListDeadLetters(ctx, h.tenant.ID, "", 0)
	if len(rows) != 2 {
		t.Fatalf("a refused replay was kept twice: %d rows", len(rows))
	}

	// The clock has caught up: the event now stores, and its dead letter goes.
	h.now = h.now.Add(48 * time.Hour)
	for _, r := range rows {
		if r.ReasonCode != "future_timestamp" {
			continue
		}
		out, err := h.svc.ReplayDeadLetter(ctx, h.tenant.ID, r.ID)
		if err != nil || out.Outcome != "accepted" {
			t.Fatalf("replay after the clock caught up: %+v %v", out, err)
		}
	}
	rows, _, _ = h.env.DB.ListDeadLetters(ctx, h.tenant.ID, "", 0)
	if len(rows) != 1 || rows[0].ReasonCode != "unknown_channel" || rows[0].ReplayCount != 1 {
		t.Fatalf("after replays: %+v", rows)
	}

	// Purged after the retention.
	// The purge is deployment-wide, so other tests' rows may go too.
	if n, err := h.env.DB.PurgeDeadLetters(ctx, time.Now().Add(31*24*time.Hour)); err != nil || n < 1 {
		t.Fatalf("purge = %d %v", n, err)
	}
	if rows, _, _ := h.env.DB.ListDeadLetters(ctx, h.tenant.ID, "", 0); len(rows) != 0 {
		t.Fatalf("still kept after the retention: %+v", rows)
	}
	_ = protocol.Schema
}
