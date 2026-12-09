package agentapi_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/google/uuid"
)

// PRD Rule 3: every event an endpoint's spool loses reaches the server as a
// record -- how many, why, how important, and when -- not only as a count.
func TestADropReportIsStoredAsARecord(t *testing.T) {
	f := newFixture(t)
	cert, enrolled := f.enroll(t, f.newToken(t, 1), "MACHINE-1")
	client := f.client(cert)

	oldest := time.Now().Add(-3 * 24 * time.Hour).UTC().Truncate(time.Millisecond)
	newest := time.Now().Add(-time.Hour).UTC().Truncate(time.Millisecond)
	resp, body := f.post(t, client, "/api/agent/v1/heartbeat", protocol.Heartbeat{
		AgentVersion: "1.0.0",
		Health: protocol.Health{
			EventsDropped: 5,
			Drops: &protocol.DropReport{
				Count: 5,
				// "made_up" is not a reason the agent defines and must not be
				// stored; the count is kept regardless.
				ByReason:   map[string]int{"evicted": 4, "refused": 1, "made_up": 9},
				ByPriority: map[string]int{"low": 4, "critical": 1},
				OldestAt:   oldest, NewestAt: newest, Since: newest,
			},
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body %s", resp.StatusCode, body)
	}
	// A clean beat adds no record.
	if resp, body := f.post(t, client, "/api/agent/v1/heartbeat", protocol.Heartbeat{AgentVersion: "1.0.0"}); resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body %s", resp.StatusCode, body)
	}

	deviceID := uuid.MustParse(enrolled.DeviceID)
	rows, err := f.env.DB.EventDrops(context.Background(), f.tenant.ID, deviceID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("%d drop records, want 1", len(rows))
	}
	r := rows[0]
	if r.Dropped != 5 || r.ByReason["evicted"] != 4 || r.ByReason["refused"] != 1 || r.ByPriority["critical"] != 1 {
		t.Errorf("stored %+v", r)
	}
	if _, ok := r.ByReason["made_up"]; ok {
		t.Error("an unknown reason was stored")
	}
	if r.OldestAt == nil || !r.OldestAt.Equal(oldest) || r.NewestAt == nil || !r.NewestAt.Equal(newest) {
		t.Errorf("time span %v .. %v, want %v .. %v", r.OldestAt, r.NewestAt, oldest, newest)
	}
	if got := f.droppedTotal(t); got != 5 {
		t.Errorf("health_events_dropped = %d, want 5", got)
	}
}
