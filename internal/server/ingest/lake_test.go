package ingest_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/objstore"
	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/lake"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// flakyStore fails Put while failing is set, like an object store that is down.
type flakyStore struct {
	objstore.Store
	failing atomic.Bool
}

func (f *flakyStore) Put(ctx context.Context, key string, r io.Reader, opts objstore.PutOptions) error {
	if f.failing.Load() {
		return errors.New("object store is down")
	}
	return f.Store.Put(ctx, key, r, opts)
}

// withLake wires a running sink over a temp filesystem store into the harness
// service. Linger is short so tiered-mode group commits do not slow the test.
func (h *harness) withLake(t *testing.T, mode string) (*flakyStore, *lake.Sink) {
	t.Helper()
	fs, err := objstore.NewFS(t.TempDir())
	if err != nil {
		t.Fatalf("NewFS: %v", err)
	}
	st := &flakyStore{Store: fs}
	sink := lake.NewSink(st, "test", lake.Options{
		Linger: 10 * time.Millisecond, MaxAttempts: 1, RetryBackoff: time.Millisecond,
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { sink.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })

	h.svc.SetLake(sink, mode)
	return st, sink
}

// lakeRecords reads back everything the lake holds for the harness tenant.
func (h *harness) lakeRecords(t *testing.T, st objstore.Store) []lake.Record {
	t.Helper()
	var out []lake.Record
	q := lake.Query{From: h.now.Add(-time.Hour), To: h.now.Add(time.Hour)}
	for {
		next, err := lake.NewObjectScanner(st).Query(context.Background(), h.tenant.ID, q, func(r lake.Record) error {
			out = append(out, r)
			return nil
		})
		if err != nil {
			t.Fatalf("lake query: %v", err)
		}
		if next == "" {
			return out
		}
		q.Cursor = next
	}
}

func (h *harness) storedEventCount(t *testing.T) int {
	t.Helper()
	events, err := h.env.DB.ListEvents(context.Background(), h.tenant.ID, store.EventFilter{})
	if err != nil {
		t.Fatal(err)
	}
	return len(events)
}

func allowEvent(h *harness, id string) protocol.Event {
	ev := h.event(id)
	ev.Verdict.Action = "allow"
	ev.Verdict.Enforced = false
	return ev
}

func TestMirrorModeKeepsPostgresAndCopiesToTheLake(t *testing.T) {
	h := newHarness(t)
	st, sink := h.withLake(t, lake.ModeMirror)

	block := h.event(newEventID())
	block.Evidence = []byte("sealed-evidence-bytes")
	allow := allowEvent(h, newEventID())

	ack := h.ingest(t, block, allow)
	if len(ack.Accepted) != 2 {
		t.Fatalf("accepted = %v, rejected = %v", ack.Accepted, ack.Rejected)
	}
	if n := h.storedEventCount(t); n != 2 {
		t.Errorf("Postgres holds %d events in mirror mode, want 2 (unchanged)", n)
	}

	sink.Flush(context.Background())
	recs := h.lakeRecords(t, st)
	if len(recs) != 2 {
		t.Fatalf("lake holds %d records, want 2", len(recs))
	}
	for _, r := range recs {
		if r.TenantID != h.tenant.ID || r.DeviceID != h.device.DeviceID {
			t.Errorf("record has tenant %s device %s, want the batch's own", r.TenantID, r.DeviceID)
		}
		body, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.ToLower(string(body)), "evidence") || strings.Contains(string(body), "sealed-evidence-bytes") {
			t.Errorf("a lake record carries evidence: %s", body)
		}
	}
}

func TestMirrorModeSurvivesAnObjectStoreOutage(t *testing.T) {
	h := newHarness(t)
	st, sink := h.withLake(t, lake.ModeMirror)
	st.failing.Store(true)

	ack := h.ingest(t, h.event(newEventID()), allowEvent(h, newEventID()))
	sink.Flush(context.Background()) // fails; must not matter to ingest
	if len(ack.Accepted) != 2 {
		t.Fatalf("an object store outage failed mirror-mode ingest: accepted = %v", ack.Accepted)
	}
	if n := h.storedEventCount(t); n != 2 {
		t.Errorf("Postgres holds %d events, want 2", n)
	}
}

func TestMirrorModeDoesNotWriteADuplicateTwice(t *testing.T) {
	h := newHarness(t)
	st, sink := h.withLake(t, lake.ModeMirror)

	ev := h.event(newEventID())
	h.ingest(t, ev)
	h.ingest(t, ev) // the agent retried
	sink.Flush(context.Background())

	if n := len(h.lakeRecords(t, st)); n != 1 {
		t.Errorf("lake holds %d records for one event sent twice, want 1", n)
	}
}

func TestTieredModeKeepsTelemetryOutOfPostgres(t *testing.T) {
	h := newHarness(t)
	st, _ := h.withLake(t, lake.ModeTiered)

	block := h.event(newEventID())
	allow := allowEvent(h, newEventID())

	ack := h.ingest(t, block, allow)
	if len(ack.Accepted) != 2 {
		t.Fatalf("accepted = %v, rejected = %v", ack.Accepted, ack.Rejected)
	}

	// Only the incident-worthy event is in Postgres.
	events, err := h.env.DB.ListEvents(context.Background(), h.tenant.ID, store.EventFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].EventID != block.EventID {
		t.Fatalf("Postgres holds %d events, want only the block event", len(events))
	}

	// AppendDurable returned before Ingest did, so the allow event is already
	// in the lake with no explicit flush. The block event is mirrored best
	// effort and may still be buffered.
	found := false
	for _, r := range h.lakeRecords(t, st) {
		if r.EventID == allow.EventID {
			found = true
		}
	}
	if !found {
		t.Error("the allow event was acknowledged but is not in the lake")
	}
}

func TestTieredModeRefusesTheBatchWhenTheLakeFails(t *testing.T) {
	h := newHarness(t)
	st, _ := h.withLake(t, lake.ModeTiered)
	st.failing.Store(true)

	allow := allowEvent(h, newEventID())
	_, err := h.svc.Ingest(context.Background(), h.device, protocol.EventBatch{Events: []protocol.Event{allow}})
	if err == nil {
		t.Fatal("Ingest succeeded while the lake could not store the event: the agent would drop its only copy")
	}
	if n := h.storedEventCount(t); n != 0 {
		t.Errorf("Postgres holds %d events, want 0", n)
	}

	// Once the store is back the retry is accepted and lands in the lake.
	st.failing.Store(false)
	ack := h.ingest(t, allow)
	if len(ack.Accepted) != 1 {
		t.Fatalf("retry accepted = %v, rejected = %v", ack.Accepted, ack.Rejected)
	}
	if n := len(h.lakeRecords(t, st)); n != 1 {
		t.Errorf("lake holds %d records after the retry, want 1", n)
	}
}

func TestWithoutALakeIngestIsUnchanged(t *testing.T) {
	h := newHarness(t)
	h.svc.SetLake(nil, lake.ModeTiered) // nil sink: every lake path is a no-op

	ack := h.ingest(t, h.event(newEventID()), allowEvent(h, newEventID()))
	if len(ack.Accepted) != 2 {
		t.Fatalf("accepted = %v, rejected = %v", ack.Accepted, ack.Rejected)
	}
	if n := h.storedEventCount(t); n != 2 {
		t.Errorf("Postgres holds %d events, want 2", n)
	}
}
