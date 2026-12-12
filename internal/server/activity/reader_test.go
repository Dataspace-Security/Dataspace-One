package activity

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/google/uuid"
)

func TestReaderQuery(t *testing.T) {
	ctx := context.Background()
	st := fsStore(t)
	a := NewArchive(st, "node", nil)
	tenant, other := uuid.New(), uuid.New()
	dev1, dev2 := uuid.New(), uuid.New()
	day := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	at := func(m int) time.Time { return day.Add(time.Duration(m) * time.Minute) }

	put := func(tn, dev uuid.UUID, recs ...protocol.Activity) {
		t.Helper()
		if err := a.Put(ctx, tn, dev, recs); err != nil {
			t.Fatal(err)
		}
	}
	put(tenant, dev1,
		protocol.Activity{ActivityID: "a1", Channel: "clipboard", Verdict: "allow", OccurredAt: at(1),
			Object: protocol.Object{Path: "/home/u/report.pdf"}},
		protocol.Activity{ActivityID: "a2", Channel: "usb", Verdict: "block", OccurredAt: at(5),
			Detectors: []protocol.MatchSummary{{Detector: "pan", Count: 2}}, EventID: "e2"},
	)
	// A retried upload: the same record twice must show once.
	put(tenant, dev1, protocol.Activity{ActivityID: "a1", Channel: "clipboard", Verdict: "allow", OccurredAt: at(1)})
	put(tenant, dev2, protocol.Activity{ActivityID: "b1", Channel: "print", Verdict: "allow", OccurredAt: at(3),
		Actor: protocol.Actor{User: "Asha"}})
	// Another day and another tenant are never read.
	put(tenant, dev1, protocol.Activity{ActivityID: "x", Channel: "usb", OccurredAt: day.AddDate(0, 0, 1)})
	put(other, dev1, protocol.Activity{ActivityID: "y", Channel: "usb", OccurredAt: at(2)})

	r := NewReader(st)
	ids := func(p Page) []string {
		var out []string
		for _, rec := range p.Records {
			out = append(out, rec.ActivityID)
		}
		return out
	}
	check := func(name string, q Query, want ...string) Page {
		t.Helper()
		q.Day = day
		p, err := r.Query(ctx, tenant, q)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got := ids(p)
		if len(got) != len(want) {
			t.Fatalf("%s: got %v, want %v", name, got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("%s: got %v, want %v", name, got, want)
			}
		}
		return p
	}

	check("whole tenant, newest first", Query{}, "a2", "b1", "a1")
	check("one device", Query{Device: dev1}, "a2", "a1")
	check("channel", Query{Channel: "print"}, "b1")
	check("verdict", Query{Verdict: "block"}, "a2")
	check("flagged", Query{Show: ShowFlagged}, "a2")
	check("clean", Query{Show: ShowClean}, "b1", "a1")
	check("search path", Query{Search: "REPORT"}, "a1")
	check("search user", Query{Search: "asha"}, "b1")
	check("search detector", Query{Search: "pan"}, "a2")

	p := check("first page", Query{Limit: 2}, "a2", "b1")
	if p.Total != 3 || p.NextOffset != 2 {
		t.Fatalf("paging: total %d next %d", p.Total, p.NextOffset)
	}
	p = check("last page", Query{Limit: 2, Offset: 2}, "a1")
	if p.NextOffset != 0 {
		t.Fatalf("last page has next offset %d", p.NextOffset)
	}

	if _, err := r.Query(ctx, tenant, Query{}); !errors.Is(err, ErrBadQuery) {
		t.Fatalf("no day: %v", err)
	}
	if _, err := r.Query(ctx, tenant, Query{Day: day, Show: "odd"}); !errors.Is(err, ErrBadQuery) {
		t.Fatalf("bad show: %v", err)
	}
}

// A day with more objects than one query reads says so.
func TestReaderTruncates(t *testing.T) {
	ctx := context.Background()
	st := fsStore(t)
	a := NewArchive(st, "node", nil)
	tenant, dev := uuid.New(), uuid.New()
	day := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	for i := range 3 {
		if err := a.Put(ctx, tenant, dev, []protocol.Activity{{ActivityID: uuid.NewString(), Channel: "usb",
			OccurredAt: day.Add(time.Duration(i) * time.Minute)}}); err != nil {
			t.Fatal(err)
		}
	}
	r := NewReader(st)
	r.maxObjects = 2
	p, err := r.Query(ctx, tenant, Query{Day: day})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Truncated || p.Total != 2 {
		t.Fatalf("truncated %v total %d", p.Truncated, p.Total)
	}
}

func TestReaderQueryRange(t *testing.T) {
	ctx := context.Background()
	st := fsStore(t)
	a := NewArchive(st, "node", nil)
	tenant, dev := uuid.New(), uuid.New()
	d1 := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	for i, id := range []string{"day10", "day11", "day12", "day13"} {
		if err := a.Put(ctx, tenant, dev, []protocol.Activity{{
			ActivityID: id, Channel: "usb", Verdict: "allow", OccurredAt: d1.AddDate(0, 0, i).Add(time.Hour),
		}}); err != nil {
			t.Fatal(err)
		}
	}
	r := NewReader(st)
	p, err := r.Query(ctx, tenant, Query{Day: d1, To: d1.AddDate(0, 0, 2)})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, rec := range p.Records {
		got = append(got, rec.ActivityID)
	}
	if len(got) != 3 || got[0] != "day12" || got[1] != "day11" || got[2] != "day10" {
		t.Fatalf("a three-day range, newest first: got %v", got)
	}
	if _, err := r.Query(ctx, tenant, Query{Day: d1, To: d1.AddDate(0, 0, -1)}); !errors.Is(err, ErrBadQuery) {
		t.Fatalf("a range that ends first: %v", err)
	}
	if _, err := r.Query(ctx, tenant, Query{Day: d1, To: d1.AddDate(0, 0, MaxRangeDays)}); !errors.Is(err, ErrBadQuery) {
		t.Fatalf("a range past the limit: %v", err)
	}
}
