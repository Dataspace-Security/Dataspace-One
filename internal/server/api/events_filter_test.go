package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/ingest"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// Searching the event list.
//
// At a hundred endpoints this page is the analyst's whole view of what happened,
// and until it had filters the only question it could answer was "what happened
// most recently". The properties worth pinning are that a filter narrows to
// exactly the right rows, that an unknown filter value is refused rather than
// silently matching nothing, and that paging by timestamp does not lose or
// repeat a row while events keep arriving.

func (f *fixture) seedEvent(t *testing.T, ev store.IncomingEvent) {
	t.Helper()
	devices, err := f.env.DB.ListDevices(context.Background(), f.tenantA.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("no device: %v", err)
	}
	ev.DeviceID = devices[0].ID
	if ev.Matches == nil {
		ev.Matches = json.RawMessage(`{}`)
	}
	if _, err := f.env.DB.IngestEvent(context.Background(), f.tenantA.ID, ev, nil); err != nil {
		t.Fatalf("ingest %s: %v", ev.EventID, err)
	}
}

func (f *fixture) listEvents(t *testing.T, query string) (rows []map[string]any, cursor string) {
	t.Helper()
	rec := f.do(t, http.MethodGet, "/api/v1/events?"+query, "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET events?%s: %d %s", query, rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	for _, e := range body["events"].([]any) {
		rows = append(rows, e.(map[string]any))
	}
	cursor, _ = body["next_before"].(string)
	return rows, cursor
}

func ids(rows []map[string]any) []string {
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, r["event_id"].(string))
	}
	return out
}

func seedSearchCorpus(t *testing.T, f *fixture) {
	t.Helper()
	now := time.Now()
	for _, ev := range []store.IncomingEvent{
		{
			EventID: "usb-block-recent", OccurredAt: now.Add(-1 * time.Hour),
			Channel: "usb", Operation: "write", Verdict: "block",
			ActorUser: "a.sharma@alpha.example", ObjectPath: `E:\Customers.csv`,
		},
		{
			EventID: "usb-log-old", OccurredAt: now.Add(-40 * 24 * time.Hour),
			Channel: "usb", Operation: "write", Verdict: "log",
			ActorUser: "b.rao@alpha.example", ObjectPath: `E:\notes.txt`,
		},
		{
			EventID: "print-warn", OccurredAt: now.Add(-2 * time.Hour),
			Channel: "print", Operation: "print", Verdict: "warn",
			ActorUser: "a.sharma@alpha.example", ObjectPath: `\\share\payroll.xlsx`,
		},
		{
			EventID: "ai-prompt", OccurredAt: now.Add(-3 * time.Hour),
			Channel: "ai_prompt", Operation: "submit", Verdict: "justify",
			ActorUser: "c.iyer@alpha.example", ObjectPath: "chatgpt.com",
		},
	} {
		f.seedEvent(t, ev)
	}
}

func TestFilteringByChannelAndVerdict(t *testing.T) {
	f := newFixture(t)
	seedSearchCorpus(t, f)

	rows, _ := f.listEvents(t, "channel=usb")
	if got := ids(rows); len(got) != 2 {
		t.Errorf("channel=usb returned %v, want the two USB events", got)
	}

	rows, _ = f.listEvents(t, "channel=usb&verdict=block")
	if got := ids(rows); len(got) != 1 || got[0] != "usb-block-recent" {
		t.Errorf("channel=usb&verdict=block returned %v", got)
	}

	// Two filters are an AND, not an OR. Getting this backwards would show an
	// analyst more than they asked for, which reads as a working search.
	rows, _ = f.listEvents(t, "channel=print&verdict=block")
	if len(rows) != 0 {
		t.Errorf("print+block matched %v; the filters are not combining", ids(rows))
	}
}

// TestAnUnknownFilterValueIsRefused: a typo must not read as an answer.
func TestAnUnknownFilterValueIsRefused(t *testing.T) {
	f := newFixture(t)
	seedSearchCorpus(t, f)

	for _, q := range []string{"channel=usbb", "verdict=blocked", "min_risk=200", "min_risk=-1"} {
		rec := f.do(t, http.MethodGet, "/api/v1/events?"+q, "token-a")
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s gave %d, want 400 — a typo that returns an empty list is "+
				"how somebody concludes nothing happened", q, rec.Code)
		}
	}
}

func TestFilteringByTimeWindow(t *testing.T) {
	f := newFixture(t)
	seedSearchCorpus(t, f)

	since := time.Now().Add(-24 * time.Hour).UTC().Format(time.RFC3339Nano)
	rows, _ := f.listEvents(t, "since="+url.QueryEscape(since))
	for _, id := range ids(rows) {
		if id == "usb-log-old" {
			t.Error("a 40-day-old event came back inside a 24-hour window")
		}
	}
	if len(rows) != 3 {
		t.Errorf("got %v, want the three recent events", ids(rows))
	}

	// until closes the other end, which is what "what happened on Tuesday" needs.
	until := time.Now().Add(-90 * time.Minute).UTC().Format(time.RFC3339Nano)
	rows, _ = f.listEvents(t, "until="+url.QueryEscape(until))
	for _, id := range ids(rows) {
		if id == "usb-block-recent" {
			t.Error("an event newer than until came back")
		}
	}
}

func TestSearchingThePath(t *testing.T) {
	f := newFixture(t)
	seedSearchCorpus(t, f)

	// Case-insensitive: nobody remembers the capitalisation of a filename.
	rows, _ := f.listEvents(t, "path=customers")
	if got := ids(rows); len(got) != 1 || got[0] != "usb-block-recent" {
		t.Errorf("path=customers returned %v", got)
	}

	// A wildcard character is searched for literally, not interpreted. Somebody
	// pasting a Windows path expects a path, and an ILIKE pattern built from
	// input is the shape injections come in.
	rows, _ = f.listEvents(t, "path="+url.QueryEscape("%"))
	if len(rows) != 0 {
		t.Errorf("%% behaved as a wildcard and matched %v", ids(rows))
	}
	rows, _ = f.listEvents(t, "path="+url.QueryEscape(`_`))
	if len(rows) != 0 {
		t.Errorf("_ behaved as a wildcard and matched %v", ids(rows))
	}

	// And a quote does not reach the query as syntax.
	rows, _ = f.listEvents(t, "path="+url.QueryEscape(`' or 1=1 --`))
	if len(rows) != 0 {
		t.Errorf("an injection attempt matched %v", ids(rows))
	}
}

func TestFilteringByActorIsExact(t *testing.T) {
	f := newFixture(t)
	seedSearchCorpus(t, f)

	rows, _ := f.listEvents(t, "actor="+url.QueryEscape("a.sharma@alpha.example"))
	if len(rows) != 2 {
		t.Errorf("got %v, want both of a.sharma's events", ids(rows))
	}

	// Exact, not a substring: a fleet with "a.sharma" and "b.a.sharma" would
	// otherwise answer a different question from the one asked.
	rows, _ = f.listEvents(t, "actor=sharma")
	if len(rows) != 0 {
		t.Errorf("a partial user matched %v", ids(rows))
	}
}

func TestAnOverlongFilterIsRefused(t *testing.T) {
	f := newFixture(t)
	long := strings.Repeat("x", 5000)

	for _, q := range []string{"path=" + long, "actor=" + long} {
		rec := f.do(t, http.MethodGet, "/api/v1/events?"+q, "token-a")
		if rec.Code != http.StatusBadRequest {
			t.Errorf("a %d-character filter gave %d, want 400: it reaches a "+
				"per-row string search on a table every tenant shares", len(long), rec.Code)
		}
	}
}

// TestPagingByTimestampIsStable is the reason the cursor is a timestamp rather
// than an offset.
func TestPagingByTimestampIsStable(t *testing.T) {
	f := newFixture(t)
	now := time.Now()
	for i := range 25 {
		f.seedEvent(t, store.IncomingEvent{
			EventID:    fmt.Sprintf("page-%02d", i),
			OccurredAt: now.Add(-time.Duration(i+1) * time.Minute),
			Channel:    "usb", Operation: "write", Verdict: "log",
		})
	}

	first, cursor := f.listEvents(t, "limit=10")
	if len(first) != 10 {
		t.Fatalf("first page has %d rows", len(first))
	}
	if cursor == "" {
		t.Fatal("a full page returned no cursor, so there is no way to ask for more")
	}

	// New events arrive at the head of the list between pages -- which is what
	// an offset would shift, silently repeating rows the analyst already saw.
	for i := range 5 {
		f.seedEvent(t, store.IncomingEvent{
			EventID:    fmt.Sprintf("arrived-%d", i),
			OccurredAt: now.Add(time.Duration(i+1) * time.Minute),
			Channel:    "usb", Operation: "write", Verdict: "log",
		})
	}

	second, _ := f.listEvents(t, "limit=10&before="+url.QueryEscape(cursor))
	seen := map[string]bool{}
	for _, id := range ids(first) {
		seen[id] = true
	}
	for _, id := range ids(second) {
		if seen[id] {
			t.Errorf("%s appeared on both pages", id)
		}
	}
	if len(second) != 10 {
		t.Errorf("second page has %d rows, want 10", len(second))
	}
}

func TestTheLastPageCarriesNoCursor(t *testing.T) {
	f := newFixture(t)
	seedSearchCorpus(t, f)

	// Four events, a page of ten: this is the end, and saying so saves the client
	// a request that returns nothing.
	rows, cursor := f.listEvents(t, "limit=10")
	if len(rows) != 4 {
		t.Fatalf("got %d rows", len(rows))
	}
	if cursor != "" {
		t.Errorf("a partial page offered a cursor %q", cursor)
	}
}

func TestFilteringIsTenantScoped(t *testing.T) {
	f := newFixture(t)
	seedSearchCorpus(t, f)

	// Tenant B has no events, and no filter should change that. RLS enforces it;
	// this asserts that the filter path did not somehow route around it.
	rec := f.do(t, http.MethodGet, "/api/v1/events?channel=usb", "token-b")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	if events := decode(t, rec.Body)["events"].([]any); len(events) != 0 {
		t.Fatalf("tenant B sees %d of tenant A's events", len(events))
	}
}

// TestTheConsoleFilterOffersOnlyRealChannels keeps the console's hard-coded
// dropdowns in step with the server's allowlist.
//
// The lists are hard-coded in the client on purpose -- a dropdown that needs a
// round trip before it renders is a dropdown that flickers -- which means they
// can drift. A console offering a channel the server rejects gives the analyst a
// 400; one missing a channel the server accepts hides events entirely, and that
// is the failure nobody notices.
func TestTheConsoleFilterOffersOnlyRealChannels(t *testing.T) {
	src, err := os.ReadFile("../../../web/console/src/lib/api.ts")
	if err != nil {
		t.Fatalf("read the console client: %v", err)
	}

	check := func(constName string, want []string) {
		t.Helper()
		block := regexp.MustCompile(
			`(?s)export const ` + constName + ` = \[(.*?)\] as const;`).FindSubmatch(src)
		if block == nil {
			t.Fatalf("%s is not declared in the console client any more", constName)
		}
		found := map[string]bool{}
		for _, m := range regexp.MustCompile(`"([a-z_]+)"`).FindAllSubmatch(block[1], -1) {
			found[string(m[1])] = true
		}
		for _, v := range want {
			if !found[v] {
				t.Errorf("the server accepts %q but %s does not offer it; "+
					"those events are invisible in the console", v, constName)
			}
			delete(found, v)
		}
		for v := range found {
			t.Errorf("%s offers %q, which the server rejects with a 400", constName, v)
		}
	}

	check("EVENT_CHANNELS", ingest.Channels())
	check("EVENT_VERDICTS", ingest.Verdicts())
	// The destination vocabulary is owned by the policy model rather than by
	// ingest, because a policy names the same kinds a filter does. Same drift
	// risk, same consequence: a kind the console does not offer is a set of
	// events an analyst cannot reach.
	check("DESTINATION_KINDS", policy.DestinationKinds)
}

// --- Destination ----------------------------------------------------------
//
// "Show me everything that left on removable media" is the first question an
// investigation asks, and the event list could not answer it. Migration 0025
// created events_destination_vendor_idx for exactly this and nothing queried it.

// seedDestinations records one event per destination shape and returns the ids.
func (f *fixture) seedDestinations(t *testing.T) {
	t.Helper()
	at := time.Now().Add(-time.Hour)

	for _, ev := range []store.IncomingEvent{
		{EventID: "usb-approved", Channel: "usb", Operation: "copy", Verdict: "log",
			DestinationKind: "removable", DestinationVID: "0781", DestinationPID: "5583",
			DestinationDetail: "4C530001120207115172"},
		{EventID: "usb-other-vendor", Channel: "usb", Operation: "copy", Verdict: "log",
			DestinationKind: "removable", DestinationVID: "090c", DestinationPID: "1000",
			DestinationDetail: "AA11BB22"},
		{EventID: "usb-same-vendor", Channel: "usb", Operation: "copy", Verdict: "log",
			DestinationKind: "removable", DestinationVID: "0781", DestinationPID: "5590",
			DestinationDetail: "4C530009"},
		{EventID: "webmail", Channel: "browser_upload", Operation: "upload", Verdict: "log",
			DestinationKind: "personal", DestinationDetail: "mail.google.com"},
		{EventID: "local-copy", Channel: "file", Operation: "copy", Verdict: "log",
			DestinationKind: "internal", DestinationDetail: `D:\scratch`},
	} {
		ev.OccurredAt = at
		at = at.Add(time.Minute)
		f.seedEvent(t, ev)
	}
}

func TestEventsCanBeNarrowedToOneDestinationKind(t *testing.T) {
	f := newFixture(t)
	f.seedDestinations(t)

	rows, _ := f.listEvents(t, "destination_kind=removable")
	got := ids(rows)
	if len(got) != 3 {
		t.Fatalf("got %v, want the three removable-media events", got)
	}
	for _, id := range got {
		if !strings.HasPrefix(id, "usb-") {
			t.Errorf("%s is not a removable-media event", id)
		}
	}
}

// The vendor filter is the one with an index behind it, and the question it
// answers is the one a bank actually asks: what went to devices from a vendor we
// never approved.
func TestEventsCanBeNarrowedToOneUSBVendor(t *testing.T) {
	f := newFixture(t)
	f.seedDestinations(t)

	rows, _ := f.listEvents(t, "destination_vid=0781")
	got := ids(rows)
	if len(got) != 2 {
		t.Fatalf("got %v, want the two events for vendor 0781", got)
	}
	for _, id := range got {
		if id == "usb-other-vendor" {
			t.Error("an event from a different vendor was included")
		}
	}
}

// Windows shows vendor ids uppercase and ingest stores them lowercase. An
// administrator reading one off Device Manager and pasting it in has to find the
// rows, or the filter is a trap: it returns nothing and looks like an answer.
//
// Written with a vendor id that contains hex letters on purpose. The obvious
// choice, 0781, is all digits, so lowercasing it is a no-op and this test would
// pass with the normalisation removed -- the same mistake mutation testing
// caught in the endpoint's own parser.
func TestAVendorIDIsMatchedRegardlessOfCase(t *testing.T) {
	f := newFixture(t)
	f.seedEvent(t, store.IncomingEvent{
		EventID: "lettered-vendor", OccurredAt: time.Now().Add(-time.Hour),
		Channel: "usb", Operation: "copy", Verdict: "log",
		DestinationKind: "removable", DestinationVID: "0abc", DestinationPID: "def0",
	})

	for _, typed := range []string{"0abc", "0ABC", "0AbC"} {
		rows, _ := f.listEvents(t, url.Values{"destination_vid": {typed}}.Encode())
		if got := ids(rows); len(got) != 1 || got[0] != "lettered-vendor" {
			t.Errorf("typing %q found %v, want the one event stored as 0abc", typed, got)
		}
	}
}

// One exact device, which is what an analyst holding a serial wants.
//
// The seeded set contains a serial that is a prefix of another on purpose. A
// substring search would return both and look like a working answer -- and the
// whole point of typing a serial is to ask about one physical object. The first
// version of this test had no such pair, so a mutation turning the exact match
// into a substring search survived it.
func TestEventsCanBeNarrowedToOneDevice(t *testing.T) {
	f := newFixture(t)
	f.seedDestinations(t)
	f.seedEvent(t, store.IncomingEvent{
		EventID: "usb-prefix", OccurredAt: time.Now().Add(-time.Hour),
		Channel: "usb", Operation: "copy", Verdict: "log",
		DestinationKind: "removable", DestinationVID: "0781", DestinationPID: "5583",
		// A prefix of usb-approved's serial.
		DestinationDetail: "4C530001",
	})

	rows, _ := f.listEvents(t, url.Values{
		"destination_detail": {"4C530001120207115172"}}.Encode())
	if got := ids(rows); len(got) != 1 || got[0] != "usb-approved" {
		t.Fatalf("got %v, want just the one stick", got)
	}

	// And the shorter serial finds only its own device, not the longer one it
	// happens to be a prefix of.
	rows, _ = f.listEvents(t, url.Values{"destination_detail": {"4C530001"}}.Encode())
	if got := ids(rows); len(got) != 1 || got[0] != "usb-prefix" {
		t.Fatalf("got %v, want just the device whose serial is exactly 4C530001", got)
	}
}

// A malformed vendor id is refused rather than matching nothing. An empty list
// for a typo reads as "this vendor had no activity", which is the opposite of
// what the analyst should conclude.
func TestAMalformedDestinationFilterIsRefused(t *testing.T) {
	f := newFixture(t)

	for name, query := range map[string]string{
		"vendor too short": "destination_vid=078",
		"vendor not hex":   "destination_vid=07g1",
		"vendor decorated": "destination_vid=0x0781",
		"unknown kind":     "destination_kind=carrier-pigeon",
	} {
		rec := f.do(t, http.MethodGet, "/api/v1/events?"+query, "token-a")
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400 (%s)", name, rec.Code, rec.Body)
		}
	}
}

// Destination filters combine with the others rather than replacing them, or an
// investigation cannot narrow twice.
func TestADestinationFilterCombinesWithTheOthers(t *testing.T) {
	f := newFixture(t)
	f.seedDestinations(t)

	rows, _ := f.listEvents(t, "destination_kind=removable&channel=usb")
	if len(rows) != 3 {
		t.Fatalf("got %d rows, want 3", len(rows))
	}

	none, _ := f.listEvents(t, "destination_kind=removable&channel=browser_upload")
	if len(none) != 0 {
		t.Fatalf("got %d rows, want none: no removable-media event is a browser upload", len(none))
	}
}
