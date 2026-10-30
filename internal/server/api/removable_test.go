package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// The removable-media estate, against a real database.
//
// The event list has been filterable by vendor since 0025. That answers "show me
// everything that went to devices from this vendor" -- a question you can only
// ask once you know the vendor is there. Nothing answered the one that comes
// first, and it is the one an operator actually has: what removable media is in
// my fleet? Without it, writing a USB rule means scrolling an event list reading
// four-digit ids off individual rows until you believe you have seen them all.

// endpoint enrols an extra machine, so the rollup's "how many endpoints" column
// has something to count. The shared fixture seeds one device and seedEvent
// always uses it.
func (f *fixture) endpoint(t *testing.T, name string) uuid.UUID {
	t.Helper()
	d, err := f.env.DB.EnrollDevice(context.Background(), store.Device{
		TenantID: f.tenantA.ID, MachineID: name, Hostname: name, OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll %s: %v", name, err)
	}
	return d.ID
}

// usbEvent records one copy to a stick, on a named endpoint.
func (f *fixture) usbEvent(t *testing.T, id string, device uuid.UUID, vid, pid string, at time.Time) {
	t.Helper()
	ev := store.IncomingEvent{
		EventID: id, DeviceID: device, Channel: "usb", Operation: "copy",
		Verdict: "log", DestinationKind: "removable",
		DestinationVID: vid, DestinationPID: pid,
		OccurredAt: at, Matches: json.RawMessage(`{}`),
	}
	if _, err := f.env.DB.IngestEvent(context.Background(), f.tenantA.ID, ev, nil); err != nil {
		t.Fatalf("ingest %s: %v", id, err)
	}
}

func (f *fixture) estate(t *testing.T, query string) map[string]any {
	t.Helper()
	path := "/api/v1/events/removable"
	if query != "" {
		path += "?" + query
	}
	rec := f.do(t, http.MethodGet, path, "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s: %d %s", path, rec.Code, rec.Body)
	}
	return decode(t, rec.Body)
}

// vendors pulls the rollup rows out, keyed by vendor id.
func vendorsByID(t *testing.T, body map[string]any) map[string]map[string]any {
	t.Helper()
	out := map[string]map[string]any{}
	list, ok := body["vendors"].([]any)
	if !ok {
		t.Fatalf("no vendors array in %v", body)
	}
	for _, v := range list {
		row := v.(map[string]any)
		out[row["vid"].(string)] = row
	}
	return out
}

// seedEstate builds a small fleet: two vendors, three endpoints, one anonymous
// stick, and one event that is not removable media at all.
func (f *fixture) seedEstate(t *testing.T) (laptop1, laptop2, laptop3 uuid.UUID) {
	t.Helper()
	at := time.Now().Add(-48 * time.Hour)
	next := func() time.Time { at = at.Add(time.Minute); return at }

	laptop1 = f.endpoint(t, "laptop-1")
	laptop2 = f.endpoint(t, "laptop-2")
	laptop3 = f.endpoint(t, "laptop-3")

	// Vendor 0781 on two endpoints, two product ids.
	f.usbEvent(t, "a1", laptop1, "0781", "5583", next())
	f.usbEvent(t, "a2", laptop1, "0781", "5583", next())
	f.usbEvent(t, "a3", laptop2, "0781", "5590", next())
	// Vendor 090c on one endpoint, one product.
	f.usbEvent(t, "b1", laptop3, "090c", "1000", next())

	// A stick that reports no identity at all.
	if _, err := f.env.DB.IngestEvent(context.Background(), f.tenantA.ID, store.IncomingEvent{
		EventID: "anon-1", DeviceID: laptop3, Channel: "usb", Operation: "copy",
		Verdict: "log", DestinationKind: "removable",
		OccurredAt: next(), Matches: json.RawMessage(`{}`),
	}, nil); err != nil {
		t.Fatalf("ingest anon-1: %v", err)
	}

	// Not removable media, and must not appear in any of these numbers.
	if _, err := f.env.DB.IngestEvent(context.Background(), f.tenantA.ID, store.IncomingEvent{
		EventID: "webmail", DeviceID: laptop1, Channel: "browser_upload",
		Operation: "upload", Verdict: "log", DestinationKind: "personal",
		DestinationDetail: "mail.google.com",
		OccurredAt:        next(), Matches: json.RawMessage(`{}`),
	}, nil); err != nil {
		t.Fatalf("ingest webmail: %v", err)
	}
	return laptop1, laptop2, laptop3
}

// --- The rollup -------------------------------------------------------------

func TestTheEstateNamesEveryVendorInTheFleet(t *testing.T) {
	f := newFixture(t)
	f.seedEstate(t)

	got := vendorsByID(t, f.estate(t, ""))
	if len(got) != 2 {
		t.Fatalf("got %d vendors, want 2: %v", len(got), got)
	}

	sandisk := got["0781"]
	if sandisk == nil {
		t.Fatal("vendor 0781 is missing from the estate")
	}
	if n := sandisk["events"].(float64); n != 3 {
		t.Errorf("0781 events = %v, want 3", n)
	}
	if n := sandisk["endpoints"].(float64); n != 2 {
		t.Errorf("0781 endpoints = %v, want 2 -- the count that separates one "+
			"person's work stick from a vendor that is all over the branch "+
			"network, which the event total cannot", n)
	}
	if n := sandisk["products"].(float64); n != 2 {
		t.Errorf("0781 products = %v, want 2", n)
	}
}

// Busiest first, because the list is read top-down by somebody deciding what to
// allow and what to ask about.
//
// The busy vendor here is deliberately the one that sorts *last* by id. An
// earlier version of this test used the seedEstate fixture, where 0781 is both
// the busiest and alphabetically first -- so count-ordering and id-ordering
// agreed and deleting the ORDER BY changed nothing. Mutation testing caught it.
func TestVendorsAreOrderedByHowMuchWentToThem(t *testing.T) {
	f := newFixture(t)
	laptop := f.endpoint(t, "laptop-1")
	at := time.Now().Add(-time.Hour)

	f.usbEvent(t, "quiet", laptop, "0781", "5583", at)
	for i, id := range []string{"busy-1", "busy-2", "busy-3"} {
		f.usbEvent(t, id, laptop, "ffff", "0001", at.Add(time.Duration(i+1)*time.Minute))
	}

	list := f.estate(t, "")["vendors"].([]any)
	first := list[0].(map[string]any)
	if first["vid"] != "ffff" {
		t.Fatalf("the first row is %v, want ffff with three events ahead of 0781 "+
			"with one — this list is read top-down and the busiest vendor is the "+
			"one somebody has to make a decision about", first["vid"])
	}
}

// Equal counts come back in vendor-id order rather than whatever the planner
// felt like, so two consecutive loads of the page do not reshuffle.
//
// This one is weaker than it looks and the limit is worth stating: removing the
// `, destination_vid` tie-break does *not* fail it, because with the rows
// already in this order the planner returns them this way anyway. Proving the
// clause load-bearing would mean making Postgres emit the other order, which is
// precisely the thing that is unspecified. The clause stays because an
// unordered list that reshuffles between loads is a real if small defect; this
// test pins the intended order without being able to prove what enforces it.
func TestVendorsWithTheSameCountHaveAStableOrder(t *testing.T) {
	f := newFixture(t)
	laptop := f.endpoint(t, "laptop-1")
	at := time.Now().Add(-time.Hour)

	f.usbEvent(t, "z", laptop, "ffff", "0001", at)
	f.usbEvent(t, "a", laptop, "0781", "5583", at.Add(time.Minute))

	list := f.estate(t, "")["vendors"].([]any)
	if got := list[0].(map[string]any)["vid"]; got != "0781" {
		t.Fatalf("the first of two equally busy vendors is %v, want 0781", got)
	}
}

// The row most worth looking at, and the one a tidy implementation leaves out.
//
// A summary showing two known vendors and silently omitting the events from
// devices that identify as nothing describes a cleaner estate than the one that
// exists -- and the cheap controllers that report no identity are exactly the
// ones nobody bought through procurement.
func TestStickEventsWithNoVendorAreReportedRatherThanDropped(t *testing.T) {
	f := newFixture(t)
	f.seedEstate(t)

	body := f.estate(t, "")
	anon, ok := body["unidentified"].(map[string]any)
	if !ok {
		t.Fatalf("no unidentified row; an estate summary that hides the anonymous "+
			"sticks is the one finding it should have led with: %v", body)
	}
	if n := anon["events"].(float64); n != 1 {
		t.Errorf("unidentified events = %v, want 1", n)
	}
	if n := anon["endpoints"].(float64); n != 1 {
		t.Errorf("unidentified endpoints = %v, want 1", n)
	}
}

// A browser upload has no vendor either. Counting it here would turn a number
// about USB sticks into a number about everything.
func TestTheAnonymousCountIsRemovableMediaOnly(t *testing.T) {
	f := newFixture(t)
	laptop1, _, _ := f.seedEstate(t)

	// Three more uploads, none of them removable media.
	for _, id := range []string{"web-2", "web-3", "web-4"} {
		if _, err := f.env.DB.IngestEvent(context.Background(), f.tenantA.ID, store.IncomingEvent{
			EventID: id, DeviceID: laptop1, Channel: "browser_upload",
			Operation: "upload", Verdict: "log", DestinationKind: "personal",
			OccurredAt: time.Now().Add(-time.Hour), Matches: json.RawMessage(`{}`),
		}, nil); err != nil {
			t.Fatalf("ingest %s: %v", id, err)
		}
	}

	anon := f.estate(t, "")["unidentified"].(map[string]any)
	if n := anon["events"].(float64); n != 1 {
		t.Errorf("unidentified events = %v, want 1: browser uploads have no vendor "+
			"either, and counting them makes this a number about everything", n)
	}
}

// Absent rather than zero, so a client does not have to tell one from the other
// to decide whether to draw the row.
func TestAnEstateWithNothingAnonymousOmitsTheRow(t *testing.T) {
	f := newFixture(t)
	f.usbEvent(t, "only-identified", f.endpoint(t, "laptop-1"), "0781", "5583",
		time.Now().Add(-time.Hour))

	if _, present := f.estate(t, "")["unidentified"]; present {
		t.Error("an estate with no anonymous sticks still reported an unidentified row")
	}
}

// --- Window -----------------------------------------------------------------

// The default is everything, and that is a decision rather than an omission: a
// vendor last seen four months ago is still a vendor somebody has, and a window
// that quietly hid it would make this list describe recent activity while
// claiming to describe an estate.
func TestTheDefaultWindowIsTheWholeEstate(t *testing.T) {
	f := newFixture(t)
	laptop := f.endpoint(t, "laptop-1")
	f.usbEvent(t, "old", laptop, "0781", "5583", time.Now().Add(-120*24*time.Hour))
	f.usbEvent(t, "recent", laptop, "090c", "1000", time.Now().Add(-time.Hour))

	got := vendorsByID(t, f.estate(t, ""))
	if len(got) != 2 {
		t.Fatalf("got %d vendors, want both: a vendor last seen four months ago is "+
			"still one this tenant has: %v", len(got), got)
	}
}

func TestSinceNarrowsTheEstateToARecentWindow(t *testing.T) {
	f := newFixture(t)
	laptop := f.endpoint(t, "laptop-1")
	f.usbEvent(t, "old", laptop, "0781", "5583", time.Now().Add(-120*24*time.Hour))
	f.usbEvent(t, "recent", laptop, "090c", "1000", time.Now().Add(-time.Hour))

	// Encoded, because a local-time offset contains a "+" and an unencoded one
	// arrives as a space. The handler refuses that with a 400 rather than
	// falling back to the whole estate, which is the behaviour we want and is
	// asserted below.
	since := url.Values{"since": {time.Now().Add(-24 * time.Hour).Format(time.RFC3339Nano)}}
	got := vendorsByID(t, f.estate(t, since.Encode()))
	if len(got) != 1 || got["090c"] == nil {
		t.Fatalf("got %v, want only 090c", got)
	}
}

func TestAMalformedSinceIsRefusedRatherThanIgnored(t *testing.T) {
	f := newFixture(t)
	rec := f.do(t, http.MethodGet, "/api/v1/events/removable?since=last+tuesday", "token-a")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: a window silently ignored returns the whole "+
			"estate while the caller believes it is looking at a week", rec.Code)
	}
}

// --- Tenancy ----------------------------------------------------------------

// The aggregate is the interesting case for row-level security: a count leaks
// across a boundary just as surely as a row does, and nothing about a SUM makes
// it obvious which tenant's rows went into it.
func TestOneTenantsEstateDoesNotCountAnothersSticks(t *testing.T) {
	f := newFixture(t)
	f.seedEstate(t)

	body := f.do(t, http.MethodGet, "/api/v1/events/removable", "token-b")
	if body.Code != http.StatusOK {
		t.Fatalf("GET as tenant B: %d %s", body.Code, body.Body)
	}
	decoded := decode(t, body.Body)
	if list, _ := decoded["vendors"].([]any); len(list) != 0 {
		t.Fatalf("tenant B sees %d vendors from tenant A's fleet: %v", len(list), list)
	}
	if _, present := decoded["unidentified"]; present {
		t.Error("tenant B sees tenant A's anonymous sticks")
	}
}

func TestTheEstateNeedsCredentials(t *testing.T) {
	f := newFixture(t)
	rec := f.do(t, http.MethodGet, "/api/v1/events/removable", "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}
