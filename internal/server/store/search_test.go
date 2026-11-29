package store_test

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// The palette's search is a LIKE under the hood, and LIKE has metacharacters.
// A query of "%" must find nothing, not every device the tenant owns.
func TestSearchEscapesLikeMetacharacters(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "search-escape")
	enrollTestDevice(t, tenant, "fin-01")
	enrollTestDevice(t, tenant, "fin-02")

	for _, q := range []string{"%", "_", "%%", "fin_01"} {
		res, err := testDB.Search(ctx, tenant.ID, store.SearchQuery{Text: q, Limit: 5})
		if err != nil {
			t.Fatalf("search %q: %v", q, err)
		}
		if len(res.Devices) != 0 {
			t.Errorf("search %q matched %d devices, want 0 (metacharacter leaked into the pattern)", q, len(res.Devices))
		}
	}

	res, err := testDB.Search(ctx, tenant.ID, store.SearchQuery{Text: "fin-0", Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Devices) != 2 {
		t.Fatalf("plain prefix matched %d devices, want 2", len(res.Devices))
	}
	for _, d := range res.Devices {
		if d.Status != "monitor" {
			t.Errorf("device %s status %q, want monitor", d.Hostname, d.Status)
		}
	}
}

// A literal underscore in a hostname is still matched once escaped.
func TestSearchMatchesLiteralUnderscore(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "search-underscore")
	enrollTestDevice(t, tenant, "hr_desk")
	enrollTestDevice(t, tenant, "hrXdesk")

	res, err := testDB.Search(ctx, tenant.ID, store.SearchQuery{Text: "hr_d", Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Devices) != 1 || res.Devices[0].Hostname != "hr_desk.bank.example" {
		t.Fatalf("got %+v, want only hr_desk", res.Devices)
	}
}

func TestIncidentNumberQuery(t *testing.T) {
	for q, want := range map[string]int64{"INC-0006": 6, "inc-6": 6, "INC 12": 12, "inc6": 6, " INC-1043 ": 1043} {
		if n, ok := store.IncidentNumberQuery(q); !ok || n != want {
			t.Errorf("%q = %d, %v; want %d", q, n, ok, want)
		}
	}
	for _, q := range []string{"INC-", "INC-0", "incident", "6", "INC-6a", "xINC-6"} {
		if _, ok := store.IncidentNumberQuery(q); ok {
			t.Errorf("%q read as an incident number", q)
		}
	}
}

// Typing a person's name finds the devices they were last seen on, and a
// record number typed in part ("INC", "0001") finds the incident.
func TestSearchFindsDeviceByUserAndIncidentByPartialNumber(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "search-user")
	device := enrollTestDevice(t, tenant, "blr-077")
	enrollTestDevice(t, tenant, "blr-078")
	result, err := testDB.IngestEvent(ctx, tenant.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: device.ID, OccurredAt: time.Now(),
		Channel: "browser_upload", Operation: "upload", ActorUser: "ravikumar@acme.example",
		Verdict: "block", Enforced: true, DedupeKey: "search-" + uuid.NewString(),
		Severity: "high", CreateIncident: true,
	}, func(int) (int, json.RawMessage) { return 70, nil })
	if err != nil || result.IncidentID == nil {
		t.Fatalf("ingest: %v, incident %v", err, result.IncidentID)
	}

	res, err := testDB.Search(ctx, tenant.ID, store.SearchQuery{Text: "ravikumar", Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Devices) != 1 || res.Devices[0].ID != device.ID || res.Devices[0].User != "ravikumar@acme.example" {
		t.Fatalf("devices for the user = %+v, want only blr-077", res.Devices)
	}

	var number int64
	for _, q := range []string{"INC", "inc-"} {
		res, err = testDB.Search(ctx, tenant.ID, store.SearchQuery{Text: q, Limit: 5})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Incidents) != 1 || res.Incidents[0].ID != *result.IncidentID {
			t.Fatalf("%q found %+v, want the one incident", q, res.Incidents)
		}
		number = res.Incidents[0].Number
	}
	if number == 0 {
		t.Fatal("the incident has no record number")
	}
	res, err = testDB.Search(ctx, tenant.ID, store.SearchQuery{Text: fmt.Sprintf("%04d", number), Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	if res.Exact || len(res.Incidents) != 1 || res.Incidents[0].ID != *result.IncidentID {
		t.Fatalf("%04d found %+v (exact %v), want the incident among other groups", number, res.Incidents, res.Exact)
	}
}

func TestIncidentNumberPrefix(t *testing.T) {
	for q, want := range map[string]struct {
		digits string
		all    bool
	}{
		"INC": {"", true}, "inc-": {"", true}, "INC-000": {"", true}, "0004": {"4", false},
		"inc-00": {"", true}, "12": {"12", false}, "INC-12": {"12", false},
		"0": {"", false}, "ravi": {"", false}, "INC-1a": {"", false},
	} {
		d, a := store.IncidentNumberPrefix(q)
		if d != want.digits || a != want.all {
			t.Errorf("%q = %q, %v; want %q, %v", q, d, a, want.digits, want.all)
		}
	}
}
