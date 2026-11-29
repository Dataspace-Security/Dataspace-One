package store_test

import (
	"context"
	"testing"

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
