package retention

import (
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// The pure parts: which numbers apply to a tenant, and which proposed numbers
// are refused. The database-backed sweep is in sweeper_test.go.

func TestATenantWithNoRowGetsTheShippedWindows(t *testing.T) {
	id := uuid.New()
	got := SettingsFor(map[uuid.UUID]store.RetentionSettings{}, id)

	if got.EventDays != Defaults.EventDays ||
		got.EvidenceDays != Defaults.EvidenceDays ||
		got.IncidentDays != Defaults.IncidentDays {
		t.Fatalf("got %+v, want the defaults %+v", got, Defaults)
	}
	// Retention that only applies once somebody has visited a settings page is
	// retention that does not apply. The tenant is swept on the defaults from
	// the day it is created.
	if got.TenantID != id {
		t.Errorf("tenant id not carried through: %v", got.TenantID)
	}
	if !got.Default {
		t.Error("a tenant on the shipped windows is not flagged as such")
	}
}

func TestAStoredRowWins(t *testing.T) {
	id := uuid.New()
	stored := map[uuid.UUID]store.RetentionSettings{
		id: {TenantID: id, EventDays: 45, EvidenceDays: 7, IncidentDays: 365},
	}

	got := SettingsFor(stored, id)
	if got.EventDays != 45 || got.EvidenceDays != 7 || got.IncidentDays != 365 {
		t.Fatalf("got %+v, want the stored row", got)
	}
	if got.Default {
		t.Error("a tenant that chose its own windows is flagged as on the defaults")
	}

	// A different tenant in the same map must not pick up this one's settings.
	other := SettingsFor(stored, uuid.New())
	if other.EventDays != Defaults.EventDays {
		t.Errorf("a tenant with no row got %d event days from another tenant's row", other.EventDays)
	}
}

func TestTheDefaultsMatchTheDocumentedTable(t *testing.T) {
	// docs/DATA_MODEL.md §5 is what a customer is shown and what the RFP answer
	// is written from. A default changed in code and not in the table is a
	// promise quietly broken.
	if Defaults.EventDays != 400 {
		t.Errorf("event retention default is %d, the documented table says 400", Defaults.EventDays)
	}
	if Defaults.EvidenceDays != 365 {
		t.Errorf("evidence retention default is %d, the documented table says 365", Defaults.EvidenceDays)
	}
	if Defaults.ActivityDays != 365 {
		t.Errorf("activity archive retention default is %d, the documented table says 365", Defaults.ActivityDays)
	}
	if Defaults.IncidentDays != 7*365 {
		t.Errorf("incident retention default is %d days, the documented table says 7 years", Defaults.IncidentDays)
	}
	if Defaults.LakeDays != 365 {
		t.Errorf("log lake retention default is %d days, 0077 and the plan say 365", Defaults.LakeDays)
	}
	// The defaults must themselves be legal. A shipped default the API would
	// refuse is a tenant that cannot save a form without changing a field it
	// never meant to touch.
	if err := Validate(Defaults); err != nil {
		t.Errorf("the shipped defaults do not validate: %v", err)
	}
}

func TestValidateRefusesWhatWouldDestroyOrMislead(t *testing.T) {
	ok := store.RetentionSettings{EventDays: 400, EvidenceDays: 90, IncidentDays: 365, LakeDays: 365}

	for _, tc := range []struct {
		name string
		in   store.RetentionSettings
		want string
	}{
		{
			"events below the floor",
			store.RetentionSettings{EventDays: 29, EvidenceDays: 10, IncidentDays: 365},
			"event retention",
		},
		{
			"events beyond ten years",
			store.RetentionSettings{EventDays: MaxDays + 1, EvidenceDays: 90, IncidentDays: 365},
			"event retention",
		},
		{
			"evidence of zero days",
			store.RetentionSettings{EventDays: 400, EvidenceDays: 0, IncidentDays: 365},
			"evidence retention",
		},
		{
			"incidents below the floor",
			store.RetentionSettings{EventDays: 400, EvidenceDays: 90, IncidentDays: 29},
			"incident retention",
		},
		{
			// Not arbitrary: evidence is a column on the event row, so the row's
			// deletion takes it whatever this says. Accepting it would store a
			// promise the schema cannot keep.
			"evidence outliving the event it sits on",
			store.RetentionSettings{EventDays: 90, EvidenceDays: 120, IncidentDays: 365, LakeDays: 365},
			"cannot exceed event retention",
		},
		{
			"lake below the floor",
			store.RetentionSettings{EventDays: 400, EvidenceDays: 90, IncidentDays: 365, LakeDays: MinLakeDays - 1},
			"log lake retention",
		},
		{
			"lake beyond ten years",
			store.RetentionSettings{EventDays: 400, EvidenceDays: 90, IncidentDays: 365, LakeDays: MaxDays + 1},
			"log lake retention",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := Validate(tc.in)
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not mention %q, so it does not tell the "+
					"administrator which field to change", err, tc.want)
			}
		})
	}

	if err := Validate(ok); err != nil {
		t.Errorf("a legal setting was refused: %v", err)
	}
	// The exact floors, so a change to one is a change to this test.
	if err := Validate(store.RetentionSettings{
		EventDays: MinEventDays, EvidenceDays: MinEvidenceDays, IncidentDays: MinIncidentDays,
		LakeDays: MinLakeDays,
	}); err != nil {
		t.Errorf("the floor itself was refused: %v", err)
	}
}

func TestReportKnowsWhetherItDidAnything(t *testing.T) {
	if (Report{}).Deleted() {
		t.Error("an empty report claims it deleted something")
	}
	// Each class on its own, because an audit entry is written only when
	// Deleted() is true and a class missing from that sum is a deletion with no
	// record of it.
	for name, r := range map[string]Report{
		"events":    {Events: 1},
		"evidence":  {Evidence: 1},
		"incidents": {Incidents: 1},
	} {
		if !r.Deleted() {
			t.Errorf("a report that deleted %s says it deleted nothing", name)
		}
	}
}
