package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// PRD 37: a rule on what a file really is. The agent fills both fields from
// the bytes it reads, so the selector is accepted; what the server refuses
// is a type the agent never reports, an empty selector, and the one shape
// an older agent would turn into a hole.

func TestAFileTypeConditionIsAccepted(t *testing.T) {
	f := newFixture(t)
	for name, match := range map[string]map[string]any{
		"true types": {"all": []any{
			map[string]any{"channel": []string{"usb"}},
			map[string]any{"file": map[string]any{"true_type": []string{"xlsx", "exe"}}},
		}},
		"disguised": {"all": []any{
			map[string]any{"channel": []string{"email"}},
			map[string]any{"file": map[string]any{"disguised": true}},
		}},
		"both in one selector": {"file": map[string]any{"true_type": []string{"pdf"}, "disguised": true}},
	} {
		body := policyWith(match)
		body["name"] = "file type: " + name
		rec := f.postJSON(t, "/api/v1/policies", "token-a", body)
		if rec.Code != http.StatusCreated {
			t.Errorf("%s: status = %d, want 201 (body %s)", name, rec.Code, rec.Body)
		}
	}
}

func TestAFileTypeConditionTheAgentCannotFillIsRefused(t *testing.T) {
	f := newFixture(t)
	for name, tc := range map[string]struct {
		match map[string]any
		says  string
	}{
		"an unknown type": {
			match: map[string]any{"file": map[string]any{"true_type": []string{"spreadsheet"}}},
			says:  "not a type the agent recognises",
		},
		"an empty selector": {
			match: map[string]any{"all": []any{
				map[string]any{"channel": []string{"usb"}},
				map[string]any{"file": map[string]any{}},
			}},
			says: "matches nothing",
		},
		"two things in one node": {
			match: map[string]any{"channel": []string{"usb"}, "file": map[string]any{"disguised": true}},
			says:  "channel and file",
		},
	} {
		rec := f.postJSON(t, "/api/v1/policies", "token-a", policyWith(tc.match))
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), tc.says) {
			t.Errorf("%s: status = %d body %s, want 400 saying %q", name, rec.Code, rec.Body, tc.says)
		}
	}

	// An allow that needs a file condition to be false: an agent too old to
	// read it would allow every file.
	allow := policyWith(map[string]any{"all": []any{
		map[string]any{"channel": []string{"usb"}},
		map[string]any{"not": map[string]any{"file": map[string]any{"true_type": []string{"exe"}}}},
	}})
	allow["document"].(map[string]any)["action"] = map[string]any{"verdict": "allow"}
	if rec := f.postJSON(t, "/api/v1/policies", "token-a", allow); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "too old to read file or print conditions") {
		t.Errorf("allow on not-file = %d %s, want 400", rec.Code, rec.Body)
	}
}

// The type and the disguise reach the event row the console shows, and the
// incident with it: "a spreadsheet, named as a photo" is what the analyst
// reads, not the name alone.
func TestAnEventShowsTheFilesTrueTypeAndDisguise(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	devices, err := f.env.DB.ListDevices(ctx, f.tenantA.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("list devices: %v", err)
	}
	result, err := f.env.DB.IngestEvent(ctx, f.tenantA.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: devices[0].ID, OccurredAt: time.Now(),
		Channel: "usb", Operation: "file_copy", ActorUser: "priya@alpha.example",
		ObjectPath: `C:\holiday.jpg`, Label: "RESTRICTED", Verdict: "block", Enforced: true,
		TrueType: "xlsx", Disguised: true,
		DedupeKey: "truetype-" + uuid.NewString(), Severity: "high", CreateIncident: true,
	}, func(int) (int, json.RawMessage) { return 50, nil })
	if err != nil || result.IncidentID == nil {
		t.Fatalf("ingest: %v", err)
	}
	row := f.eventRow(t, "token-a", "?incident_id="+result.IncidentID.String())
	if row["true_type"] != "xlsx" || row["disguised"] != true {
		t.Errorf("event row = true_type %v, disguised %v; want xlsx, true", row["true_type"], row["disguised"])
	}
}
