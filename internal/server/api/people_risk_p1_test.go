package api_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// G4, GET /api/v1/people/risk: incidents and events only, the incident
// readers only, tenant-scoped, and never past a pseudonym.

type peopleRiskBody struct {
	Pseudonymous bool   `json:"pseudonymous"`
	Formula      string `json:"formula"`
	People       []struct {
		UserRef          string `json:"user_ref"`
		Display          string `json:"display"`
		UserPseudonymous bool   `json:"user_pseudonymous"`
		Score            int    `json:"score"`
		Events           int    `json:"events"`
		Incidents        int    `json:"incidents"`
	} `json:"people"`
}

// riskIncident files one incident (and its event) for actor with the risk
// score given, first seen `ago` before now.
func riskIncident(t *testing.T, f *fixture, tenant store.Tenant, actor string, risk int, ago time.Duration) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	devices, err := f.env.DB.ListDevices(ctx, tenant.ID)
	if err != nil || len(devices) == 0 {
		t.Fatalf("devices: %v", err)
	}
	res, err := f.env.DB.IngestEvent(ctx, tenant.ID, store.IncomingEvent{
		EventID: uuid.NewString(), DeviceID: devices[0].ID, OccurredAt: time.Now().Add(-ago),
		Channel: "usb", Operation: "file_copy", ActorUser: actor,
		Verdict: "block", DedupeKey: "risk-" + uuid.NewString(), Severity: "high", CreateIncident: true,
	}, func(int) (int, json.RawMessage) { return risk, nil })
	if err != nil || res.IncidentID == nil {
		t.Fatalf("ingest: %v", err)
	}
	return *res.IncidentID
}

func getPeopleRisk(t *testing.T, f *fixture, query, token string) (int, peopleRiskBody) {
	t.Helper()
	rec := f.do(t, http.MethodGet, "/api/v1/people/risk"+query, token)
	var b peopleRiskBody
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &b); err != nil {
			t.Fatal(err)
		}
	}
	return rec.Code, b
}

func TestPeopleRiskSumsIncidentRiskInTheWindow(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	riskIncident(t, f, f.tenantA, "ravi@alpha.example", 70, time.Hour)
	riskIncident(t, f, f.tenantA, "ravi@alpha.example", 50, 2*24*time.Hour)
	riskIncident(t, f, f.tenantA, "neha@alpha.example", 90, time.Hour)
	riskIncident(t, f, f.tenantA, "neha@alpha.example", 80, 10*24*time.Hour) // outside the week
	fp := riskIncident(t, f, f.tenantA, "anita@alpha.example", 99, time.Hour)
	if _, err := f.env.DB.ResolveIncidentBySystem(ctx, f.tenantA.ID, fp, "false_positive"); err != nil {
		t.Fatal(err)
	}

	code, b := getPeopleRisk(t, f, "?range=7d", "token-a")
	if code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	if !strings.Contains(b.Formula, "sum of the risk scores") || b.Pseudonymous {
		t.Errorf("formula %q pseudonymous %v", b.Formula, b.Pseudonymous)
	}
	if len(b.People) != 2 {
		t.Fatalf("people = %+v, want ravi and neha (anita's only incident was a false positive)", b.People)
	}
	if p := b.People[0]; p.UserRef != "ravi@alpha.example" || p.Score != 120 || p.Incidents != 2 || p.Events != 2 {
		t.Errorf("first = %+v, want ravi 120 from 2 incidents and 2 events", p)
	}
	if p := b.People[1]; p.UserRef != "neha@alpha.example" || p.Score != 90 || p.Incidents != 1 {
		t.Errorf("second = %+v, want neha 90 (the 10-day-old incident is outside the week)", p)
	}
	for _, q := range []string{"?range=90d", "?limit=0", "?limit=99"} {
		if code, _ := getPeopleRisk(t, f, q, "token-a"); code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", q, code)
		}
	}
}

func TestPeopleRiskIsTenantScoped(t *testing.T) {
	f := newFixture(t)
	riskIncident(t, f, f.tenantA, "ravi@alpha.example", 70, time.Hour)
	if code, b := getPeopleRisk(t, f, "", "token-b"); code != http.StatusOK || len(b.People) != 0 {
		t.Errorf("tenant B: status %d people %+v, want none of A's", code, b.People)
	}
	riskIncident(t, f, f.tenantB, "zed@beta.example", 40, time.Hour)
	if _, b := getPeopleRisk(t, f, "", "token-b"); len(b.People) != 1 || b.People[0].UserRef != "zed@beta.example" {
		t.Errorf("tenant B sees %+v", b.People)
	}
	if _, b := getPeopleRisk(t, f, "", "token-a"); len(b.People) != 1 || b.People[0].UserRef != "ravi@alpha.example" {
		t.Errorf("tenant A sees %+v", b.People)
	}
}

func TestPeopleRiskIsForTheIncidentReadersOnly(t *testing.T) {
	var verifier stubVerifier
	f := newFixtureWithOptions(t, func(o *api.Options) { verifier = o.Auth.(stubVerifier) })
	verifier["token-a-employee"] = tenancy.Principal{
		UserID: verifier["token-a-analyst"].UserID, TenantID: f.tenantA.ID,
		Email: "employee@alpha.example", Role: "employee",
	}
	riskIncident(t, f, f.tenantA, "ravi@alpha.example", 70, time.Hour)
	for _, token := range []string{"token-a", "token-a-analyst", "token-a-auditor"} {
		if code, b := getPeopleRisk(t, f, "", token); code != http.StatusOK || len(b.People) != 1 {
			t.Errorf("%s: status %d, %d people; want 200 and 1", token, code, len(b.People))
		}
	}
	if code, _ := getPeopleRisk(t, f, "", "token-a-employee"); code != http.StatusForbidden {
		t.Errorf("a role that cannot read incidents: %d, want 403", code)
	}
	if code, _ := getPeopleRisk(t, f, "", ""); code != http.StatusUnauthorized {
		t.Errorf("unauthenticated: %d, want 401", code)
	}
}

func TestPeopleRiskNeverUndoesAPseudonym(t *testing.T) {
	f := adaptiveFixture(t)
	id := riskIncident(t, f, f.tenantA, "ravi@alpha.example", 70, time.Hour)
	f.pseudonymsOnOnePerson(t)

	_, b := getPeopleRisk(t, f, "", "token-a")
	if !b.Pseudonymous || len(b.People) != 1 {
		t.Fatalf("body %+v", b)
	}
	p := b.People[0]
	if !pseudonymShape.MatchString(p.UserRef) || p.Display != p.UserRef || !p.UserPseudonymous ||
		strings.Contains(p.UserRef, "ravi") {
		t.Errorf("row %+v, want a pseudonym", p)
	}
	// The incident list shows the same pseudonym, so the rows line up.
	if row := f.incidentRow(t, "token-a", id); row["user_ref"] != p.UserRef {
		t.Errorf("incident shows %v, ranking %v", row["user_ref"], p.UserRef)
	}
	// Opening the case reveals the user on the incident, never in the ranking.
	analyst, err := f.env.DB.UserByEmail(t.Context(), f.tenantA.ID, "analyst@alpha.example")
	if err != nil {
		t.Fatal(err)
	}
	if rec := f.postJSON(t, "/api/v1/incidents/"+id.String()+"/assign", "token-a", map[string]any{"assigned_to": analyst.ID}); rec.Code != http.StatusOK {
		t.Fatalf("assign = %d %s", rec.Code, rec.Body)
	}
	if row := f.incidentRow(t, "token-a", id); row["user_ref"] != "ravi@alpha.example" {
		t.Fatalf("the opened case shows %v, want the recorded user", row["user_ref"])
	}
	if _, b := getPeopleRisk(t, f, "", "token-a"); b.People[0].UserRef != p.UserRef {
		t.Errorf("after the case was touched the ranking shows %q, want the pseudonym %q", b.People[0].UserRef, p.UserRef)
	}
}
