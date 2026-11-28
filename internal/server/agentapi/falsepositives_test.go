package agentapi_test

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

func (f *fixture) reportFalsePositive(t *testing.T, cert tls.Certificate, report protocol.FalsePositiveReport) (*http.Response, protocol.FalsePositiveReportResponse) {
	t.Helper()
	resp, body := f.post(t, f.client(cert), "/api/agent/v1/false-positives", report)
	var out protocol.FalsePositiveReportResponse
	if resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatalf("decode: %v (%s)", err, body)
		}
	}
	return resp, out
}

func TestAFalsePositiveReportNeedsAClientCertificate(t *testing.T) {
	f := newFixture(t)
	resp, _ := f.post(t, f.client(), "/api/agent/v1/false-positives",
		protocol.FalsePositiveReport{EventID: uuid.NewString()})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", resp.StatusCode)
	}
}

// TestAFalsePositiveReportLinksToItsEvent: the report can arrive before the
// event it is about, and once the event is ingested the two are linked --
// on the event, on its incident, and in the per-policy tuning count.
func TestAFalsePositiveReportLinksToItsEvent(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	cert, enrolled := f.enroll(t, f.newToken(t, 1), "MACHINE-1")
	deviceID := uuid.MustParse(enrolled.DeviceID)

	policyID := uuid.New()
	eventID := uuid.NewString()

	// The report first: the agent's queue and its spool are separate, and
	// nothing orders them.
	resp, out := f.reportFalsePositive(t, cert, protocol.FalsePositiveReport{
		EventID: eventID, PolicyID: policyID.String(), Comment: "  These are test numbers from the QA sheet  ",
	})
	if resp.StatusCode != http.StatusOK || out.Duplicate {
		t.Fatalf("status = %d, duplicate = %v", resp.StatusCode, out.Duplicate)
	}
	// A second report of the same event changes nothing.
	if _, again := f.reportFalsePositive(t, cert, protocol.FalsePositiveReport{EventID: eventID, Comment: "again"}); !again.Duplicate {
		t.Error("a second report of the same event was not a duplicate")
	}

	if _, ack := f.sendEvents(t, cert, usbEvent(eventID)); len(ack.Accepted) != 1 {
		t.Fatalf("event not accepted: %+v", ack)
	}

	reports, err := f.env.DB.EmployeeReportsFor(ctx, f.tenant.ID, []store.EventKey{{DeviceID: deviceID, EventID: eventID}})
	if err != nil {
		t.Fatal(err)
	}
	got, ok := reports[store.EventKey{DeviceID: deviceID, EventID: eventID}]
	if !ok {
		t.Fatal("the report is not linked to its event")
	}
	if got.Comment != "These are test numbers from the QA sheet" {
		t.Errorf("comment = %q; the first report's comment must stand, trimmed", got.Comment)
	}

	events, err := f.env.DB.ListEvents(ctx, f.tenant.ID, store.EventFilter{})
	if err != nil || len(events) != 1 || events[0].IncidentID == nil {
		t.Fatalf("events = %+v, err %v; want one event with an incident", events, err)
	}
	counts, err := f.env.DB.IncidentEmployeeReportCounts(ctx, f.tenant.ID, []uuid.UUID{*events[0].IncidentID})
	if err != nil {
		t.Fatal(err)
	}
	if counts[*events[0].IncidentID] != 1 {
		t.Errorf("incident count = %d, want 1", counts[*events[0].IncidentID])
	}

	byPolicy, err := f.env.DB.EmployeeReportsByPolicy(ctx, f.tenant.ID, time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(byPolicy) != 1 || byPolicy[0].PolicyID != policyID ||
		byPolicy[0].EmployeeFPReports != 1 || byPolicy[0].WithComment != 1 {
		t.Errorf("by policy = %+v", byPolicy)
	}
}

func TestAFalsePositiveReportIsCheckedAtTheBoundary(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")
	cases := map[string]protocol.FalsePositiveReport{
		"no event":        {},
		"long event id":   {EventID: strings.Repeat("e", 65)},
		"bad policy":      {EventID: uuid.NewString(), PolicyID: "not-a-uuid"},
		"too long a note": {EventID: uuid.NewString(), Comment: strings.Repeat("क", protocol.MaxFalsePositiveCommentChars+1)},
	}
	for name, report := range cases {
		if resp, _ := f.reportFalsePositive(t, cert, report); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", name, resp.StatusCode)
		}
	}
	if resp, _ := f.reportFalsePositive(t, cert, protocol.FalsePositiveReport{
		EventID: uuid.NewString(), Comment: strings.Repeat("क", protocol.MaxFalsePositiveCommentChars),
	}); resp.StatusCode != http.StatusOK {
		t.Errorf("a 500-character Hindi comment: status = %d, want 200", resp.StatusCode)
	}
}

// TestFalsePositiveReportsAreRateLimitedPerDevice: one device over its
// limit is refused with a Retry-After; another device in the same tenant
// is not affected.
func TestFalsePositiveReportsAreRateLimitedPerDevice(t *testing.T) {
	f := newFixture(t)
	f.server.SetFalsePositiveRateLimit(time.Hour, 3)
	noisy, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-NOISY")
	quiet, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-QUIET")

	for i := 0; i < 3; i++ {
		if resp, _ := f.reportFalsePositive(t, noisy, protocol.FalsePositiveReport{EventID: uuid.NewString()}); resp.StatusCode != http.StatusOK {
			t.Fatalf("report %d: status = %d", i, resp.StatusCode)
		}
	}
	resp, _ := f.reportFalsePositive(t, noisy, protocol.FalsePositiveReport{EventID: uuid.NewString()})
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" {
		t.Errorf("past the limit: status = %d, Retry-After %q; want 429 with a Retry-After",
			resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	if resp, _ := f.reportFalsePositive(t, quiet, protocol.FalsePositiveReport{EventID: uuid.NewString()}); resp.StatusCode != http.StatusOK {
		t.Errorf("another device was limited by the first: status = %d", resp.StatusCode)
	}
}

// TestAFalsePositiveReportStaysInItsTenant: a device can only report about
// its own events, and only into its own tenant.
func TestAFalsePositiveReportStaysInItsTenant(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()

	tenantB := f.env.NewTenant(t, "beta-nbfc")
	tokenB, _, err := f.service(t).CreateToken(ctx, store.EnrollmentToken{
		TenantID: tenantB.ID, MaxUses: 1, ExpiresAt: time.Now().Add(time.Hour),
	}, "tests@example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	certA, enrolledA := f.enroll(t, f.newToken(t, 1), "MACHINE-A")
	certB, enrolledB := f.enroll(t, tokenB, "MACHINE-B")
	f.server.RefreshCAPool()

	eventID := uuid.NewString()
	if _, ack := f.sendEvents(t, certA, usbEvent(eventID)); len(ack.Accepted) != 1 {
		t.Fatal("tenant A's event was not accepted")
	}
	// Tenant B's device reports tenant A's event id.
	if resp, _ := f.reportFalsePositive(t, certB, protocol.FalsePositiveReport{EventID: eventID, PolicyID: uuid.NewString()}); resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}

	keyA := store.EventKey{DeviceID: uuid.MustParse(enrolledA.DeviceID), EventID: eventID}
	reportsA, err := f.env.DB.EmployeeReportsFor(ctx, f.tenant.ID, []store.EventKey{keyA})
	if err != nil {
		t.Fatal(err)
	}
	if len(reportsA) != 0 {
		t.Error("another tenant's device marked this tenant's event as a false positive")
	}
	byPolicyA, err := f.env.DB.EmployeeReportsByPolicy(ctx, f.tenant.ID, time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(byPolicyA) != 0 {
		t.Errorf("tenant A counts another tenant's report: %+v", byPolicyA)
	}

	// B's report exists, in B, against B's own device -- where it links to
	// nothing, because B has no such event.
	keyB := store.EventKey{DeviceID: uuid.MustParse(enrolledB.DeviceID), EventID: eventID}
	reportsB, err := f.env.DB.EmployeeReportsFor(ctx, tenantB.ID, []store.EventKey{keyB, keyA})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reportsB[keyB]; !ok || len(reportsB) != 1 {
		t.Errorf("tenant B's reports = %+v", reportsB)
	}
}
