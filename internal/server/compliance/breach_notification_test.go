package compliance

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

func sampleIncidentForNotification() (store.Tenant, store.Incident, []store.Event, []store.AuditEntry) {
	incidentID := uuid.New()
	deviceID := uuid.New()
	resolvedBy := uuid.New()
	firstSeen := time.Date(2026, 9, 10, 9, 0, 0, 0, time.UTC)
	lastSeen := time.Date(2026, 9, 10, 9, 15, 0, 0, time.UTC)
	resolvedAt := time.Date(2026, 9, 10, 11, 0, 0, 0, time.UTC)
	resolution := "true_positive"

	tenant := store.Tenant{ID: uuid.New(), Slug: "alpha-bank", Name: "Alpha Bank"}
	incident := store.Incident{
		ID: incidentID, Status: "resolved", Resolution: &resolution,
		Severity: "high", RiskScore: 92, Channel: "usb",
		DeviceID: &deviceID, UserRef: "priya@alpha.example",
		FirstSeen: firstSeen, LastSeen: lastSeen, EventCount: 2,
		ResolvedBy: &resolvedBy, ResolvedEmail: "analyst@alpha.example", ResolvedAt: &resolvedAt,
	}
	events := []store.Event{
		{
			ID: uuid.New(), Label: "RESTRICTED",
			// The form ingest stores (ingest.encodeMatches): an object keyed
			// by detector, not the agent's array.
			Matches: []byte(`{"aadhaar":{"count":412,"confidence":0.95}}`),
		},
		{
			ID: uuid.New(), Label: "RESTRICTED",
			Matches: []byte(`{"aadhaar":{"count":8,"confidence":0.9},"pan":{"count":3,"confidence":0.88}}`),
		},
	}
	audit := []store.AuditEntry{
		{OccurredAt: firstSeen, Action: "incident.assign", ActorEmail: "analyst@alpha.example"},
		{OccurredAt: resolvedAt, Action: "incident.status", ActorEmail: "analyst@alpha.example"},
	}
	return tenant, incident, events, audit
}

func TestDraftBreachNotificationIncludesTheFactsAlreadyKnown(t *testing.T) {
	tenant, incident, events, audit := sampleIncidentForNotification()
	var buf bytes.Buffer
	if err := DraftBreachNotification(&buf, tenant, incident, "ACME-BLR-002", events, audit, time.Now()); err != nil {
		t.Fatalf("draft: %v", err)
	}
	out := buf.String()

	for _, want := range []string{
		"Alpha Bank", "alpha-bank",
		incident.ID.String(),
		"high", "92", "resolved", "true_positive",
		"priya@alpha.example", "usb",
		"analyst@alpha.example",
		"ACME-BLR-002",
		"420 match(es) across 2 event(s)", // aadhaar: 412 + 8
		"3 match(es) across 1 event(s)",   // pan: one event only
		"RESTRICTED",
		"incident.assign", "incident.status",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("draft is missing %q\n--- draft ---\n%s", want, out)
		}
	}
}

// TestDraftBreachNotificationLeavesRegulatoryFactsForAHuman: this product
// does not know a statutory deadline or how many people were affected, and
// must never assert one -- it should ask a human to fill it in instead.
func TestDraftBreachNotificationLeavesRegulatoryFactsForAHuman(t *testing.T) {
	tenant, incident, events, audit := sampleIncidentForNotification()
	var buf bytes.Buffer
	if err := DraftBreachNotification(&buf, tenant, incident, "ACME-BLR-002", events, audit, time.Now()); err != nil {
		t.Fatalf("draft: %v", err)
	}
	out := buf.String()

	if !strings.Contains(out, "NOT A FINAL SUBMISSION") {
		t.Error("draft does not warn that it is not a final submission")
	}
	if !strings.Contains(out, "TO COMPLETE") {
		t.Error("draft does not leave any field for a human to complete")
	}
	if !strings.Contains(strings.ToLower(out), "regulat") {
		t.Error("draft does not mention that regulatory specifics need confirming")
	}
	// No invented deadline. If this codebase ever hardcodes one (e.g. "72
	// hours"), that is exactly the kind of unverifiable legal fact this
	// feature was scoped to avoid asserting.
	for _, banned := range []string{"72 hours", "24 hours", "within 6 hours"} {
		if strings.Contains(out, banned) {
			t.Errorf("draft asserts a specific notification deadline (%q), which this product cannot know", banned)
		}
	}
}

func TestDraftBreachNotificationHandlesAnIncidentWithNoHistory(t *testing.T) {
	tenant := store.Tenant{ID: uuid.New(), Slug: "beta", Name: "Beta NBFC"}
	incident := store.Incident{
		ID: uuid.New(), Status: "new", Severity: "medium", RiskScore: 40,
		FirstSeen: time.Now(), LastSeen: time.Now(), EventCount: 1,
	}

	var buf bytes.Buffer
	if err := DraftBreachNotification(&buf, tenant, incident, "", nil, nil, time.Now()); err != nil {
		t.Fatalf("draft: %v", err)
	}
	out := buf.String()

	if !strings.Contains(out, "not recorded") {
		t.Error("an incident with no reported actor should say so, not leave a blank")
	}
	if !strings.Contains(out, "unassigned") {
		t.Error("an unassigned incident should say so")
	}
	if !strings.Contains(out, "Not yet resolved") {
		t.Error("an open incident should say it has not been resolved")
	}
	if !strings.Contains(out, "No audit entries recorded") {
		t.Error("an incident with no audit history should say so, not print an empty section")
	}
}

// TestDraftBreachNotificationReadsTheStoredMatchForm: the live finding was a
// draft saying "No detector matches recorded" for an incident with Aadhaar
// x412 on every event, because the reader expected the agent's array and
// ingest stores an object keyed by detector. Both must read.
func TestDraftBreachNotificationReadsTheStoredMatchForm(t *testing.T) {
	for name, raw := range map[string]string{
		"stored object": `{"aadhaar":{"count":412,"confidence":0.98}}`,
		"legacy array":  `[{"detector":"aadhaar","count":412,"confidence":0.98}]`,
	} {
		t.Run(name, func(t *testing.T) {
			tenant, incident, _, audit := sampleIncidentForNotification()
			events := []store.Event{{ID: uuid.New(), Matches: []byte(raw)}}
			var buf bytes.Buffer
			if err := DraftBreachNotification(&buf, tenant, incident, "", events, audit, time.Now()); err != nil {
				t.Fatalf("draft: %v", err)
			}
			out := buf.String()
			if strings.Contains(out, "No detector matches") {
				t.Fatalf("draft dropped the detections:\n%s", out)
			}
			if !strings.Contains(out, "412 match(es) across 1 event(s)") {
				t.Errorf("draft does not count aadhaar x412:\n%s", out)
			}
			if !strings.Contains(out, "hostname not known") {
				t.Errorf("a device with no known hostname should say so:\n%s", out)
			}
		})
	}
}
