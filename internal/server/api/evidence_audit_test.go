package api_test

import (
	"context"
	"net/http"
	"testing"
)

// PRD 38 (e): every way of seeing what an employee's activity contained is
// in the audit log, the refusals included. The three views are match
// evidence, a kept AI transcript, and a retrieved file; the third is
// covered by TestFileRetrievalIsOnlyFromAnOpenIncidentAndNeedsTheEvidenceGrantToRead.
// Everything else that leaves the server -- lists, exports, the lake, the
// SIEM feed, webhooks, tickets, notifications -- never reads the evidence
// or transcript columns at all.

func TestEveryEvidenceViewIsAudited(t *testing.T) {
	f := newFixture(t)
	_, eventID := seedIncident(t, f, f.tenantA,
		[]byte(`[{"detector":"aadhaar","count":2,"content_sha256":"`+
			"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"+`"}]`))
	if _, err := f.env.AdminConn(t).Exec(context.Background(),
		`insert into ai_transcripts (tenant_id, event_id, body) values ($1, $2, 'my salary slip shows...')`,
		f.tenantA.ID, eventID); err != nil {
		t.Fatal(err)
	}

	for _, view := range []struct{ path, ok, denied string }{
		{"/api/v1/events/" + eventID.String() + "/evidence", "evidence.view", "evidence.denied"},
		{"/api/v1/events/" + eventID.String() + "/transcript", "transcript.read", "transcript.denied"},
	} {
		if rec := f.do(t, http.MethodGet, view.path, "token-a"); rec.Code != http.StatusForbidden {
			t.Errorf("%s without the grant = %d, want 403", view.path, rec.Code)
		}
		if rec := f.do(t, http.MethodGet, view.path, "token-a-evidence"); rec.Code != http.StatusOK {
			t.Errorf("%s with the grant = %d %s", view.path, rec.Code, rec.Body)
		}
		for _, action := range []string{view.ok, view.denied} {
			entries := f.auditActions(t, f.tenantA.ID, action)
			if len(entries) != 1 || entries[0].TargetID != eventID.String() {
				t.Errorf("%s: %d audit entries, want 1 naming the event", action, len(entries))
			}
		}
	}
}
