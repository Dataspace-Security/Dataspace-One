package api_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// GET /api/v1/me/events -- docs/features/10-identity-access-administration.md's
// "End-user transparency / self-service" gap. The property worth pinning down
// is not the query (ListEvents already owns that) but the scoping: the actor
// is always the caller's own email from the session, never something a
// request can widen.

func TestMyEventsReturnsOnlyTheCallersOwnEvents(t *testing.T) {
	f := newFixture(t)
	f.seedEvent(t, store.IncomingEvent{
		EventID: "mine-1", Verdict: "block", Enforced: true,
		Channel: "usb", Operation: "file_copy", ActorUser: "admin@alpha.example",
		OccurredAt: time.Now(),
	})
	f.seedEvent(t, store.IncomingEvent{
		EventID: "someone-elses-1", Verdict: "block", Enforced: true,
		Channel: "usb", Operation: "file_copy", ActorUser: "analyst@alpha.example",
		OccurredAt: time.Now(),
	})

	rec := f.do(t, http.MethodGet, "/api/v1/me/events", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	var body struct {
		Events []struct {
			EventID   string `json:"event_id"`
			ActorUser string `json:"actor_user"`
		} `json:"events"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(body.Events) != 1 {
		t.Fatalf("got %d event(s), want exactly 1 (only the caller's own): %+v", len(body.Events), body.Events)
	}
	if body.Events[0].EventID != "mine-1" {
		t.Errorf("got event %q, want the caller's own event, not %q",
			body.Events[0].EventID, body.Events[0].EventID)
	}
}

// TestMyEventsFindsAClaimedMailboxThatNamesTheCaller: an Outlook add-in event
// recorded with nothing verified names the claimed address as
// unverified_mailbox and no actor_user. The caller's own page must still find
// it -- it is their mailbox -- but the row keeps the claim labelled: an
// address no one verified must not come back as the event's user.
func TestMyEventsFindsAClaimedMailboxThatNamesTheCaller(t *testing.T) {
	f := newFixture(t)
	f.seedEvent(t, store.IncomingEvent{
		EventID: "claimed-1", Verdict: "log",
		Channel: "email", Operation: "send",
		UnverifiedMailbox: "admin@alpha.example",
		OccurredAt:        time.Now(),
	})

	rec := f.do(t, http.MethodGet, "/api/v1/me/events", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	var body struct {
		Events []struct {
			EventID           string `json:"event_id"`
			ActorUser         string `json:"actor_user"`
			UnverifiedMailbox string `json:"unverified_mailbox"`
		} `json:"events"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(body.Events) != 1 {
		t.Fatalf("got %d event(s), want the claimed-mailbox event: %+v", len(body.Events), body.Events)
	}
	if body.Events[0].EventID != "claimed-1" {
		t.Errorf("got %q, want claimed-1", body.Events[0].EventID)
	}
	if body.Events[0].ActorUser != "" {
		t.Errorf("actor_user = %q, want empty: the claim must not pass as the user", body.Events[0].ActorUser)
	}
	if body.Events[0].UnverifiedMailbox != "admin@alpha.example" {
		t.Errorf("unverified_mailbox = %q", body.Events[0].UnverifiedMailbox)
	}
}

// TestMyEventsIgnoresAnImpersonationAttempt: nothing about the request can
// widen whose events come back. Unlike /api/v1/events, this endpoint never
// reads an actor filter from the query string at all -- the caller's own
// email is the only actor it ever asks for.
func TestMyEventsIgnoresAnImpersonationAttempt(t *testing.T) {
	f := newFixture(t)
	f.seedEvent(t, store.IncomingEvent{
		EventID: "mine-2", Verdict: "log",
		Channel: "usb", Operation: "file_copy", ActorUser: "admin@alpha.example",
		OccurredAt: time.Now(),
	})
	f.seedEvent(t, store.IncomingEvent{
		EventID: "not-mine-2", Verdict: "log",
		Channel: "usb", Operation: "file_copy", ActorUser: "analyst@alpha.example",
		OccurredAt: time.Now(),
	})

	rec := f.do(t, http.MethodGet, "/api/v1/me/events?actor=analyst@alpha.example", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	events, _ := body["events"].([]any)
	if len(events) != 1 {
		t.Fatalf("got %d event(s) after trying to widen via ?actor=, want exactly 1 (still only the caller's own): %v", len(events), events)
	}
	row := events[0].(map[string]any)
	if row["event_id"] != "mine-2" {
		t.Errorf("an ?actor= query parameter changed whose events came back: got %v", row["event_id"])
	}
}

func TestMyEventsRequiresCredentials(t *testing.T) {
	f := newFixture(t)
	rec := f.do(t, http.MethodGet, "/api/v1/me/events", "")
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", rec.Code)
	}
}

func TestMyEventsPagesWithBefore(t *testing.T) {
	f := newFixture(t)
	base := time.Now().Add(-time.Hour)
	for i := 0; i < 3; i++ {
		f.seedEvent(t, store.IncomingEvent{
			EventID: uuid.NewString(), Verdict: "log",
			Channel: "usb", Operation: "file_copy", ActorUser: "admin@alpha.example",
			OccurredAt: base.Add(time.Duration(i) * time.Minute),
		})
	}

	rec := f.do(t, http.MethodGet, "/api/v1/me/events?limit=2", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	events, _ := body["events"].([]any)
	if len(events) != 2 {
		t.Fatalf("got %d event(s), want 2 (the page size)", len(events))
	}
	cursor, ok := body["next_before"].(string)
	if !ok || cursor == "" {
		t.Fatal("a full page carried no next_before cursor")
	}

	// QueryEscape: in a non-UTC host timezone the cursor carries a `+`
	// offset, and an unescaped `+` in a query string decodes to a space, so
	// the handler would see "… 05:30" and reject it as malformed.
	rec2 := f.do(t, http.MethodGet, "/api/v1/me/events?limit=2&before="+url.QueryEscape(cursor), "token-a")
	if rec2.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec2.Code, rec2.Body)
	}
	body2 := decode(t, rec2.Body)
	events2, _ := body2["events"].([]any)
	if len(events2) != 1 {
		t.Fatalf("second page = %d event(s), want the 1 remaining", len(events2))
	}
}
