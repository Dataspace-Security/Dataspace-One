package webhooks_test

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/people"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/webhooks"
)

// TestANoticeNamesItsUserTheWayTheListsDo: with pseudonyms on, a webhook's
// actor_user is the pseudonym, whichever emission point built the notice.
func TestANoticeNamesItsUserTheWayTheListsDo(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	rx := newReceiver(t, http.StatusOK)
	e.endpoint(t, rx.URL, webhooks.EventApprovalRequested)

	sealedKey, err := people.NewResolver(e.db, e.sealer).NewKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.db.SetPrivacySettings(ctx, e.tenant.ID,
		store.PrivacySettings{CoachingEnabled: true, PseudonymiseUsers: true}, sealedKey, nil, time.Now()); err != nil {
		t.Fatal(err)
	}

	e.svc.Emit(ctx, e.tenant.ID, webhooks.EventApprovalRequested, map[string]any{
		"approval_id": "a1", "actor_user": `CORP\a.sharma`, "channel": "ai_prompt",
	})
	e.svc.DeliverDue(ctx)
	got := rx.requests()
	if len(got) != 1 {
		t.Fatalf("receiver saw %d requests, want 1", len(got))
	}
	var body struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(got[0].body, &body); err != nil {
		t.Fatal(err)
	}
	user, _ := body.Data["actor_user"].(string)
	if !regexp.MustCompile(`^User [0-9A-F]{6}$`).MatchString(user) {
		t.Errorf("actor_user = %q, want a pseudonym", user)
	}
	if body.Data["channel"] != "ai_prompt" || body.Data["approval_id"] != "a1" {
		t.Errorf("other fields changed: %v", body.Data)
	}
}
