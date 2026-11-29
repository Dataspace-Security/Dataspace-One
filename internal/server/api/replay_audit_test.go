package api

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Govern/Admin live test D3: a console Owner/Admin grant replays with the
// requester's authority, so its audit row is attributed to the requester --
// and carried the approver's step-up without naming the approver. The row
// now says who asked, who approved, whose authority it ran with, and whose
// step-up it is.
func TestAReplayedChangesAuditRowNamesTheApproverAndTheirStepUp(t *testing.T) {
	id := uuid.New()
	ctx := withStepUpSlot(context.Background())
	*stepUpFrom(ctx) = stepUpRecord{Action: "change.approve", Reason: "second pair of eyes", Method: "totp", VerifiedAt: time.Now()}

	if got := withReplayAudit(ctx, map[string]any{"role": "owner"}); len(got) != 1 {
		t.Fatalf("outside a replay the detail changed: %v", got)
	}
	if su := stepUpAuditDetail(ctx); su["by"] != nil {
		t.Fatalf("outside a replay step_up names someone: %v", su)
	}

	ctx = context.WithValue(ctx, replayAuditKey{}, replayAudit{
		approvalID: id, requestedBy: "samiran@acme.in", approvedBy: "meera@acme.in", authorityEmail: "samiran@acme.in",
	})
	in := map[string]any{"role": "owner"}
	got := withReplayAudit(ctx, in)
	want := map[string]any{
		"role": "owner", "change_approval": id.String(), "requested_by": "samiran@acme.in",
		"approved_by": "meera@acme.in", "applied_with_authority_of": "samiran@acme.in",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("detail[%s] = %v, want %v", k, got[k], v)
		}
	}
	if len(in) != 1 {
		t.Errorf("the caller's map was mutated: %v", in)
	}
	if su := stepUpAuditDetail(ctx); su["by"] != "meera@acme.in" || su["method"] != "totp" {
		t.Errorf("step_up = %v, want it to name the approver", su)
	}
}
